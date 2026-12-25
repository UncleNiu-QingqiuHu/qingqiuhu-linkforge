//! PE32 / PE32+ 解析、Authenticode 摘要与证书表写入。
//!
//! 只读取签名所需的几个偏移，不对节表做完整校验；所有偏移访问均带边界检查，
//! 不因畸形输入 panic。

use crate::CodeSignError;
use sha2::{Digest, Sha256};

const SECURITY_DIR_INDEX: usize = 4;

#[derive(Debug, Clone, Copy)]
pub struct PeInfo {
    pub pe32_plus: bool,
    pub machine: u16,
    pub checksum_offset: usize,
    pub security_dir_offset: usize,
    /// 现有证书表在文件中的偏移（VirtualAddress 字段即文件偏移）
    pub cert_table_offset: Option<usize>,
    pub cert_table_size: usize,
    pub file_size: usize,
}

fn u16_at(data: &[u8], off: usize) -> Result<u16, CodeSignError> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| CodeSignError::Pe("PE 文件被截断".into()))
}

fn u32_at(data: &[u8], off: usize) -> Result<u32, CodeSignError> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| CodeSignError::Pe("PE 文件被截断".into()))
}

/// 解析 PE 头，定位 CheckSum、安全目录项与现有证书表。
pub fn parse_pe(data: &[u8]) -> Result<PeInfo, CodeSignError> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err(CodeSignError::Pe("不是有效的 PE 文件（缺少 MZ 头）".into()));
    }
    let e_lfanew = u32_at(data, 0x3c)? as usize;
    if data.len() < e_lfanew + 24 || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(CodeSignError::Pe("不是有效的 PE 文件（缺少 PE 签名）".into()));
    }
    let coff = e_lfanew + 4;
    let machine = u16_at(data, coff)?;
    let size_of_optional = u16_at(data, coff + 16)? as usize;
    let opt = coff + 20;
    if size_of_optional < 2 || data.len() < opt + size_of_optional {
        return Err(CodeSignError::Pe("PE 可选头被截断".into()));
    }
    let magic = u16_at(data, opt)?;
    let (pe32_plus, dd_off, num_rva_off) = match magic {
        0x10b => (false, opt + 96, opt + 92),
        0x20b => (true, opt + 112, opt + 108),
        other => {
            return Err(CodeSignError::Pe(format!(
                "不支持的 PE 可选头类型：0x{other:04x}"
            )))
        }
    };
    if size_of_optional < (dd_off - opt) + (SECURITY_DIR_INDEX + 1) * 8 {
        return Err(CodeSignError::Pe("PE 可选头缺少安全目录项".into()));
    }
    let checksum_offset = opt + 64;
    let security_dir_offset = dd_off + SECURITY_DIR_INDEX * 8;
    let num_dirs = u32_at(data, num_rva_off).unwrap_or(0) as usize;
    let (cert_table_offset, cert_table_size) = if num_dirs > SECURITY_DIR_INDEX {
        let off = u32_at(data, security_dir_offset)? as usize;
        let size = u32_at(data, security_dir_offset + 4)? as usize;
        if off == 0 || size == 0 {
            (None, 0)
        } else {
            if off > data.len() || size > data.len().saturating_sub(off) {
                return Err(CodeSignError::Pe("安全目录项指向的证书表超出文件范围".into()));
            }
            (Some(off), size)
        }
    } else {
        (None, 0)
    };

    Ok(PeInfo {
        pe32_plus,
        machine,
        checksum_offset,
        security_dir_offset,
        cert_table_offset,
        cert_table_size,
        file_size: data.len(),
    })
}

/// 判断文件是否已有签名（仅看目录项）。
pub fn has_signature(data: &[u8]) -> bool {
    parse_pe(data)
        .map(|i| i.cert_table_offset.is_some() && i.cert_table_size >= 8)
        .unwrap_or(false)
}

/// 取出尾部的 PKCS#7 DER（不含 WIN_CERTIFICATE 头与填充）。
pub fn extract_cert_table(data: &[u8]) -> Result<Option<Vec<u8>>, CodeSignError> {
    let info = parse_pe(data)?;
    let Some(off) = info.cert_table_offset else {
        return Ok(None);
    };
    let table = &data[off..off + info.cert_table_size];
    if table.len() < 8 {
        return Err(CodeSignError::Pe("证书表长度不足".into()));
    }
    let dw_length = u32::from_le_bytes([table[0], table[1], table[2], table[3]]) as usize;
    let revision = u16::from_le_bytes([table[4], table[5]]);
    let cert_type = u16::from_le_bytes([table[6], table[7]]);
    if revision != 0x0200 || cert_type != 0x0002 {
        return Err(CodeSignError::Pe(format!(
            "证书表类型不支持（revision=0x{revision:04x} type=0x{cert_type:04x}）"
        )));
    }
    if dw_length < 8 || dw_length > table.len() {
        return Err(CodeSignError::Pe("证书表长度字段异常".into()));
    }
    let body = &table[8..dw_length];
    // 证书表按 8 字节对齐，尾部可能带填充零；按 ASN.1 外层长度裁剪。
    match crate::der::read_tlv(body) {
        Ok((t, _)) => Ok(Some(t.full.to_vec())),
        Err(e) => Err(CodeSignError::Pe(format!("证书表中的 PKCS#7 结构无效：{e}"))),
    }
}

/// 计算 Authenticode 摘要。
///
/// 调用方应先确保安全目录项已归零（或文件从未签过名），
/// 且尾部证书表已移除（`base` 即「不含证书表的镜像」）。
pub fn digest_of_base(base: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let info = parse_pe(base)?;
    let ck = info.checksum_offset;
    let sd = info.security_dir_offset;
    if ck + 4 > base.len() || sd + 8 > base.len() {
        return Err(CodeSignError::Pe("PE 头偏移越界".into()));
    }
    let mut h = Sha256::new();
    h.update(&base[..ck]);
    h.update(&base[ck + 4..sd]);
    h.update(&base[sd + 8..]);
    Ok(h.finalize().to_vec())
}

/// 对已签名或未签名的文件直接计算 Authenticode 摘要（排除尾部证书表）。
pub fn authenticode_digest(data: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let info = parse_pe(data)?;
    let end = info.cert_table_offset.unwrap_or(data.len());
    if end > data.len() || info.checksum_offset + 4 > end || info.security_dir_offset + 8 > end {
        return Err(CodeSignError::Pe("PE 头偏移越界".into()));
    }
    let mut h = Sha256::new();
    h.update(&data[..info.checksum_offset]);
    h.update(&data[info.checksum_offset + 4..info.security_dir_offset]);
    h.update(&data[info.security_dir_offset + 8..end]);
    Ok(h.finalize().to_vec())
}

/// 把文件切到「可签名基线」：剥离旧证书表、清零安全目录项，并补齐到 8 字节对齐。
pub fn prepare_base(data: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let info = parse_pe(data)?;
    let end = match info.cert_table_offset {
        Some(off) => off,
        None => data.len(),
    };
    let mut base = data[..end].to_vec();
    // 清零安全目录项（8 字节）
    for b in &mut base[info.security_dir_offset..info.security_dir_offset + 8] {
        *b = 0;
    }
    // 8 字节对齐（填充字节会进入摘要）
    while base.len() % 8 != 0 {
        base.push(0);
    }
    Ok(base)
}

/// 在准备好的基线后追加 PKCS#7 证书表并写回安全目录项与校验和。
pub fn attach_signature(mut base: Vec<u8>, pkcs7: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    if base.len() % 8 != 0 {
        return Err(CodeSignError::Pe("签名基线未按 8 字节对齐".into()));
    }
    let info = parse_pe(&base)?;
    let cert_offset = base.len();
    let aligned = (8 + pkcs7.len() + 7) & !7usize;
    let mut out = Vec::with_capacity(cert_offset + aligned);
    out.extend_from_slice(&base);
    out.extend_from_slice(&(aligned as u32).to_le_bytes());
    out.extend_from_slice(&0x0200u16.to_le_bytes());
    out.extend_from_slice(&0x0002u16.to_le_bytes());
    out.extend_from_slice(pkcs7);
    out.resize(cert_offset + aligned, 0);

    let off = info.security_dir_offset;
    out[off..off + 4].copy_from_slice(&(cert_offset as u32).to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&(aligned as u32).to_le_bytes());

    let checksum = pe_checksum(&out, info.checksum_offset);
    out[info.checksum_offset..info.checksum_offset + 4].copy_from_slice(&checksum.to_le_bytes());
    base.clear();
    Ok(out)
}

/// 标准 PE 校验和：16 位累加（忽略 CheckSum 字段）+ 文件长度。
pub fn pe_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        if i == checksum_offset || i == checksum_offset + 2 {
            i += 2;
            continue;
        }
        sum += u16::from_le_bytes([data[i], data[i + 1]]) as u64;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    if i < data.len() && i != checksum_offset {
        sum += data[i] as u64;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ((sum & 0xffff) as u32) + data.len() as u32
}

/// 构造一个最小可解析的 PE32+ 测试样本（用于单测）。
#[cfg(test)]
pub fn minimal_pe(extra: usize) -> Vec<u8> {
    let mut d = vec![0u8; 0x40];
    d[0] = b'M';
    d[1] = b'Z';
    d[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    d.extend_from_slice(b"PE\0\0");
    let coff = 0x44;
    d.extend_from_slice(&0x8664u16.to_le_bytes()); // machine amd64
    d.extend_from_slice(&0u16.to_le_bytes()); // sections
    d.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    d.extend_from_slice(&0u32.to_le_bytes()); // symtab
    d.extend_from_slice(&0u32.to_le_bytes()); // symbols
    d.extend_from_slice(&240u16.to_le_bytes()); // size of optional
    d.extend_from_slice(&0x0022u16.to_le_bytes()); // characteristics
    let opt = coff + 20;
    let mut oh = vec![0u8; 240];
    oh[0..2].copy_from_slice(&0x20bu16.to_le_bytes());
    oh[108..112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    d.extend_from_slice(&oh);
    assert_eq!(d.len(), opt + 240);
    d.extend(std::iter::repeat(0xA5u8).take(extra));
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der;

    #[test]
    fn parses_minimal_pe_and_hashes_stably() {
        let pe = minimal_pe(13);
        let info = parse_pe(&pe).unwrap();
        assert!(info.pe32_plus);
        assert!(info.cert_table_offset.is_none());
        let base = prepare_base(&pe).unwrap();
        assert_eq!(base.len() % 8, 0);
        let d1 = digest_of_base(&base).unwrap();
        let d2 = digest_of_base(&base).unwrap();
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 32);
    }

    #[test]
    fn attach_then_extract_and_recompute() {
        let pe = minimal_pe(20);
        let base = prepare_base(&pe).unwrap();
        let digest = digest_of_base(&base).unwrap();
        let blob = der::seq(&[der::integer_u64(1), der::octet_string(&[9, 8, 7])]);
        let signed = attach_signature(base, &blob).unwrap();
        let info = parse_pe(&signed).unwrap();
        assert!(has_signature(&signed));
        assert_eq!(info.cert_table_offset, Some((pe.len() + 7) / 8 * 8));
        assert_eq!(extract_cert_table(&signed).unwrap().unwrap(), blob);
        // 重新签名时摘要保持一致（旧证书表被剥离、校验和改动不影响摘要）
        let base2 = prepare_base(&signed).unwrap();
        assert_eq!(digest_of_base(&base2).unwrap(), digest);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_pe(b"not a pe").is_err());
        assert!(parse_pe(&[0x4d, 0x5a]).is_err());
        let mut pe = minimal_pe(0);
        let info = parse_pe(&pe).unwrap();
        // 安全目录项指向文件外
        let off = info.security_dir_offset;
        pe[off..off + 4].copy_from_slice(&0xffffu32.to_le_bytes());
        pe[off + 4..off + 8].copy_from_slice(&16u32.to_le_bytes());
        assert!(parse_pe(&pe).is_err());
    }

    #[test]
    fn checksum_roundtrip_shape() {
        let pe = minimal_pe(7);
        let info = parse_pe(&pe).unwrap();
        let c = pe_checksum(&pe, info.checksum_offset);
        let mut pe2 = pe.clone();
        pe2[info.checksum_offset..info.checksum_offset + 4].copy_from_slice(&c.to_le_bytes());
        // 写入校验和后重新计算（跳过校验和字段）结果不变
        assert_eq!(pe_checksum(&pe2, info.checksum_offset), c);
    }
}
