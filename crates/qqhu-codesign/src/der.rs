//! 最小 DER 编解码器。
//!
//! 只覆盖签名与证书所需的结构：SEQUENCE / SET / 基本类型 / context 标签。
//! 解析侧只做 TLV 切分，不做 ASN.1 模式校验，由上层按 OID 与结构逐项判断，
//! 避免引入体积庞大的通用 ASN.1 框架，也便于对畸形输入保持不 panic。

pub type DerResult<T> = Result<T, String>;

/// 编码长度字段。
pub fn encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes = len.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    let body = &bytes[first..];
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(0x80 | body.len() as u8);
    out.extend_from_slice(body);
    out
}

/// 构造 TLV。
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    out.extend_from_slice(&encode_len(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn concat(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for it in items {
        out.extend_from_slice(it);
    }
    out
}

pub fn seq<I: AsRef<[Vec<u8>]>>(items: I) -> Vec<u8> {
    tlv(0x30, &concat(items.as_ref()))
}

pub fn set<I: AsRef<[Vec<u8>]>>(items: I) -> Vec<u8> {
    tlv(0x31, &concat(items.as_ref()))
}

/// DER SET OF：按元素编码字典序排序后再拼接。
pub fn set_of(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    tlv(0x31, &concat(&items))
}

/// EXPLICIT context 标签 [n]。
pub fn explicit(n: u8, inner: Vec<u8>) -> Vec<u8> {
    tlv(0xA0 | (n & 0x1f), &inner)
}

/// IMPLICIT 构造类型 [n]。
pub fn context_constructed(n: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xA0 | (n & 0x1f), content)
}

/// IMPLICIT 原始类型 [n]。
pub fn context_primitive(n: u8, content: &[u8]) -> Vec<u8> {
    tlv(0x80 | (n & 0x1f), content)
}

pub fn oid(dotted: &str) -> Vec<u8> {
    tlv(0x06, &oid_bytes(dotted))
}

pub fn oid_bytes(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|s| s.parse().ok()).collect();
    let mut out = Vec::new();
    if arcs.len() < 2 {
        return out;
    }
    let first = arcs[0].saturating_mul(40).saturating_add(arcs[1]);
    encode_base128(&mut out, first);
    for arc in &arcs[2..] {
        encode_base128(&mut out, *arc);
    }
    out
}

fn encode_base128(out: &mut Vec<u8>, mut v: u64) {
    let mut buf = [0u8; 10];
    let mut i = 0;
    buf[i] = (v & 0x7f) as u8;
    v >>= 7;
    while v > 0 {
        i += 1;
        buf[i] = ((v & 0x7f) as u8) | 0x80;
        v >>= 7;
    }
    for j in (0..=i).rev() {
        out.push(buf[j]);
    }
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

/// 无符号整数（正整数编码：必要时补 0x00 防止被当作负数）。
pub fn integer_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let body = &bytes[start..];
    if body.is_empty() {
        return tlv(0x02, &[0]);
    }
    if body[0] & 0x80 != 0 {
        let mut v = Vec::with_capacity(body.len() + 1);
        v.push(0);
        v.extend_from_slice(body);
        tlv(0x02, &v)
    } else {
        tlv(0x02, body)
    }
}

pub fn integer_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        return tlv(0x02, &[0]);
    }
    let b = v.to_be_bytes();
    let first = b.iter().position(|&x| x != 0).unwrap_or(7);
    integer_bytes(&b[first..])
}

pub fn octet_string(data: &[u8]) -> Vec<u8> {
    tlv(0x04, data)
}

pub fn bit_string(data: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + data.len());
    body.push(unused_bits);
    body.extend_from_slice(data);
    tlv(0x03, &body)
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0C, s.as_bytes())
}

pub fn printable_string(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

pub fn ia5_string(s: &str) -> Vec<u8> {
    tlv(0x16, s.as_bytes())
}

pub fn generalized_time(s: &str) -> Vec<u8> {
    tlv(0x18, s.as_bytes())
}

pub fn utc_time(s: &str) -> Vec<u8> {
    tlv(0x17, s.as_bytes())
}

pub fn boolean(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

/// 一个已切分出的 TLV。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// 含标签与长度字段的完整编码。
    pub full: &'a [u8],
}

impl<'a> Tlv<'a> {
    pub fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    pub fn children(&self) -> DerResult<Vec<Tlv<'a>>> {
        parse_all(self.content)
    }

    /// 去掉前导 0 后把整数内容读成 u64（仅供小整数使用）。
    pub fn as_u64(&self) -> DerResult<u64> {
        if self.tag != 0x02 || self.content.is_empty() || self.content.len() > 8 {
            return Err("不是可读整数".into());
        }
        let mut v = 0u64;
        for &b in self.content {
            v = (v << 8) | b as u64;
        }
        Ok(v)
    }
}

/// 读取一个 TLV，返回它和剩余字节。
pub fn read_tlv(input: &[u8]) -> DerResult<(Tlv<'_>, &[u8])> {
    if input.len() < 2 {
        return Err("DER 数据过短".into());
    }
    let tag = input[0];
    let b = input[1];
    let (len, hdr) = if b < 0x80 {
        (b as usize, 2usize)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err("不支持的 DER 长度形式".into());
        }
        if input.len() < 2 + n {
            return Err("DER 长度字段被截断".into());
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | input[2 + i] as usize;
        }
        (len, 2 + n)
    };
    if input.len() < hdr + len {
        return Err("DER 内容被截断".into());
    }
    let full = &input[..hdr + len];
    Ok((
        Tlv {
            tag,
            content: &input[hdr..hdr + len],
            full,
        },
        &input[hdr + len..],
    ))
}

pub fn parse_all(input: &[u8]) -> DerResult<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (t, next) = read_tlv(rest)?;
        out.push(t);
        rest = next;
    }
    Ok(out)
}

pub fn read_expect<'a>(input: &'a [u8], tag: u8) -> DerResult<(Tlv<'a>, &'a [u8])> {
    let (t, rest) = read_tlv(input)?;
    if t.tag != tag {
        return Err(format!("DER 标签不匹配：期望 0x{tag:02x}，实际 0x{:02x}", t.tag));
    }
    Ok((t, rest))
}

pub fn expect_one<'a>(input: &'a [u8], tag: u8) -> DerResult<Tlv<'a>> {
    let (t, rest) = read_expect(input, tag)?;
    if !rest.is_empty() {
        return Err("DER 尾部存在多余字节".into());
    }
    Ok(t)
}

/// 把 OID 内容（不含标签）解成点分字符串。
pub fn oid_to_string(content: &[u8]) -> String {
    if content.is_empty() {
        return String::new();
    }
    let first = content[0];
    let mut parts = vec![(first / 40) as u64, (first % 40) as u64];
    let mut val = 0u64;
    for &b in &content[1..] {
        val = (val << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            parts.push(val);
            val = 0;
        }
    }
    parts
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// 从 OCTET STRING / 通用 TLV 中读取整数（支持小范围负数编码场景外的整数）。
pub fn decode_u64_int(t: &Tlv<'_>) -> DerResult<u64> {
    if t.tag != 0x02 || t.content.is_empty() || t.content.len() > 9 {
        return Err("不是期望的整数".into());
    }
    let mut v = 0u64;
    for &b in t.content {
        v = (v << 8) | b as u64;
    }
    Ok(v)
}

/// 尝试把 GeneralizedTime / UTCTime 解析为 UTC 时间。
pub fn parse_asn1_time(t: &Tlv<'_>) -> DerResult<chrono::DateTime<chrono::Utc>> {
    let s = std::str::from_utf8(t.content).map_err(|_| "时间字段不是 ASCII".to_string())?;
    match t.tag {
        0x18 => chrono::NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M%SZ")
            .map(|d| d.and_utc())
            .map_err(|e| format!("GeneralizedTime 解析失败：{e}")),
        0x17 => {
            let dt = chrono::NaiveDateTime::parse_from_str(s, "%y%m%d%H%M%SZ")
                .map_err(|e| format!("UTCTime 解析失败：{e}"))?;
            Ok(dt.and_utc())
        }
        _ => Err("不是时间类型".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_roundtrip_sha256() {
        let enc = oid("2.16.840.1.101.3.4.2.1");
        let t = expect_one(&enc, 0x06).unwrap();
        assert_eq!(oid_to_string(t.content), "2.16.840.1.101.3.4.2.1");
    }

    #[test]
    fn oid_roundtrip_spc() {
        let enc = oid("1.3.6.1.4.1.311.2.1.4");
        let t = expect_one(&enc, 0x06).unwrap();
        assert_eq!(oid_to_string(t.content), "1.3.6.1.4.1.311.2.1.4");
    }

    #[test]
    fn integer_positive_padding() {
        let enc = integer_bytes(&[0x80, 0x01]);
        assert_eq!(enc, vec![0x02, 0x03, 0x00, 0x80, 0x01]);
        let enc = integer_bytes(&[0x00, 0x7f]);
        assert_eq!(enc, vec![0x02, 0x01, 0x7f]);
    }

    #[test]
    fn long_form_length() {
        let body = vec![0u8; 200];
        let enc = tlv(0x04, &body);
        assert_eq!(&enc[..3], &[0x04, 0x81, 200]);
        let (t, rest) = read_tlv(&enc).unwrap();
        assert!(rest.is_empty());
        assert_eq!(t.content.len(), 200);
    }

    #[test]
    fn set_of_sorts() {
        let s = set_of(vec![seq(&[vec![1]]), seq(&[vec![0]])]);
        let t = expect_one(&s, 0x31).unwrap();
        let kids = t.children().unwrap();
        assert!(kids[0].full < kids[1].full);
    }

    #[test]
    fn truncation_is_error_not_panic() {
        assert!(read_tlv(&[0x30]).is_err());
        assert!(read_tlv(&[0x30, 0x05, 0x00]).is_err());
        assert!(read_tlv(&[0x30, 0x80]).is_err());
    }
}
