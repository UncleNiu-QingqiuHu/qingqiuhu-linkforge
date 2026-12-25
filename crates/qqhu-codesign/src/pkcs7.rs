//! Authenticode PKCS#7 SignedData 的组装与解析。
//!
//! 结构对齐 Windows signtool 的实际产物：外层 ContentInfo(signedData) 内嵌
//! `SpcIndirectDataContent`，已认证属性为 contentType + messageDigest + signingTime，
//! 时间戳作为 unsigned attribute（OID 1.3.6.1.4.1.311.3.3.1）嵌入。

use crate::cert::{self, algorithm_rsa_encryption, algorithm_sha256_algid};
use crate::der::{self, Tlv};
use crate::CodeSignError;
use chrono::{DateTime, Datelike, Utc};
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};

pub const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
pub const OID_SPC_PE_IMAGE_DATA: &str = "1.3.6.1.4.1.311.2.1.15";
pub const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
pub const OID_RFC3161_TIMESTAMP: &str = "1.3.6.1.4.1.311.3.3.1";
pub const OID_PKCS9_COUNTERSIGNATURE: &str = "1.2.840.113549.1.9.6";

/// signtool 实际使用的 SpcPeImageData 编码（空文件链接），逐字节对齐。
const SPC_PE_IMAGE_DATA_TEMPLATE: [u8; 25] = [
    0x30, 0x17, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f, 0x30, 0x09,
    0x03, 0x01, 0x00, 0xa0, 0x04, 0xa2, 0x02, 0x80, 0x00,
];

/// 构造 SpcIndirectDataContent。
pub fn build_spc_indirect_data(pe_digest: &[u8]) -> Vec<u8> {
    let digest_info = der::seq(&[algorithm_sha256_algid(), der::octet_string(pe_digest)]);
    der::seq(&[SPC_PE_IMAGE_DATA_TEMPLATE.to_vec(), digest_info])
}

fn asn1_time_of(dt: DateTime<Utc>) -> Vec<u8> {
    if (1950..2050).contains(&dt.year()) {
        der::utc_time(&dt.format("%y%m%d%H%M%SZ").to_string())
    } else {
        der::generalized_time(&dt.format("%Y%m%d%H%M%SZ").to_string())
    }
}

fn attr(oid: &str, values: Vec<Vec<u8>>) -> Vec<u8> {
    der::seq(&[der::oid(oid), der::set_of(values)])
}

/// 签名核心中间产物：认证属性的签名已算好，时间戳可稍后异步获取再拼装。
pub struct SignCore {
    pub spc_der: Vec<u8>,
    pub signed_attrs_set_der: Vec<u8>,
    pub signature: Vec<u8>,
}

/// 计算签名（对已认证属性集合做 SHA-256 + RSA PKCS#1 v1.5）。
pub fn sign_core(
    pe_digest: &[u8],
    signer_key: &RsaPrivateKey,
    signing_time: DateTime<Utc>,
) -> Result<SignCore, CodeSignError> {
    let spc = build_spc_indirect_data(pe_digest);
    // Authenticode 特殊约定：messageDigest 属性哈希的是 SpcIndirectDataContent 的内容
    // （去掉外层 SEQUENCE 标签与长度字段），而非完整 TLV；Windows 据此校验。
    let (spc_tlv, _) = der::read_tlv(&spc).map_err(CodeSignError::Pkcs7)?;
    let spc_hash = Sha256::digest(spc_tlv.content);
    let attrs = vec![
        attr(
            OID_CONTENT_TYPE,
            vec![der::oid(OID_SPC_INDIRECT_DATA)],
        ),
        attr(OID_MESSAGE_DIGEST, vec![der::octet_string(&spc_hash)]),
        attr(OID_SIGNING_TIME, vec![asn1_time_of(signing_time)]),
    ];
    // SET OF 需按 DER 排序；签名对象是 SET OF（0x31），嵌入时是 [0] IMPLICIT（0xA0）。
    let signed_attrs_set = der::set_of(attrs);
    let signature = cert::rsa_sign(signer_key, &signed_attrs_set)?;
    Ok(SignCore {
        spc_der: spc,
        signed_attrs_set_der: signed_attrs_set,
        signature,
    })
}

/// 把签名核心、证书链与可选的时间戳 token 组装成完整的 PKCS#7 ContentInfo DER。
pub fn assemble_pkcs7(
    core: &SignCore,
    signer_cert_der: &[u8],
    extra_certs: &[Vec<u8>],
    timestamp_token: Option<&[u8]>,
) -> Result<Vec<u8>, CodeSignError> {
    let info = cert::parse_cert(signer_cert_der)?;
    let serial_der = der::integer_bytes(&info.serial_bytes);
    let issuer_and_serial = der::seq(&[issuer_der_of(signer_cert_der)?, serial_der]);

    // [0] IMPLICIT authenticatedAttributes：把 SET OF 的标签 0x31 换成 0xA0
    let mut auth_attr = core.signed_attrs_set_der.clone();
    if auth_attr.is_empty() {
        return Err(CodeSignError::Pkcs7("已认证属性为空".into()));
    }
    auth_attr[0] = 0xA0;

    let mut signer_info = vec![
        der::integer_u64(1),
        issuer_and_serial,
        algorithm_sha256_algid(),
        auth_attr,
        algorithm_rsa_encryption(),
        der::octet_string(&core.signature),
    ];

    if let Some(token) = timestamp_token {
        let ts_attr = der::seq(&[
            der::oid(OID_RFC3161_TIMESTAMP),
            der::set(vec![token.to_vec()]),
        ]);
        // [1] IMPLICIT unsignedAttrs：内容为 Attribute 序列（此处仅一个）
        signer_info.push(der::context_constructed(1, &ts_attr));
    }

    let signer_info_der = der::seq(&signer_info);

    let mut certs = Vec::with_capacity(1 + extra_certs.len());
    certs.push(signer_cert_der.to_vec());
    certs.extend(extra_certs.iter().cloned());
    let certs_der = der::context_constructed(0, &der::concat(&certs));

    let signed_data = der::seq(&[
        der::integer_u64(1),
        der::set(vec![algorithm_sha256_algid()]),
        der::seq(&[
            der::oid(OID_SPC_INDIRECT_DATA),
            der::explicit(0, core.spc_der.clone()),
        ]),
        certs_der,
        der::set(vec![signer_info_der]),
    ]);

    Ok(der::seq(&[
        der::oid(OID_SIGNED_DATA),
        der::explicit(0, signed_data),
    ]))
}

/// 取证书的 Issuer Name DER（用于 SignerInfo 的 IssuerAndSerialNumber）。
pub fn issuer_der_of(cert_der: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| CodeSignError::Cert(format!("证书解析失败：{e}")))?;
    let issuer = cert.tbs_certificate.issuer().as_raw();
    // as_raw 返回完整的 Name（SEQUENCE）编码
    if !issuer.is_empty() {
        return Ok(issuer.to_vec());
    }
    Err(CodeSignError::Cert("证书缺少 Issuer".into()))
}

/// 解析出的签名信息。
pub struct ParsedSignature {
    pub spc_der: Vec<u8>,
    pub message_digest_attr: Vec<u8>,
    pub all_certs: Vec<Vec<u8>>,
    pub signer_cert_der: Vec<u8>,
    pub signature: Vec<u8>,
    pub signed_attrs_set_der: Vec<u8>,
    pub signature_verified: bool,
    pub content_digest_ok: bool,
    /// RFC 3161 token 的完整 ContentInfo DER
    pub timestamp_token: Option<Vec<u8>>,
    /// 是否带旧式 PKCS#9 countersignature
    pub has_legacy_countersignature: bool,
}

fn oid_of(t: &Tlv<'_>) -> String {
    if t.tag == 0x06 {
        der::oid_to_string(t.content)
    } else {
        String::new()
    }
}

fn read_oid(t: &Tlv<'_>) -> Result<String, CodeSignError> {
    if t.tag != 0x06 {
        return Err(CodeSignError::Pkcs7("期望 OID".into()));
    }
    Ok(der::oid_to_string(t.content))
}

/// 解析并校验 PKCS#7 签名（纯密码学校验，不涉及系统信任链）。
pub fn parse_and_verify(pkcs7_der: &[u8], pe_digest: &[u8]) -> Result<ParsedSignature, CodeSignError> {
    let content_info = der::expect_one(pkcs7_der, 0x30).map_err(CodeSignError::Pkcs7)?;
    let ci_kids = content_info.children().map_err(CodeSignError::Pkcs7)?;
    if ci_kids.len() < 2 || read_oid(&ci_kids[0])? != OID_SIGNED_DATA {
        return Err(CodeSignError::Pkcs7("不是 PKCS#7 SignedData".into()));
    }
    if ci_kids[1].tag != 0xA0 {
        return Err(CodeSignError::Pkcs7("SignedData 外层缺少 [0]".into()));
    }
    let sd = if ci_kids[1].content.len() >= 2 {
        der::expect_one(ci_kids[1].content, 0x30).map_err(CodeSignError::Pkcs7)?
    } else {
        return Err(CodeSignError::Pkcs7("SignedData 为空".into()));
    };
    let sd_kids = sd.children().map_err(CodeSignError::Pkcs7)?;
    if sd_kids.len() < 4 {
        return Err(CodeSignError::Pkcs7("SignedData 字段不足".into()));
    }

    // encapContentInfo
    let eci = &sd_kids[2];
    if eci.tag != 0x30 {
        return Err(CodeSignError::Pkcs7("encapContentInfo 结构异常".into()));
    }
    let eci_kids = eci.children().map_err(CodeSignError::Pkcs7)?;
    if eci_kids.len() < 2 || read_oid(&eci_kids[0])? != OID_SPC_INDIRECT_DATA {
        return Err(CodeSignError::Pkcs7(
            "签名内容不是 Authenticode（SpcIndirectData）".into(),
        ));
    }
    let spc_der = if eci_kids[1].tag == 0xA0 {
        eci_kids[1]
            .children()
            .map_err(CodeSignError::Pkcs7)?
            .first()
            .map(|t| t.full.to_vec())
            .ok_or_else(|| CodeSignError::Pkcs7("SpcIndirectData 为空".into()))?
    } else {
        eci_kids[1].full.to_vec()
    };

    // certificates [0] IMPLICIT
    let mut certs = Vec::new();
    let mut signer_infos: Option<&Tlv<'_>> = None;
    for t in &sd_kids[3..] {
        if t.tag == 0xA0 {
            for c in t.children().map_err(CodeSignError::Pkcs7)? {
                if c.tag == 0x30 {
                    certs.push(c.full.to_vec());
                }
            }
        } else if t.tag == 0x31 {
            signer_infos = Some(t);
        }
    }
    let signer_infos = signer_infos.ok_or_else(|| CodeSignError::Pkcs7("缺少 signerInfos".into()))?;
    let si = signer_infos
        .children()
        .map_err(CodeSignError::Pkcs7)?
        .into_iter()
        .next()
        .ok_or_else(|| CodeSignError::Pkcs7("signerInfos 为空".into()))?;
    let si_kids = si.children().map_err(CodeSignError::Pkcs7)?;
    if si_kids.len() < 5 {
        return Err(CodeSignError::Pkcs7("SignerInfo 字段不足".into()));
    }
    // version, sid, digestAlgorithm, [0] authAttrs, digestEncryptionAlgorithm, encryptedDigest, [[1] unauthAttrs]
    let sid = &si_kids[1];
    let sid_kids = sid.children().map_err(CodeSignError::Pkcs7)?;
    if sid_kids.len() < 2 {
        return Err(CodeSignError::Pkcs7("IssuerAndSerialNumber 结构异常".into()));
    }
    let sid_serial = &sid_kids[1];
    let auth = &si_kids[3];
    if auth.tag != 0xA0 {
        return Err(CodeSignError::Pkcs7("缺少已认证属性".into()));
    }
    // 重建用于验签的 SET OF（标签改回 0x31）
    let mut auth_set = auth.full.to_vec();
    auth_set[0] = 0x31;

    let sig_octets = si_kids
        .iter()
        .skip(4)
        .find(|t| t.tag == 0x04)
        .ok_or_else(|| CodeSignError::Pkcs7("缺少签名值".into()))?;
    let signature = sig_octets.content.to_vec();

    // 从已认证属性取 messageDigest
    let mut message_digest_attr = Vec::new();
    for a in auth.children().map_err(CodeSignError::Pkcs7)? {
        let ak = a.children().map_err(CodeSignError::Pkcs7)?;
        if ak.len() < 2 {
            continue;
        }
        if oid_of(&ak[0]) == OID_MESSAGE_DIGEST {
            if let Some(v) = ak[1].children().map_err(CodeSignError::Pkcs7)?.first() {
                if v.tag == 0x04 {
                    message_digest_attr = v.content.to_vec();
                }
            }
        }
    }
    if message_digest_attr.is_empty() {
        return Err(CodeSignError::Pkcs7("缺少 messageDigest 属性".into()));
    }

    // 找签名者证书：按 serial 匹配，找不到再退回第一张
    let serial_raw = strip_leading_zero(sid_serial.content);
    let mut signer_cert: Option<&Vec<u8>> = None;
    for c in &certs {
        if let Ok(ci) = cert::parse_cert(c) {
            if strip_leading_zero(&ci.serial_bytes) == serial_raw {
                signer_cert = Some(c);
                break;
            }
        }
    }
    let signer_cert = signer_cert
        .or_else(|| certs.first())
        .ok_or_else(|| CodeSignError::Pkcs7("签名中不含证书".into()))?
        .clone();

    // 密码学校验：签名值 + messageDigest 与 SpcIndirectData 一致 + 与 PE 摘要一致
    let signature_verified = cert::verify_rsa_sig(&signer_cert, &auth_set, &signature);
    let spc_hash = spc_content_hash(&spc_der)?;
    let content_digest_ok = spc_hash.as_slice() == message_digest_attr.as_slice();

    // 从 SpcIndirectDataContent 取出其中声明的 PE 摘要并比对
    let declared_pe_digest = extract_spc_digest(&spc_der).unwrap_or_default();
    let pe_digest_matches = declared_pe_digest == pe_digest;
    let signature_verified = signature_verified && pe_digest_matches;

    // unsigned attributes：找 RFC3161 token 或旧式 countersignature
    let mut timestamp_token = None;
    let mut has_legacy_countersignature = false;
    if let Some(unauth) = si_kids.iter().find(|t| t.tag == 0xA1) {
        for a in unauth.children().map_err(CodeSignError::Pkcs7)? {
            let ak = a.children().map_err(CodeSignError::Pkcs7)?;
            if ak.len() < 2 {
                continue;
            }
            let oid = oid_of(&ak[0]);
            if oid == OID_RFC3161_TIMESTAMP {
                if let Some(v) = ak[1].children().map_err(CodeSignError::Pkcs7)?.first() {
                    timestamp_token = Some(v.full.to_vec());
                }
            } else if oid == OID_PKCS9_COUNTERSIGNATURE {
                has_legacy_countersignature = true;
            }
        }
    }

    Ok(ParsedSignature {
        spc_der,
        message_digest_attr,
        all_certs: certs,
        signer_cert_der: signer_cert,
        signature,
        signed_attrs_set_der: auth_set,
        signature_verified,
        content_digest_ok,
        timestamp_token,
        has_legacy_countersignature,
    })
}

fn strip_leading_zero(b: &[u8]) -> &[u8] {
    let mut s = b;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    s
}

/// SpcIndirectDataContent 的内容（去掉外层 TLV 头）的 SHA-256，用于 messageDigest 属性比对。
pub fn spc_content_hash(spc_der: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let (t, _) = der::read_tlv(spc_der).map_err(CodeSignError::Pkcs7)?;
    Ok(Sha256::digest(t.content).to_vec())
}

/// 从 SpcIndirectDataContent 中提取声明的 PE 摘要（DigestInfo 的 OCTET STRING）。
pub fn extract_spc_digest(spc_der: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let top = der::expect_one(spc_der, 0x30).map_err(CodeSignError::Pkcs7)?;
    let kids = top.children().map_err(CodeSignError::Pkcs7)?;
    if kids.len() < 2 {
        return Err(CodeSignError::Pkcs7("SpcIndirectDataContent 字段不足".into()));
    }
    let digest_info = &kids[1];
    let di_kids = digest_info.children().map_err(CodeSignError::Pkcs7)?;
    let octets = di_kids
        .iter()
        .find(|t| t.tag == 0x04)
        .ok_or_else(|| CodeSignError::Pkcs7("SpcIndirectData 缺少摘要".into()))?;
    Ok(octets.content.to_vec())
}

/// 解析时间戳 token（转调 timestamp 模块），供验签展示。
pub fn timestamp_from_unsigned(
    token_der: &[u8],
) -> Result<crate::timestamp::ParsedTimestamp, CodeSignError> {
    crate::timestamp::parse_timestamp_token(token_der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CaSpec, IdentitySpec};

    fn make_chain() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let ca = cert::generate_ca(&CaSpec {
            common_name: "测试根 CA".into(),
            organization: Some("Qingqiuhu".into()),
            organizational_unit: None,
            country: Some("CN".into()),
            state: None,
            locality: None,
            validity_days: Some(365),
            key_bits: Some(2048),
        })
        .unwrap();
        let leaf = cert::issue_identity(
            &IdentitySpec {
                ca_id: None,
                common_name: "测试数字签名".into(),
                organization: Some("Qingqiuhu".into()),
                organizational_unit: None,
                country: Some("CN".into()),
                validity_days: Some(365),
                key_bits: Some(2048),
            },
            &ca.cert_der,
            &ca.key_pkcs8_der,
        )
        .unwrap();
        (ca.cert_der, leaf.cert_der, leaf.key_pkcs8_der, vec![])
    }

    #[test]
    fn spc_matches_signtool_template_shape() {
        let digest = [0x11u8; 32];
        let spc = build_spc_indirect_data(&digest);
        // 与 signtool 一致的 25 字节开头
        assert_eq!(&spc[2..2 + 25], &SPC_PE_IMAGE_DATA_TEMPLATE);
        assert_eq!(extract_spc_digest(&spc).unwrap(), digest);
    }

    #[test]
    fn build_and_parse_roundtrip() {
        let (ca_cert, leaf_cert, leaf_key_der, _) = make_chain();
        let leaf_key = cert::load_private_key(&leaf_key_der).unwrap();
        let pe_digest = [0x42u8; 32];
        let core = sign_core(&pe_digest, &leaf_key, Utc::now()).unwrap();
        let pkcs7 = assemble_pkcs7(&core, &leaf_cert, &[ca_cert], None).unwrap();
        let parsed = parse_and_verify(&pkcs7, &pe_digest).unwrap();
        assert!(parsed.signature_verified);
        assert!(parsed.content_digest_ok);
        assert_eq!(parsed.signer_cert_der, leaf_cert);
        assert_eq!(parsed.all_certs.len(), 2);
        assert!(parsed.timestamp_token.is_none());

        // 篡改 PE 摘要应失败
        let bad = parse_and_verify(&pkcs7, &[0x43u8; 32]).unwrap();
        assert!(!bad.signature_verified);
    }

    #[test]
    fn tampered_signature_fails() {
        let (ca_cert, leaf_cert, leaf_key_der, _) = make_chain();
        let leaf_key = cert::load_private_key(&leaf_key_der).unwrap();
        let pe_digest = [0x01u8; 32];
        let core = sign_core(&pe_digest, &leaf_key, Utc::now()).unwrap();
        let mut pkcs7 = assemble_pkcs7(&core, &leaf_cert, &[ca_cert], None).unwrap();
        // 改签名值附近的一个字节
        let pos = pkcs7.len() - 20;
        pkcs7[pos] ^= 0xff;
        let parsed = parse_and_verify(&pkcs7, &pe_digest).unwrap();
        assert!(!parsed.signature_verified);
    }
}
