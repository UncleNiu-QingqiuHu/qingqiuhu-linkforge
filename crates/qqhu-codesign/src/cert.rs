//! 数字签名证书：RSA 密钥生成、X.509 证书构造、证书解析、PFX 读写。
//!
//! 证书直接按 X.509 v3 DER 结构手工编码，不依赖 OpenSSL / C 库；
//! 签名算法固定为 sha256WithRSAEncryption，保证 Windows Authenticode 全版本兼容。

use crate::der;
use crate::model::{CaSpec, IdentitySpec};
use crate::CodeSignError;
use chrono::{DateTime, Duration, Utc};
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha256 as Sha256Digest};

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_COMMON_NAME: &str = "2.5.4.3";
const OID_COUNTRY: &str = "2.5.4.6";
const OID_LOCALITY: &str = "2.5.4.7";
const OID_STATE: &str = "2.5.4.8";
const OID_ORGANIZATION: &str = "2.5.4.10";
const OID_ORG_UNIT: &str = "2.5.4.11";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_SUBJECT_KEY_ID: &str = "2.5.29.14";
const OID_AUTHORITY_KEY_ID: &str = "2.5.29.35";
/// Extended Key Usage: Code Signing（1.3.6.1.5.5.7.3.3）
pub const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";

/// 生成好的证书材料。
pub struct CertMaterial {
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
    /// 证书的 Subject 字段 DER（用于下一级证书的 Issuer）
    pub subject_der: Vec<u8>,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub fingerprint: String,
    pub key_algorithm: String,
    pub key_bits: u32,
    pub is_ca: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// 从 DER 解析出的证书摘要信息。
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub der: Vec<u8>,
    pub subject: String,
    pub issuer: String,
    pub subject_der: Vec<u8>,
    pub issuer_der: Vec<u8>,
    pub serial_bytes: Vec<u8>,
    pub serial: String,
    pub fingerprint: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub is_ca: bool,
    pub key_bits: u32,
    pub key_algorithm: String,
    /// 是否带有 Code Signing EKU
    pub has_code_signing_eku: bool,
    /// SPKI DER
    pub spki_der: Vec<u8>,
}

pub fn format_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn algorithm_sha256_rsa() -> Vec<u8> {
    der::seq(&[der::oid(OID_SHA256_WITH_RSA), der::null()])
}

fn algorithm_sha256() -> Vec<u8> {
    der::seq(&[der::oid("2.16.840.1.101.3.4.2.1"), der::null()])
}

pub fn algorithm_rsa_encryption() -> Vec<u8> {
    der::seq(&[der::oid(OID_RSA_ENCRYPTION), der::null()])
}

pub fn algorithm_sha256_algid() -> Vec<u8> {
    algorithm_sha256()
}

fn is_printable(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?')
        })
}

fn encode_string(s: &str, force_printable: bool) -> Vec<u8> {
    if force_printable || is_printable(s) {
        der::printable_string(s)
    } else {
        der::utf8_string(s)
    }
}

fn rdn(oid: &str, value: &str, force_printable: bool) -> Vec<u8> {
    der::set(vec![der::seq(vec![der::oid(oid), encode_string(value, force_printable)])])
}

fn name_der(
    cn: &str,
    org: Option<&str>,
    ou: Option<&str>,
    country: Option<&str>,
    state: Option<&str>,
    locality: Option<&str>,
) -> Vec<u8> {
    let mut rdns = Vec::new();
    if let Some(c) = country.map(str::trim).filter(|s| !s.is_empty()) {
        rdns.push(rdn(OID_COUNTRY, &c.to_ascii_uppercase(), true));
    }
    if let Some(v) = state.map(str::trim).filter(|s| !s.is_empty()) {
        rdns.push(rdn(OID_STATE, v, false));
    }
    if let Some(v) = locality.map(str::trim).filter(|s| !s.is_empty()) {
        rdns.push(rdn(OID_LOCALITY, v, false));
    }
    if let Some(v) = org.map(str::trim).filter(|s| !s.is_empty()) {
        rdns.push(rdn(OID_ORGANIZATION, v, false));
    }
    if let Some(v) = ou.map(str::trim).filter(|s| !s.is_empty()) {
        rdns.push(rdn(OID_ORG_UNIT, v, false));
    }
    rdns.push(rdn(OID_COMMON_NAME, cn.trim(), false));
    der::seq(&rdns)
}

fn asn1_time(dt: DateTime<Utc>) -> Vec<u8> {
    use chrono::Datelike;
    let year = dt.year();
    if (1950..2050).contains(&year) {
        der::utc_time(&dt.format("%y%m%d%H%M%SZ").to_string())
    } else {
        der::generalized_time(&dt.format("%Y%m%d%H%M%SZ").to_string())
    }
}

fn random_serial() -> [u8; 16] {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 0x01;
    }
    bytes
}

/// SKI：对 SubjectPublicKeyInfo 的 BIT STRING 内容（不含 unused bits 字节）做 SHA-1。
fn subject_key_id(spki_der: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let spki = der::expect_one(spki_der, 0x30).map_err(CodeSignError::Cert)?;
    let kids = spki.children().map_err(CodeSignError::Cert)?;
    if kids.len() < 2 || kids[1].tag != 0x03 || kids[1].content.is_empty() {
        return Err(CodeSignError::Cert("证书公钥结构无效".into()));
    }
    let hash = Sha1::digest(&kids[1].content[1..]);
    Ok(hash.to_vec())
}

fn extension(oid: &str, critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut items = vec![der::oid(oid)];
    if critical {
        items.push(der::boolean(true));
    }
    items.push(der::octet_string(&value));
    der::seq(&items)
}

fn key_usage_bits(byte: u8, unused: u8) -> Vec<u8> {
    // KeyUsage 是命名位串：把最高位起的位置映射到字节高位。
    // digitalSignature -> 0x80 unused=7 ; keyCertSign|cRLSign -> byte 0x06 unused=1
    der::bit_string(&[byte], unused)
}

/// 生成 RSA 私钥并返回 PKCS#8 DER。
pub fn generate_rsa_key(bits: u32) -> Result<(RsaPrivateKey, Vec<u8>), CodeSignError> {
    use rand::rngs::OsRng;
    let mut rng = OsRng;
    let key = RsaPrivateKey::new(&mut rng, bits as usize)
        .map_err(|e| CodeSignError::Crypto(format!("RSA 密钥生成失败：{e}")))?;
    let doc = key
        .to_pkcs8_der()
        .map_err(|e| CodeSignError::Crypto(format!("私钥编码失败：{e}")))?;
    Ok((key, doc.as_bytes().to_vec()))
}

pub fn load_private_key(pkcs8_der: &[u8]) -> Result<RsaPrivateKey, CodeSignError> {
    RsaPrivateKey::from_pkcs8_der(pkcs8_der)
        .map_err(|e| CodeSignError::Crypto(format!("私钥解析失败：{e}")))
}

pub fn rsa_sign(key: &RsaPrivateKey, message: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let digest = Sha256Digest::digest(message);
    key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
        .map_err(|e| CodeSignError::Crypto(format!("RSA 签名失败：{e}")))
}

pub fn rsa_verify(public_key: &RsaPublicKey, message: &[u8], signature: &[u8]) -> bool {
    let digest = Sha256Digest::digest(message);
    public_key
        .verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature)
        .is_ok()
}

/// 构造证书的 TBS 并签名。
#[allow(clippy::too_many_arguments)]
fn build_cert(
    subject_der: Vec<u8>,
    issuer_der: Vec<u8>,
    subject_cn: &str,
    _org: Option<&str>,
    _ou: Option<&str>,
    _country: Option<&str>,
    _state: Option<&str>,
    _locality: Option<&str>,
    subject_key: &RsaPrivateKey,
    issuer_key: &RsaPrivateKey,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    is_ca: bool,
    issuer_ski: Option<Vec<u8>>,
) -> Result<CertMaterial, CodeSignError> {
    let public = RsaPublicKey::from(subject_key);
    let spki_der = public
        .to_public_key_der()
        .map_err(|e| CodeSignError::Crypto(format!("公钥编码失败：{e}")))?
        .as_bytes()
        .to_vec();
    let ski = subject_key_id(&spki_der)?;

    let mut exts = Vec::new();
    if is_ca {
        exts.push(extension(
            OID_BASIC_CONSTRAINTS,
            true,
            der::seq(&[der::boolean(true)]),
        ));
        exts.push(extension(OID_KEY_USAGE, true, key_usage_bits(0x06, 1)));
    } else {
        exts.push(extension(OID_BASIC_CONSTRAINTS, true, der::seq(&[])));
        exts.push(extension(OID_KEY_USAGE, true, key_usage_bits(0x80, 7)));
        exts.push(extension(
            OID_EXT_KEY_USAGE,
            false,
            der::seq(&[der::oid(OID_EKU_CODE_SIGNING)]),
        ));
    }
    exts.push(extension(
        OID_SUBJECT_KEY_ID,
        false,
        der::octet_string(&ski),
    ));
    if let Some(aki) = issuer_ski {
        // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT KeyIdentifier }
        exts.push(extension(
            OID_AUTHORITY_KEY_ID,
            false,
            der::seq(&[der::context_primitive(0, &aki)]),
        ));
    }

    let _ = subject_cn;
    let serial = random_serial();
    let serial_der = der::integer_bytes(&serial);
    let serial_hex: String = serial.iter().map(|b| format!("{b:02X}")).collect();

    let validity = der::seq(&[asn1_time(not_before), asn1_time(not_after)]);

    let tbs = der::seq(&[
        der::explicit(0, der::integer_u64(2)),
        serial_der,
        algorithm_sha256_rsa(),
        issuer_der,
        validity,
        subject_der,
        spki_der.clone(),
        der::tlv(0xA3, &der::seq(&exts)),
    ]);

    let signature = rsa_sign(issuer_key, &tbs)?;
    let cert_der = der::seq(&[
        tbs,
        algorithm_sha256_rsa(),
        der::bit_string(&signature, 0),
    ]);

    let info = parse_cert(&cert_der)?;
    Ok(CertMaterial {
        cert_der,
        key_pkcs8_der: subject_key
            .to_pkcs8_der()
            .map_err(|e| CodeSignError::Crypto(format!("私钥编码失败：{e}")))?
            .as_bytes()
            .to_vec(),
        subject_der: info.subject_der,
        subject: info.subject,
        issuer: info.issuer,
        serial: serial_hex,
        fingerprint: info.fingerprint,
        key_algorithm: info.key_algorithm,
        key_bits: info.key_bits,
        is_ca,
        not_before,
        not_after,
    })
}

/// 生成自签根 CA。
pub fn generate_ca(spec: &CaSpec) -> Result<CertMaterial, CodeSignError> {
    let (days, bits) = crate::model::validate_ca(spec).map_err(CodeSignError::Invalid)?;
    let name = name_der(
        &spec.common_name,
        spec.organization.as_deref(),
        spec.organizational_unit.as_deref(),
        spec.country.as_deref(),
        spec.state.as_deref(),
        spec.locality.as_deref(),
    );
    let (key, _) = generate_rsa_key(bits)?;
    let now = Utc::now();
    let not_before = now - Duration::minutes(5);
    let not_after = not_before + Duration::days(days as i64);
    // 根 CA 的 AKI 与 SKI 一致，方便链构建。
    let public = RsaPublicKey::from(&key);
    let spki_der = public
        .to_public_key_der()
        .map_err(|e| CodeSignError::Crypto(format!("公钥编码失败：{e}")))?
        .as_bytes()
        .to_vec();
    let ski = subject_key_id(&spki_der)?;
    build_cert(
        name.clone(),
        name,
        &spec.common_name,
        spec.organization.as_deref(),
        spec.organizational_unit.as_deref(),
        spec.country.as_deref(),
        spec.state.as_deref(),
        spec.locality.as_deref(),
        &key,
        &key,
        not_before,
        not_after,
        true,
        Some(ski),
    )
}

/// 用已加载的 CA 证书与私钥签发数字签名叶证书。
pub fn issue_identity(
    spec: &IdentitySpec,
    ca_cert_der: &[u8],
    ca_key_pkcs8_der: &[u8],
) -> Result<CertMaterial, CodeSignError> {
    let (days, bits) = crate::model::validate_identity(spec).map_err(CodeSignError::Invalid)?;
    let ca_info = parse_cert(ca_cert_der)?;
    if !ca_info.is_ca {
        return Err(CodeSignError::Cert("所选证书不是 CA，不能用于签发。".into()));
    }
    let ca_key = load_private_key(ca_key_pkcs8_der)?;
    let subject = name_der(
        &spec.common_name,
        spec.organization.as_deref(),
        spec.organizational_unit.as_deref(),
        spec.country.as_deref(),
        None,
        None,
    );
    let ca_spki = ca_info.spki_der.clone();
    let ca_ski = subject_key_id(&ca_spki)?;
    let (key, _) = generate_rsa_key(bits)?;
    let now = Utc::now();
    let not_before = now - Duration::minutes(5);
    let not_after = not_before + Duration::days(days as i64);
    build_cert(
        subject,
        ca_info.subject_der,
        &spec.common_name,
        spec.organization.as_deref(),
        spec.organizational_unit.as_deref(),
        spec.country.as_deref(),
        None,
        None,
        &key,
        &ca_key,
        not_before,
        not_after,
        false,
        Some(ca_ski),
    )
}

/// 解析证书 DER，返回摘要信息。
pub fn parse_cert(der_bytes: &[u8]) -> Result<CertInfo, CodeSignError> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der_bytes)
        .map_err(|e| CodeSignError::Cert(format!("证书解析失败：{e}")))?;
    let tbs = &cert.tbs_certificate;
    let subject_der = tbs.subject().as_raw().to_vec();
    let issuer_der = tbs.issuer().as_raw().to_vec();
    let serial_bytes = tbs.raw_serial().to_vec();
    let not_before = x509_time_to_utc(tbs.validity().not_before.timestamp())
        .ok_or_else(|| CodeSignError::Cert("证书生效时间无效".into()))?;
    let not_after = x509_time_to_utc(tbs.validity().not_after.timestamp())
        .ok_or_else(|| CodeSignError::Cert("证书到期时间无效".into()))?;
    let key_bits = match tbs.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => rsa.key_size() as u32,
        Ok(x509_parser::public_key::PublicKey::EC(_)) => 256,
        Ok(x509_parser::public_key::PublicKey::DSA(dsa)) => dsa_key_bits(dsa),
        _ => 0,
    };
    let raw_alg = tbs.public_key().algorithm.algorithm.to_id_string();
    let key_algorithm = if raw_alg.to_ascii_lowercase().contains("rsa") || raw_alg == "1.2.840.113549.1.1.1" {
        format!("RSA-{key_bits}")
    } else {
        raw_alg
    };
    let has_code_signing_eku = tbs
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|eku| {
            eku.value.code_signing
                || eku
                    .value
                    .other
                    .iter()
                    .any(|o| o.to_id_string() == OID_EKU_CODE_SIGNING)
        })
        .unwrap_or(false);
    let serial: String = tbs
        .raw_serial()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    Ok(CertInfo {
        der: der_bytes.to_vec(),
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        subject_der,
        issuer_der,
        serial_bytes,
        serial,
        fingerprint: format_fingerprint(der_bytes),
        not_before,
        not_after,
        is_ca: cert.is_ca(),
        key_bits,
        key_algorithm,
        has_code_signing_eku,
        spki_der: tbs.public_key().raw.to_vec(),
    })
}

fn dsa_key_bits(raw: &[u8]) -> u32 {
    let Ok(top) = der::read_tlv(raw) else { return 0 };
    let Ok(kids) = top.0.children() else { return 0 };
    kids.iter()
        .filter(|k| k.tag == 0x02)
        .map(|k| {
            let first = k.content.iter().position(|&b| b != 0).unwrap_or(k.content.len());
            if first >= k.content.len() {
                0
            } else {
                ((k.content.len() - first - 1) * 8
                    + (8 - k.content[first].leading_zeros() as usize)) as u32
            }
        })
        .max()
        .unwrap_or(0)
}

fn x509_time_to_utc(ts: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(ts, 0)
}

/// 从证书取 RSA 公钥。
pub fn rsa_public_from_cert(cert_der: &[u8]) -> Result<RsaPublicKey, CodeSignError> {
    let info = parse_cert(cert_der)?;
    RsaPublicKey::from_public_key_der(&info.spki_der)
        .map_err(|e| CodeSignError::Cert(format!("证书公钥解析失败：{e}")))
}

/// 打包加密 PKCS#12（私钥 + 证书 + 可选证书链）。
pub fn to_pfx(
    cert_der: &[u8],
    key_pkcs8_der: &[u8],
    chain: &[Vec<u8>],
    password: &str,
    friendly_name: &str,
) -> Result<Vec<u8>, CodeSignError> {
    let chain_refs: Vec<&[u8]> = chain.iter().map(|c| c.as_slice()).collect();
    let pfx = p12::PFX::new_with_cas(cert_der, key_pkcs8_der, &chain_refs, password, friendly_name)
        .ok_or_else(|| CodeSignError::Crypto("PKCS#12 打包失败".into()))?;
    Ok(pfx.to_der())
}

/// 解析 PKCS#12，返回（证书列表，私钥 PKCS#8 DER 列表）。
pub fn parse_pfx(bytes: &[u8], password: &str) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), CodeSignError> {
    let pfx = p12::PFX::parse(bytes)
        .map_err(|e| CodeSignError::Cert(format!("PKCS#12 解析失败：{e}")))?;
    if !pfx.verify_mac(password) {
        return Err(CodeSignError::Cert(
            "PKCS#12 口令不正确，或文件使用了当前不支持的加密算法（仅支持 3DES/RC2 的旧式 PBE）".into(),
        ));
    }
    let certs = pfx
        .cert_bags(password)
        .map_err(|e| CodeSignError::Cert(format!("PKCS#12 证书提取失败：{e}")))?;
    let keys = pfx
        .key_bags(password)
        .map_err(|e| CodeSignError::Cert(format!("PKCS#12 私钥提取失败：{e}")))?;
    if certs.is_empty() {
        return Err(CodeSignError::Cert("PKCS#12 中未找到证书".into()));
    }
    if keys.is_empty() {
        return Err(CodeSignError::Cert("PKCS#12 中未找到私钥".into()));
    }
    Ok((certs, keys))
}

/// 从导入的证书集合中找出与私钥匹配的叶证书，并返回（叶证书、中间证书链）。
pub fn pick_leaf_cert(
    certs: &[Vec<u8>],
    key_pkcs8_der: &[u8],
) -> Result<(Vec<u8>, Vec<Vec<u8>>), CodeSignError> {
    let key = load_private_key(key_pkcs8_der)?;
    let key_pub = RsaPublicKey::from(&key)
        .to_public_key_der()
        .map_err(|e| CodeSignError::Crypto(format!("公钥编码失败：{e}")))?
        .as_bytes()
        .to_vec();

    let mut leaf: Option<Vec<u8>> = None;
    let mut others = Vec::new();
    for c in certs {
        let info = parse_cert(c)?;
        if leaf.is_none() && info.spki_der == key_pub {
            leaf = Some(c.clone());
        } else {
            others.push(c.clone());
        }
    }
    let leaf = leaf.ok_or_else(|| {
        CodeSignError::Cert("PKCS#12 中没有与私钥匹配的证书".into())
    })?;
    let leaf_info = parse_cert(&leaf)?;
    if !leaf_info.has_code_signing_eku && !leaf_info.is_ca {
        // 明确提示：没有 Code Signing EKU 的证书在 Windows 上不能用于 Authenticode
        return Err(CodeSignError::Cert(
            "该证书不含 Code Signing 扩展密钥用法（EKU 1.3.6.1.5.5.7.3.3），不能用于数字签名。".into(),
        ));
    }
    Ok((leaf, others))
}

/// 供测试与外部使用的公钥验证辅助。
pub fn verify_rsa_sig(cert_der: &[u8], message: &[u8], sig: &[u8]) -> bool {
    match rsa_public_from_cert(cert_der) {
        Ok(pk) => rsa_verify(&pk, message, sig),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca_spec() -> CaSpec {
        CaSpec {
            common_name: "青丘湖数字签名根 CA".into(),
            organization: Some("Qingqiuhu".into()),
            organizational_unit: Some("IT".into()),
            country: Some("CN".into()),
            state: None,
            locality: None,
            validity_days: Some(3650),
            key_bits: Some(2048),
        }
    }

    fn leaf_spec(ca_id: &str) -> IdentitySpec {
        IdentitySpec {
            ca_id: Some(ca_id.into()),
            common_name: "青丘湖 Linkforge 数字签名".into(),
            organization: Some("Qingqiuhu".into()),
            organizational_unit: None,
            country: Some("CN".into()),
            validity_days: Some(730),
            key_bits: Some(2048),
        }
    }

    #[test]
    fn ca_and_leaf_are_valid_rsa_chain() {
        let ca = generate_ca(&ca_spec()).unwrap();
        let info = parse_cert(&ca.cert_der).unwrap();
        assert!(info.is_ca);
        assert!(!info.has_code_signing_eku);
        assert_eq!(ca.key_algorithm, "RSA-2048");
        assert_eq!(ca.key_bits, 2048);

        let leaf = issue_identity(&leaf_spec("ca1"), &ca.cert_der, &ca.key_pkcs8_der).unwrap();
        let linfo = parse_cert(&leaf.cert_der).unwrap();
        assert!(!linfo.is_ca);
        assert!(linfo.has_code_signing_eku);
        assert_eq!(linfo.issuer, info.subject);

        // 叶证书签名可用 CA 公钥验证
        let ca_pub = rsa_public_from_cert(&ca.cert_der).unwrap();
        let tbs = {
            let cert = der::expect_one(&leaf.cert_der, 0x30).unwrap();
            let kids = cert.children().unwrap();
            kids[0].full.to_vec()
        };
        let sig = {
            let cert = der::expect_one(&leaf.cert_der, 0x30).unwrap();
            let kids = cert.children().unwrap();
            kids[2].content[1..].to_vec()
        };
        assert!(rsa_verify(&ca_pub, &tbs, &sig));
    }

    #[test]
    fn pfx_roundtrip_and_key_match() {
        let ca = generate_ca(&ca_spec()).unwrap();
        let leaf = issue_identity(&leaf_spec("ca1"), &ca.cert_der, &ca.key_pkcs8_der).unwrap();
        let pfx = to_pfx(
            &leaf.cert_der,
            &leaf.key_pkcs8_der,
            &[ca.cert_der.clone()],
            "pass1234",
            "qqhu",
        )
        .unwrap();
        assert!(parse_pfx(&pfx, "wrong").is_err());
        let (certs, keys) = parse_pfx(&pfx, "pass1234").unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(keys.len(), 1);
        let (picked, chain) = pick_leaf_cert(&certs, &keys[0]).unwrap();
        assert_eq!(picked, leaf.cert_der);
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn fingerprint_is_colon_separated() {
        let fp = format_fingerprint(&[0xab, 0xcd]);
        assert_eq!(fp.len(), 95);
        assert_eq!(fp.split(':').count(), 32);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ':'));
    }

    #[test]
    fn parses_der_time() {
        let t = der::utc_time("260101000000Z");
        let (tlv, _) = der::read_tlv(&t).unwrap();
        let dt = der::parse_asn1_time(&tlv).unwrap();
        assert_eq!(dt.format("%Y-%m-%d").to_string(), "2026-01-01");
    }
}
