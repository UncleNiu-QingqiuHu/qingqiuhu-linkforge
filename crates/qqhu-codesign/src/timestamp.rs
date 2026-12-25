//! RFC 3161 时间戳：请求构造、响应解析、TimeStampToken 校验。
//!
//! 时间戳对象是外层签名值时长的 SHA-256（Authenticode 约定：对 SignerInfo 的
//! encryptedDigest 做摘要），返回的 TimeStampToken 作为 unsigned attribute 嵌入。

use crate::der::{self, Tlv};
use crate::{cert, CodeSignError};
use chrono::{DateTime, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};

pub const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";

/// 解析出的时间戳信息。
#[derive(Debug, Clone)]
pub struct ParsedTimestamp {
    pub gen_time: DateTime<Utc>,
    pub tsa_subject: Option<String>,
    pub hashed_message: Vec<u8>,
    pub hash_algorithm: String,
    /// token 自身签名与 TSTInfo 摘要校验是否通过
    pub token_signature_ok: bool,
    /// 时间戳的 messageImprint 是否与外层签名值匹配（由调用方填充）
    pub imprinted_ok: bool,
}

/// 获取到的时间戳 token 及解析结果。
#[derive(Debug, Clone)]
pub struct FetchedTimestamp {
    pub token_der: Vec<u8>,
    pub parsed: ParsedTimestamp,
}

fn oid_of(t: &Tlv<'_>) -> String {
    if t.tag == 0x06 {
        der::oid_to_string(t.content)
    } else {
        String::new()
    }
}

fn sha256_algid() -> Vec<u8> {
    der::seq(&[der::oid(OID_SHA256), der::null()])
}

/// 构造 TimeStampReq。
pub fn build_request(signature_value: &[u8], nonce: &[u8; 8]) -> Vec<u8> {
    let imprint = Sha256::digest(signature_value);
    der::seq(&[
        der::integer_u64(1),
        der::seq(&[sha256_algid(), der::octet_string(&imprint)]),
        der::integer_bytes(nonce),
        der::boolean(true),
    ])
}

fn strip_zero(b: &[u8]) -> &[u8] {
    let mut s = b;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    s
}

/// 解析 TimeStampResp，返回 token DER；状态非 granted(0) / grantedWithMods(1) 时报错。
pub fn parse_response(bytes: &[u8]) -> Result<Vec<u8>, CodeSignError> {
    let top = der::expect_one(bytes, 0x30).map_err(|e| CodeSignError::Timestamp(format!("TSA 响应解析失败：{e}")))?;
    let kids = top.children().map_err(|e| CodeSignError::Timestamp(e))?;
    if kids.is_empty() {
        return Err(CodeSignError::Timestamp("TSA 响应为空".into()));
    }
    let status = kids[0]
        .children()
        .ok()
        .and_then(|k| k.first().and_then(|t| t.as_u64().ok()))
        .unwrap_or(2);
    if status > 1 {
        let text = if kids[0].content.is_empty() {
            String::new()
        } else {
            // 把 statusString 或 failInfo 的可读片段带出来
            String::from_utf8_lossy(kids[0].content).chars().filter(|c| c.is_ascii_graphic() || *c == ' ').collect::<String>()
        };
        return Err(CodeSignError::Timestamp(format!(
            "TSA 拒绝签发时间戳（status={status}）：{text}"
        )));
    }
    let token = kids
        .get(1)
        .ok_or_else(|| CodeSignError::Timestamp("TSA 响应中没有时间戳 token".into()))?;
    // token 必须是 ContentInfo SEQUENCE
    if token.tag != 0x30 {
        return Err(CodeSignError::Timestamp("时间戳 token 结构异常".into()));
    }
    Ok(token.full.to_vec())
}

/// 解析并校验 TimeStampToken（PKCS#7 SignedData，eContentType=id-ct-TSTInfo）。
pub fn parse_timestamp_token(token_der: &[u8]) -> Result<ParsedTimestamp, CodeSignError> {
    let ci = der::expect_one(token_der, 0x30)
        .map_err(|e| CodeSignError::Timestamp(format!("时间戳 token 解析失败：{e}")))?;
    let ci_kids = ci.children().map_err(CodeSignError::Timestamp)?;
    if ci_kids.len() < 2 || oid_of(&ci_kids[0]) != "1.2.840.113549.1.7.2" {
        return Err(CodeSignError::Timestamp("时间戳 token 不是 SignedData".into()));
    }
    let sd = der::expect_one(ci_kids[1].content, 0x30).map_err(CodeSignError::Timestamp)?;
    let sd_kids = sd.children().map_err(CodeSignError::Timestamp)?;
    if sd_kids.len() < 4 {
        return Err(CodeSignError::Timestamp("时间戳 SignedData 字段不足".into()));
    }
    // encapContentInfo
    let eci = &sd_kids[2];
    let eci_kids = eci.children().map_err(CodeSignError::Timestamp)?;
    if eci_kids.len() < 2 {
        return Err(CodeSignError::Timestamp("时间戳 encapContentInfo 异常".into()));
    }
    let econtent_type = oid_of(&eci_kids[0]);
    if econtent_type != OID_TST_INFO {
        return Err(CodeSignError::Timestamp(format!(
            "时间戳内容类型不是 TSTInfo：{econtent_type}"
        )));
    }
    // eContent [0] EXPLICIT OCTET STRING
    let mut tst_bytes = Vec::new();
    if let Ok(inner) = eci_kids[1].children() {
        if let Some(oct) = inner.iter().find(|t| t.tag == 0x04) {
            tst_bytes = oct.content.to_vec();
        }
    }
    if tst_bytes.is_empty() {
        return Err(CodeSignError::Timestamp("时间戳 TSTInfo 为空".into()));
    }

    let tst = der::expect_one(&tst_bytes, 0x30)
        .map_err(|e| CodeSignError::Timestamp(format!("TSTInfo 解析失败：{e}")))?;
    let tst_kids = tst.children().map_err(CodeSignError::Timestamp)?;
    if tst_kids.len() < 5 {
        return Err(CodeSignError::Timestamp("TSTInfo 字段不足".into()));
    }
    // messageImprint SEQUENCE { algid, OCTET STRING }
    let mi_kids = tst_kids[2].children().map_err(CodeSignError::Timestamp)?;
    let hash_algorithm = mi_kids
        .first()
        .and_then(|a| a.children().ok())
        .and_then(|k| k.first().map(|t| oid_of(t)))
        .unwrap_or_default();
    let hashed_message = mi_kids
        .iter()
        .find(|t| t.tag == 0x04)
        .map(|t| t.content.to_vec())
        .unwrap_or_default();
    let gen_time = der::parse_asn1_time(&tst_kids[4])
        .map_err(|e| CodeSignError::Timestamp(format!("genTime 解析失败：{e}")))?;

    // 找证书与 SignerInfo 校验 token 自身签名
    let mut certs: Vec<Vec<u8>> = Vec::new();
    for t in &sd_kids[3..] {
        if t.tag == 0xA0 {
            if let Ok(kids) = t.children() {
                for c in kids {
                    if c.tag == 0x30 {
                        certs.push(c.full.to_vec());
                    }
                }
            }
        }
    }
    // 重新找 signerInfos（上面的借用写法便于复用，但避免生命周期逃逸）
    let signer_infos_set = sd_kids[3..].iter().find(|t| t.tag == 0x31);
    let mut tsa_subject = None;
    let mut token_signature_ok = false;
    if let Some(sis) = signer_infos_set {
        if let Ok(sis_kids) = sis.children() {
            if let Some(si) = sis_kids.first() {
                if let Ok(si_kids) = si.children() {
                    // version, sid, digestAlg, [0]attrs?, sigAlg, signature
                    let sid_serial = si_kids
                        .get(1)
                        .and_then(|sid| sid.children().ok())
                        .and_then(|k| k.get(1).map(|t| strip_zero(t.content).to_vec()))
                        .unwrap_or_default();
                    // 选签名者证书
                    let mut signer_cert: Option<Vec<u8>> = None;
                    for c in &certs {
                        if let Ok(info) = cert::parse_cert(c) {
                            if strip_zero(&info.serial_bytes) == sid_serial.as_slice() {
                                signer_cert = Some(c.clone());
                                break;
                            }
                        }
                    }
                    let signer_cert = signer_cert.or_else(|| certs.first().cloned());
                    if let Some(sc) = &signer_cert {
                        if let Ok(info) = cert::parse_cert(sc) {
                            tsa_subject = Some(info.subject);
                        }
                    }
                    // 签名值
                    let sig_val = si_kids
                        .iter()
                        .skip(4)
                        .find(|t| t.tag == 0x04)
                        .map(|t| t.content.to_vec())
                        .unwrap_or_default();
                    let digest_alg = si_kids
                        .get(2)
                        .and_then(|d| d.children().ok())
                        .and_then(|k| k.first().map(|t| oid_of(t)))
                        .unwrap_or_default();
                    if let (Some(sc), true) = (signer_cert.as_ref(), digest_alg == OID_SHA256) {
                        if let Some(auth) = si_kids.iter().find(|t| t.tag == 0xA0) {
                            // 重建 SET OF 已认证属性
                            let mut set_der = auth.full.to_vec();
                            set_der[0] = 0x31;
                            // 校验 messageDigest 属性 == SHA256(TSTInfo)
                            let mut md_ok = false;
                            if let Ok(attrs) = auth.children() {
                                for a in attrs {
                                    if let Ok(ak) = a.children() {
                                        if ak.len() >= 2 && oid_of(&ak[0]) == "1.2.840.113549.1.9.4" {
                                            if let Ok(vals) = ak[1].children() {
                                                if let Some(v) = vals.first() {
                                                    md_ok = v.tag == 0x04
                                                        && v.content == Sha256::digest(&tst_bytes).as_slice();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            token_signature_ok =
                                md_ok && cert::verify_rsa_sig(sc, &set_der, &sig_val);
                        } else {
                            token_signature_ok = cert::verify_rsa_sig(sc, &tst_bytes, &sig_val);
                        }
                    }
                }
            }
        }
    }

    Ok(ParsedTimestamp {
        gen_time,
        tsa_subject,
        hashed_message,
        hash_algorithm,
        token_signature_ok,
        imprinted_ok: false,
    })
}

/// 向 TSA 请求时间戳；依次尝试多个地址，全部失败才报错。
pub async fn fetch_timestamp(
    signature_value: &[u8],
    urls: &[String],
) -> Result<FetchedTimestamp, CodeSignError> {
    // reqwest 使用 rustls-no-provider，这里确保进程内有默认加密提供者（重复安装无副作用）
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| CodeSignError::Timestamp(format!("创建 HTTP 客户端失败：{e}")))?;
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce[0] &= 0x7f;
    if nonce[0] == 0 {
        nonce[0] = 1;
    }
    let body = build_request(signature_value, &nonce);

    let mut errors = Vec::new();
    for url in urls {
        let result = async {
            let resp = client
                .post(url)
                .header("Content-Type", "application/timestamp-query")
                .header("Accept", "application/timestamp-reply")
                .body(body.clone())
                .send()
                .await
                .map_err(|e| CodeSignError::Timestamp(format!("{url} 请求失败：{e}")))?;
            if !resp.status().is_success() {
                return Err(CodeSignError::Timestamp(format!(
                    "{url} 返回 HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| CodeSignError::Timestamp(format!("{url} 读取响应失败：{e}")))?;
            let token = parse_response(&bytes)?;
            let mut parsed = parse_timestamp_token(&token)?;
            let expected = Sha256::digest(signature_value);
            parsed.imprinted_ok = parsed.hashed_message == expected.as_slice();
            if !parsed.imprinted_ok {
                return Err(CodeSignError::Timestamp(format!(
                    "{url} 时间戳 messageImprint 与签名值不匹配"
                )));
            }
            if !parsed.token_signature_ok {
                return Err(CodeSignError::Timestamp(format!(
                    "{url} 时间戳 token 自身签名校验失败"
                )));
            }
            Ok(FetchedTimestamp {
                token_der: token,
                parsed,
            })
        }
        .await;
        match result {
            Ok(ts) => return Ok(ts),
            Err(e) => errors.push(e.to_string()),
        }
    }
    Err(CodeSignError::Timestamp(format!(
        "所有时间戳服务均失败：{}",
        errors.join("；")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_has_imprint() {
        let req = build_request(&[1u8; 256], &[1, 2, 3, 4, 5, 6, 7, 8]);
        let top = der::expect_one(&req, 0x30).unwrap();
        let kids = top.children().unwrap();
        assert_eq!(kids[0].as_u64().unwrap(), 1);
        let mi = kids[1].children().unwrap();
        let digest = mi.iter().find(|t| t.tag == 0x04).unwrap();
        assert_eq!(digest.content, Sha256::digest([1u8; 256]).as_slice());
    }

    #[test]
    fn rejects_bad_status() {
        // TimeStampResp { status { status=2 } }
        let resp = der::seq(&[der::seq(&[der::integer_u64(2)]), der::null()]);
        assert!(parse_response(&resp).is_err());
        let bad = vec![0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
        assert!(parse_response(&bad).is_err());
    }
}
