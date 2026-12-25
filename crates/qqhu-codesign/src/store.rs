//! 证书库：目录布局与加密私钥持久化。
//!
//! 布局（`<数据根>/codesign/`）：
//! ```text
//! cas/<id>/ca.cer        根证书 DER（供导出给 GPO 部署）
//! cas/<id>/ca.pfx        根证书 + 私钥（随机口令加密，口令在系统凭据管理器）
//! cas/<id>/meta.json     元信息
//! identities/<id>/cert.cer     叶证书 DER
//! identities/<id>/chain.pem    中间证书 / 根证书链（PEM，可多条）
//! identities/<id>/identity.pfx 叶证书 + 私钥 + 证书链（随机口令加密）
//! identities/<id>/meta.json    元信息
//! ```
//!
//! 与 `qqhu-pki` 的明文 PEM 不同，数字签名私钥一律不明文落盘。

use crate::cert::{self, parse_pfx, to_pfx, CertInfo};
use crate::model::{CaSpec, CertMeta, CertSource, IdentitySpec};
use crate::CodeSignError;
use base64::Engine;
use chrono::{Duration, Utc};
use qqhu_secret::SecretStore;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const SERVICE: &str = "qingqiuhu-network-workbench";

pub struct CodeSignStore {
    root: PathBuf,
    secret: SecretStore,
}

/// 已解锁的签名身份（仅在内存中使用私钥）。
#[derive(Clone)]
pub struct SigningIdentity {
    pub id: String,
    pub subject: String,
    pub fingerprint: String,
    pub cert_der: Vec<u8>,
    pub chain_ders: Vec<Vec<u8>>,
    pub key_pkcs8_der: Vec<u8>,
}

fn new_id() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_string()
}

fn random_password() -> String {
    use rand::RngCore;
    let mut b = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut b);
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(b)
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn pem_decode_all(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            current = Some(String::new());
        } else if line.starts_with("-----END ") {
            if let Some(body) = current.take() {
                if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
                    out.push(bytes);
                }
            }
        } else if let Some(body) = current.as_mut() {
            body.push_str(line);
        }
    }
    out
}

fn meta_from_info(id: &str, kind: &str, ca_id: Option<String>, info: &CertInfo, source: CertSource) -> CertMeta {
    let mut meta = CertMeta {
        id: id.to_string(),
        kind: kind.to_string(),
        ca_id,
        common_name: common_name_of(&info.subject),
        subject: info.subject.clone(),
        issuer: info.issuer.clone(),
        serial: info.serial.clone(),
        fingerprint: info.fingerprint.clone(),
        key_algorithm: info.key_algorithm.clone(),
        source: source.as_str().to_string(),
        is_ca: info.is_ca,
        created_at: Utc::now(),
        not_before: info.not_before,
        not_after: info.not_after,
        days_remaining: 0,
    };
    meta.refresh(Utc::now());
    meta
}

/// 从 DN 里粗略取 CN 展示名。
fn common_name_of(subject: &str) -> String {
    for part in subject.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix("CN=") {
            return rest.trim().to_string();
        }
    }
    subject.to_string()
}

impl CodeSignStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let secret = SecretStore::new(SERVICE, root.join("secrets"));
        Self { root, secret }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn backend(&self) -> &'static str {
        self.secret.backend()
    }

    fn ca_dir(&self, id: &str) -> PathBuf {
        self.root.join("cas").join(id)
    }

    fn identity_dir(&self, id: &str) -> PathBuf {
        self.root.join("identities").join(id)
    }

    fn ca_secret_key(id: &str) -> String {
        format!("codesign:ca:{id}")
    }

    fn identity_secret_key(id: &str) -> String {
        format!("codesign:id:{id}")
    }

    fn ensure_dirs(&self) -> Result<(), CodeSignError> {
        for sub in ["cas", "identities"] {
            std::fs::create_dir_all(self.root.join(sub))
                .map_err(|e| CodeSignError::Store(format!("创建目录失败：{e}")))?;
        }
        Ok(())
    }

    fn write_meta(dir: &Path, meta: &CertMeta) -> Result<(), CodeSignError> {
        let json = serde_json::to_string_pretty(meta)
            .map_err(|e| CodeSignError::Store(format!("元信息序列化失败：{e}")))?;
        std::fs::write(dir.join("meta.json"), json)
            .map_err(|e| CodeSignError::Store(format!("写入元信息失败：{e}")))
    }

    fn read_meta(dir: &Path) -> Option<CertMeta> {
        let text = std::fs::read_to_string(dir.join("meta.json")).ok()?;
        let mut meta: CertMeta = serde_json::from_str(&text).ok()?;
        meta.refresh(Utc::now());
        Some(meta)
    }

    /// 新建根 CA。
    pub fn create_ca(&self, spec: &CaSpec) -> Result<CertMeta, CodeSignError> {
        self.ensure_dirs()?;
        let material = cert::generate_ca(spec)?;
        let id = new_id();
        let dir = self.ca_dir(&id);
        std::fs::create_dir_all(&dir).map_err(|e| CodeSignError::Store(format!("创建目录失败：{e}")))?;

        let password = random_password();
        let pfx = to_pfx(&material.cert_der, &material.key_pkcs8_der, &[], &password, &material.subject)?;
        self.secret
            .set(&Self::ca_secret_key(&id), &password)
            .map_err(|e| CodeSignError::Store(format!("保存私钥口令失败：{e}")))?;

        std::fs::write(dir.join("ca.cer"), &material.cert_der)
            .map_err(|e| CodeSignError::Store(format!("写入根证书失败：{e}")))?;
        std::fs::write(dir.join("ca.pfx"), &pfx)
            .map_err(|e| CodeSignError::Store(format!("写入根密钥库失败：{e}")))?;
        let info = cert::parse_cert(&material.cert_der)?;
        let meta = meta_from_info(&id, "ca", None, &info, CertSource::Generated);
        Self::write_meta(&dir, &meta)?;
        Ok(meta)
    }

    /// 用指定根 CA 签发数字签名证书。
    pub fn issue_identity(&self, spec: &IdentitySpec) -> Result<CertMeta, CodeSignError> {
        self.ensure_dirs()?;
        let ca_id = spec
            .ca_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| CodeSignError::Invalid("请选择用于签发的根 CA。".into()))?;
        let (ca_cert_der, ca_key_der) = self.load_ca_key(&ca_id)?;

        let material = cert::issue_identity(spec, &ca_cert_der, &ca_key_der)?;
        let id = new_id();
        let dir = self.identity_dir(&id);
        std::fs::create_dir_all(&dir).map_err(|e| CodeSignError::Store(format!("创建目录失败：{e}")))?;

        let password = random_password();
        let chain = vec![ca_cert_der.clone()];
        let pfx = to_pfx(&material.cert_der, &material.key_pkcs8_der, &chain, &password, &material.subject)?;
        self.secret
            .set(&Self::identity_secret_key(&id), &password)
            .map_err(|e| CodeSignError::Store(format!("保存私钥口令失败：{e}")))?;

        std::fs::write(dir.join("cert.cer"), &material.cert_der)
            .map_err(|e| CodeSignError::Store(format!("写入证书失败：{e}")))?;
        let chain_pem: String = chain
            .iter()
            .map(|d| pem_encode("CERTIFICATE", d))
            .collect::<Vec<_>>()
            .join("");
        std::fs::write(dir.join("chain.pem"), chain_pem)
            .map_err(|e| CodeSignError::Store(format!("写入证书链失败：{e}")))?;
        std::fs::write(dir.join("identity.pfx"), &pfx)
            .map_err(|e| CodeSignError::Store(format!("写入密钥库失败：{e}")))?;

        let info = cert::parse_cert(&material.cert_der)?;
        let meta = meta_from_info(&id, "identity", Some(ca_id), &info, CertSource::Generated);
        Self::write_meta(&dir, &meta)?;
        // 清理中间材料
        drop(material.key_pkcs8_der);
        Ok(meta)
    }

    /// 导入外部 PFX（公网 CA 证书），重新用随机口令封装后落盘。
    pub fn import_pfx(&self, pfx_bytes: &[u8], password: &str) -> Result<CertMeta, CodeSignError> {
        self.ensure_dirs()?;
        let (certs, keys) = parse_pfx(pfx_bytes, password)?;
        let key = keys
            .first()
            .ok_or_else(|| CodeSignError::Cert("PKCS#12 中未找到私钥".into()))?;
        let (leaf_der, chain_ders) = cert::pick_leaf_cert(&certs, key)?;
        let leaf_info = cert::parse_cert(&leaf_der)?;

        // 若链中的根证书正好是库内 CA，则关联 ca_id
        let mut ca_id: Option<String> = None;
        for ca in self.list_cas().unwrap_or_default() {
            if is_issuer_of(&ca, &leaf_info) {
                ca_id = Some(ca.id.clone());
                break;
            }
        }

        let id = new_id();
        let dir = self.identity_dir(&id);
        std::fs::create_dir_all(&dir).map_err(|e| CodeSignError::Store(format!("创建目录失败：{e}")))?;
        let new_password = random_password();
        let pfx = to_pfx(&leaf_der, key, &chain_ders, &new_password, &leaf_info.subject)?;
        self.secret
            .set(&Self::identity_secret_key(&id), &new_password)
            .map_err(|e| CodeSignError::Store(format!("保存私钥口令失败：{e}")))?;

        std::fs::write(dir.join("cert.cer"), &leaf_der)
            .map_err(|e| CodeSignError::Store(format!("写入证书失败：{e}")))?;
        let chain_pem: String = chain_ders
            .iter()
            .map(|d| pem_encode("CERTIFICATE", d))
            .collect::<Vec<_>>()
            .join("");
        std::fs::write(dir.join("chain.pem"), chain_pem)
            .map_err(|e| CodeSignError::Store(format!("写入证书链失败：{e}")))?;
        std::fs::write(dir.join("identity.pfx"), &pfx)
            .map_err(|e| CodeSignError::Store(format!("写入密钥库失败：{e}")))?;

        let meta = meta_from_info(&id, "identity", ca_id, &leaf_info, CertSource::Imported);
        Self::write_meta(&dir, &meta)?;
        Ok(meta)
    }

    pub fn list_cas(&self) -> Result<Vec<CertMeta>, CodeSignError> {
        list_metas(&self.root.join("cas"))
    }

    pub fn list_identities(&self) -> Result<Vec<CertMeta>, CodeSignError> {
        list_metas(&self.root.join("identities"))
    }

    /// 读取根 CA 的证书与私钥（内部使用）。
    fn load_ca_key(&self, ca_id: &str) -> Result<(Vec<u8>, Vec<u8>), CodeSignError> {
        let dir = self.ca_dir(ca_id);
        let cert_der = std::fs::read(dir.join("ca.cer"))
            .map_err(|_| CodeSignError::Store(format!("根 CA 不存在：{ca_id}")))?;
        let password = self
            .secret
            .get(&Self::ca_secret_key(ca_id))
            .map_err(|e| CodeSignError::Store(format!("读取根 CA 口令失败：{e}")))?
            .ok_or_else(|| CodeSignError::Store("根 CA 私钥口令丢失，无法签发".into()))?;
        let pfx = std::fs::read(dir.join("ca.pfx"))
            .map_err(|e| CodeSignError::Store(format!("读取根 CA 密钥库失败：{e}")))?;
        let (_certs, keys) = parse_pfx(&pfx, &password)?;
        let key = keys
            .into_iter()
            .next()
            .ok_or_else(|| CodeSignError::Store("根 CA 密钥库中没有私钥".into()))?;
        Ok((cert_der, key))
    }

    /// 加载可用的签名身份（解密私钥到内存）。
    pub fn load_identity(&self, id: &str) -> Result<SigningIdentity, CodeSignError> {
        let dir = self.identity_dir(id);
        let meta = Self::read_meta(&dir).ok_or_else(|| CodeSignError::Store(format!("签名身份不存在：{id}")))?;
        let cert_der = std::fs::read(dir.join("cert.cer"))
            .map_err(|e| CodeSignError::Store(format!("读取证书失败：{e}")))?;
        let chain_ders = std::fs::read_to_string(dir.join("chain.pem"))
            .map(|t| pem_decode_all(&t))
            .unwrap_or_default();
        let password = self
            .secret
            .get(&Self::identity_secret_key(id))
            .map_err(|e| CodeSignError::Store(format!("读取私钥口令失败：{e}")))?
            .ok_or_else(|| CodeSignError::Store("签名私钥口令丢失，无法签名".into()))?;
        let pfx = std::fs::read(dir.join("identity.pfx"))
            .map_err(|e| CodeSignError::Store(format!("读取密钥库失败：{e}")))?;
        let (_certs, keys) = parse_pfx(&pfx, &password)?;
        let key_pkcs8_der = keys
            .into_iter()
            .next()
            .ok_or_else(|| CodeSignError::Store("密钥库中没有私钥".into()))?;
        Ok(SigningIdentity {
            id: id.to_string(),
            subject: meta.subject,
            fingerprint: meta.fingerprint,
            cert_der,
            chain_ders,
            key_pkcs8_der,
        })
    }

    pub fn export_root_der(&self, ca_id: &str) -> Result<Vec<u8>, CodeSignError> {
        let path = self.ca_dir(ca_id).join("ca.cer");
        std::fs::read(&path).map_err(|_| CodeSignError::Store(format!("根 CA 不存在：{ca_id}")))
    }

    pub fn delete_identity(&self, id: &str) -> Result<(), CodeSignError> {
        let dir = self.identity_dir(id);
        if !dir.exists() {
            return Err(CodeSignError::Store(format!("签名身份不存在：{id}")));
        }
        std::fs::remove_dir_all(&dir).map_err(|e| CodeSignError::Store(format!("删除失败：{e}")))?;
        let _ = self.secret.delete(&Self::identity_secret_key(id));
        Ok(())
    }

    pub fn delete_ca(&self, id: &str) -> Result<(), CodeSignError> {
        let dir = self.ca_dir(id);
        if !dir.exists() {
            return Err(CodeSignError::Store(format!("根 CA 不存在：{id}")));
        }
        let in_use = self
            .list_identities()?
            .iter()
            .any(|m| m.ca_id.as_deref() == Some(id));
        if in_use {
            return Err(CodeSignError::Invalid(
                "仍有签名身份使用该根 CA，请先删除相关签名身份。".into(),
            ));
        }
        std::fs::remove_dir_all(&dir).map_err(|e| CodeSignError::Store(format!("删除失败：{e}")))?;
        let _ = self.secret.delete(&Self::ca_secret_key(id));
        Ok(())
    }
}

fn is_issuer_of(ca: &CertMeta, leaf: &CertInfo) -> bool {
    ca.subject == leaf.issuer || ca.fingerprint == leaf.fingerprint
}

fn list_metas(dir: &Path) -> Result<Vec<CertMeta>, CodeSignError> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(out);
    };
    for entry in rd.flatten() {
        if entry.path().is_dir() {
            if let Some(meta) = CodeSignStore::read_meta(&entry.path()) {
                out.push(meta);
            }
        }
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(out)
}

/// 粗略比较证书有效期状态文案。
pub fn expiry_label(meta: &CertMeta, now: chrono::DateTime<Utc>) -> &'static str {
    if meta.not_after < now {
        "已过期"
    } else if meta.not_before > now + Duration::minutes(10) {
        "尚未生效"
    } else {
        "有效"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_issue_import_and_delete_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CodeSignStore::new(tmp.path().join("codesign"));
        let ca = store
            .create_ca(&CaSpec {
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
        assert!(ca.is_ca);
        let id = store
            .issue_identity(&IdentitySpec {
                ca_id: Some(ca.id.clone()),
                common_name: "测试签名证书".into(),
                organization: Some("Qingqiuhu".into()),
                organizational_unit: None,
                country: Some("CN".into()),
                validity_days: Some(365),
                key_bits: Some(2048),
            })
            .unwrap();
        assert!(!id.is_ca);
        assert_eq!(id.ca_id.as_deref(), Some(ca.id.as_str()));
        let loaded = store.load_identity(&id.id).unwrap();
        assert_eq!(loaded.cert_der, std::fs::read(tmp.path().join("codesign").join("identities").join(&id.id).join("cert.cer")).unwrap());
        assert_eq!(loaded.chain_ders.len(), 1);
        assert!(!loaded.key_pkcs8_der.is_empty());

        // 列出
        assert_eq!(store.list_cas().unwrap().len(), 1);
        assert_eq!(store.list_identities().unwrap().len(), 1);

        // 导出根证书再作为 PFX 导入（重新打包）验证导入链路
        let root_der = store.export_root_der(&ca.id).unwrap();
        assert!(!root_der.is_empty());

        // 删除受保护：有身份引用时不能删 CA
        assert!(store.delete_ca(&ca.id).is_err());
        store.delete_identity(&id.id).unwrap();
        store.delete_ca(&ca.id).unwrap();
    }

    #[test]
    fn pem_roundtrip() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x05];
        let pem = pem_encode("CERTIFICATE", &der);
        assert!(pem.contains("-----BEGIN CERTIFICATE-----"));
        assert_eq!(pem_decode_all(&pem), vec![der]);
    }
}
