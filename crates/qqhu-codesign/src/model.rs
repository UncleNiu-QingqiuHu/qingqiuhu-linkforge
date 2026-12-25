//! 数字签名的数据模型与输入校验（纯逻辑，可单测）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 生成的密钥位数默认值与可选范围。
pub const DEFAULT_KEY_BITS: u32 = 2048;
pub const MIN_KEY_BITS: u32 = 2048;
pub const MAX_KEY_BITS: u32 = 4096;

pub const DEFAULT_CA_DAYS: u32 = 3650;
pub const MAX_CA_DAYS: u32 = 7300;
/// 数字签名叶证书默认 2 年（与主流数字签名证书有效期习惯对齐）。
pub const DEFAULT_LEAF_DAYS: u32 = 730;
pub const MAX_LEAF_DAYS: u32 = 1825;

/// 新建根 CA 的输入。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaSpec {
    pub common_name: String,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub organizational_unit: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub locality: Option<String>,
    #[serde(default)]
    pub validity_days: Option<u32>,
    #[serde(default)]
    pub key_bits: Option<u32>,
}

/// 签发数字签名证书的输入；也用于导入 PFX 时的展示信息。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentitySpec {
    /// 所属根 CA 的 id；导入 PFX 时可为空。
    #[serde(default)]
    pub ca_id: Option<String>,
    pub common_name: String,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub organizational_unit: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub validity_days: Option<u32>,
    #[serde(default)]
    pub key_bits: Option<u32>,
}

/// 证书来源：本工具生成或外部导入（如公网 CA 签发的 PFX）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CertSource {
    Generated,
    Imported,
}

impl CertSource {
    pub fn as_str(self) -> &'static str {
        match self {
            CertSource::Generated => "generated",
            CertSource::Imported => "imported",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CertSource::Generated => "本工具生成",
            CertSource::Imported => "外部导入",
        }
    }
}

/// 落盘的证书元信息（`meta.json`），CA 与签名身份共用。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertMeta {
    pub id: String,
    /// `ca` 或 `identity`
    pub kind: String,
    /// 签名身份所属 CA（导入的身份可能为空）。
    #[serde(default)]
    pub ca_id: Option<String>,
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    /// SHA-256 指纹，冒号分隔大写十六进制
    pub fingerprint: String,
    pub key_algorithm: String,
    pub source: String,
    pub is_ca: bool,
    pub created_at: DateTime<Utc>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    /// 距到期天数，列表读取时刷新
    #[serde(default)]
    pub days_remaining: i64,
}

impl CertMeta {
    pub fn refresh(&mut self, now: DateTime<Utc>) {
        self.days_remaining = (self.not_after - now).num_days();
    }
}

/// 签名输出模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum OutputMode {
    /// 覆盖原文件（临时文件校验通过后原子替换）
    InPlace,
    /// 备份原件为 `<name>.bak`，再覆盖
    Backup,
    /// 写到指定输出目录，原件不动
    OutDir,
}

impl Default for OutputMode {
    fn default() -> Self {
        Self::InPlace
    }
}

/// 单次批量签名参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignOptions {
    /// 待签名的文件或目录
    pub paths: Vec<String>,
    /// 目录是否递归
    #[serde(default)]
    pub recursive: bool,
    /// 允许的扩展名（小写，不带点）；为空时用默认 exe/dll
    #[serde(default)]
    pub extensions: Vec<String>,
    /// 时间戳服务地址；为空时用内置默认列表
    #[serde(default)]
    pub tsa_urls: Vec<String>,
    /// 是否允许时间戳失败后继续产出无时间戳签名；默认 false（fail-closed）
    #[serde(default)]
    pub allow_no_timestamp: bool,
    /// 第三方已签文件是否跳过；默认 true
    #[serde(default = "default_true")]
    pub skip_third_party: bool,
    #[serde(default)]
    pub output_mode: OutputMode,
    /// OutDir 模式下的输出目录
    #[serde(default)]
    pub out_dir: Option<String>,
    /// 并发数，限制在 1..=8
    #[serde(default)]
    pub concurrency: Option<usize>,
}

fn default_true() -> bool {
    true
}

impl SignOptions {
    pub fn normalized_concurrency(&self) -> usize {
        self.concurrency.unwrap_or(3).clamp(1, 8)
    }

    pub fn normalized_extensions(&self) -> Vec<String> {
        let mut exts: Vec<String> = self
            .extensions
            .iter()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        if exts.is_empty() {
            exts = vec!["exe".into(), "dll".into()];
        }
        exts.sort();
        exts.dedup();
        exts
    }

    pub fn normalized_tsa(&self) -> Vec<String> {
        let urls: Vec<String> = self
            .tsa_urls
            .iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if urls.is_empty() {
            return DEFAULT_TSA_URLS.iter().map(|s| s.to_string()).collect();
        }
        urls
    }
}

/// 默认公共时间戳服务；两者均支持 RFC 3161。
pub const DEFAULT_TSA_URLS: [&str; 2] = [
    "http://timestamp.digicert.com",
    "http://timestamp.sectigo.com",
];

/// 单个文件的签名结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignStatus {
    Signed,
    Skipped,
    Failed,
}

impl SignStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SignStatus::Signed => "signed",
            SignStatus::Skipped => "skipped",
            SignStatus::Failed => "failed",
        }
    }
}

/// 单个文件的签名结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileSignResult {
    pub path: String,
    pub file_name: String,
    pub status: SignStatus,
    pub message: String,
    #[serde(default)]
    pub size_before: u64,
    #[serde(default)]
    pub size_after: u64,
    #[serde(default)]
    pub sha256_before: String,
    #[serde(default)]
    pub sha256_after: String,
    #[serde(default)]
    pub signer_subject: String,
    #[serde(default)]
    pub signer_fingerprint: String,
    #[serde(default)]
    pub timestamp_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tsa_subject: Option<String>,
    #[serde(default)]
    pub timestamped: bool,
    #[serde(default)]
    pub had_previous_signature: bool,
}

/// 一批签名的汇总结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchResult {
    pub total: usize,
    pub signed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub results: Vec<FileSignResult>,
}

/// 时间戳信息（验签结果中展示）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TimestampInfo {
    pub present: bool,
    /// `rfc3161` 或 `pkcs9`
    pub kind: String,
    #[serde(default)]
    pub gen_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tsa_subject: Option<String>,
    #[serde(default)]
    pub message_imprint_matches: bool,
}

/// 验签结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyReport {
    pub path: String,
    pub file_name: String,
    /// `valid` / `untrusted` / `invalid` / `unsigned`
    pub status: String,
    pub message: String,
    #[serde(default)]
    pub pe_digest_ok: bool,
    #[serde(default)]
    pub signature_ok: bool,
    #[serde(default)]
    pub digest_algorithm: String,
    #[serde(default)]
    pub signer_subject: String,
    #[serde(default)]
    pub signer_issuer: String,
    #[serde(default)]
    pub signer_fingerprint: String,
    #[serde(default)]
    pub serial: String,
    #[serde(default)]
    pub not_before: Option<DateTime<Utc>>,
    #[serde(default)]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(default)]
    pub timestamp: Option<TimestampInfo>,
    /// Windows 上 WinVerifyTrust 的原始返回值；非 Windows 为空
    #[serde(default)]
    pub windows_trust_code: Option<i32>,
    /// 是否已通过系统信任校验（Windows 上由 WinVerifyTrust 给出）
    #[serde(default)]
    pub system_trusted: bool,
}

/// 校验 CA 输入，返回（归一化有效期天数，密钥位数）。
pub fn validate_ca(spec: &CaSpec) -> Result<(u32, u32), String> {
    validate_cn(&spec.common_name)?;
    validate_country(spec.country.as_deref())?;
    let days = spec.validity_days.unwrap_or(DEFAULT_CA_DAYS);
    if !(1..=MAX_CA_DAYS).contains(&days) {
        return Err(format!("根 CA 有效期须在 1–{MAX_CA_DAYS} 天之间。"));
    }
    let bits = spec.key_bits.unwrap_or(DEFAULT_KEY_BITS);
    validate_key_bits(bits)?;
    Ok((days, bits))
}

/// 校验签名身份输入，返回（有效期天数，密钥位数）。
pub fn validate_identity(spec: &IdentitySpec) -> Result<(u32, u32), String> {
    validate_cn(&spec.common_name)?;
    validate_country(spec.country.as_deref())?;
    let days = spec.validity_days.unwrap_or(DEFAULT_LEAF_DAYS);
    if !(1..=MAX_LEAF_DAYS).contains(&days) {
        return Err(format!("证书有效期须在 1–{MAX_LEAF_DAYS} 天之间。"));
    }
    let bits = spec.key_bits.unwrap_or(DEFAULT_KEY_BITS);
    validate_key_bits(bits)?;
    Ok((days, bits))
}

fn validate_key_bits(bits: u32) -> Result<(), String> {
    if !(MIN_KEY_BITS..=MAX_KEY_BITS).contains(&bits) || bits % 256 != 0 {
        return Err(format!("RSA 密钥位数须在 {MIN_KEY_BITS}–{MAX_KEY_BITS} 之间且为 256 的倍数。"));
    }
    Ok(())
}

fn validate_cn(cn: &str) -> Result<(), String> {
    let cn = cn.trim();
    if cn.is_empty() {
        return Err("名称（CN）不能为空。".into());
    }
    if cn.chars().count() > 64 {
        return Err("名称（CN）不能超过 64 个字符。".into());
    }
    if cn.chars().any(|c| c.is_control()) {
        return Err("名称（CN）不能包含控制字符。".into());
    }
    Ok(())
}

fn validate_country(country: Option<&str>) -> Result<(), String> {
    if let Some(c) = country {
        let c = c.trim();
        if !c.is_empty() && (c.chars().count() != 2 || !c.chars().all(|ch| ch.is_ascii_alphabetic())) {
            return Err("国家代码必须是两位字母（如 CN）。".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca(cn: &str) -> CaSpec {
        CaSpec {
            common_name: cn.into(),
            organization: None,
            organizational_unit: None,
            country: None,
            state: None,
            locality: None,
            validity_days: None,
            key_bits: None,
        }
    }

    #[test]
    fn ca_defaults() {
        let (days, bits) = validate_ca(&ca("青丘湖数字签名根 CA")).unwrap();
        assert_eq!(days, DEFAULT_CA_DAYS);
        assert_eq!(bits, DEFAULT_KEY_BITS);
    }

    #[test]
    fn rejects_bad_ca() {
        assert!(validate_ca(&ca("  ")).is_err());
        let mut c = ca("x");
        c.country = Some("CHN".into());
        assert!(validate_ca(&c).is_err());
        let mut c = ca("x");
        c.validity_days = Some(MAX_CA_DAYS + 1);
        assert!(validate_ca(&c).is_err());
        let mut c = ca("x");
        c.key_bits = Some(1024);
        assert!(validate_ca(&c).is_err());
        let mut c = ca("x");
        c.key_bits = Some(2049);
        assert!(validate_ca(&c).is_err());
    }

    #[test]
    fn options_defaults_are_normalized() {
        let o = SignOptions {
            paths: vec![],
            recursive: false,
            extensions: vec![],
            tsa_urls: vec![],
            allow_no_timestamp: false,
            skip_third_party: true,
            output_mode: OutputMode::InPlace,
            out_dir: None,
            concurrency: Some(99),
        };
        assert_eq!(o.normalized_concurrency(), 8);
        assert_eq!(o.normalized_extensions(), vec!["dll", "exe"]);
        assert_eq!(o.normalized_tsa().len(), 2);
    }
}
