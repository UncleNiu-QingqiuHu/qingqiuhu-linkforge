//! 端口扫描：请求/结果模型与输入解析（纯计算，零平台依赖）。
//!
//! 实际编排与外部工具调用在 `qqhu-portscan`；这里只放前后端共享的 serde 契约
//! 以及可单测的目标、端口解析，避免 UI 与报告层对同一份输入各自解释。

use crate::error::{CoreError, CoreResult};
use crate::ipscan::parse_scan_scope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// 单次端口扫描的目标主机上限。
///
/// `/24` 的 254 个地址刚好覆盖，超过则外部工具（三阶段串联）耗时与噪声失控，
/// 应拆成多个子网分批扫描。
pub const MAX_PORTSCAN_HOSTS: usize = 256;

/// 端口扫描用户授权协议版本。
///
/// 协议正文在前端 `src/lib/portscanAgreement.ts` 维护，修改正文时必须同步升级
/// 这里的版本号与前端常量；后端扫描入口会校验版本一致且已有同意留痕，
/// 防止绕过页面直接调用 IPC 执行未授权的扫描。
pub const PORTSCAN_AGREEMENT_VERSION: &str = "1.0";

// ---------------------------------------------------------------- 枚举

/// 扫描深度：决定编排哪些外部工具，而不是只影响展示。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScanDepth {
    /// 仅 RustScan 端口发现，不做服务识别
    Discover,
    /// RustScan 发现 + Nmap 服务与版本识别（-sV -sC）
    Service,
    /// RustScan + Nmap + fscan 服务插件与 POC 验证
    Deep,
}

impl ScanDepth {
    pub fn zh(self) -> &'static str {
        match self {
            ScanDepth::Discover => "端口发现",
            ScanDepth::Service => "服务识别",
            ScanDepth::Deep => "深度验证",
        }
    }

    /// 该深度对工具链的说明，写进报告与界面提示。
    pub fn description(self) -> &'static str {
        match self {
            ScanDepth::Discover => "仅用 RustScan 完成全端口或指定端口的开放状态发现，速度快，但不识别服务与版本。",
            ScanDepth::Service => "在端口发现基础上调用 Nmap 做服务与版本识别（-sV）并运行默认安全脚本（-sC），报告会给出服务说明与风险提示。",
            ScanDepth::Deep => "在服务识别基础上追加 fscan 服务插件与漏洞 POC 验证（禁用爆破），发现的验证结果会作为独立风险项写入报告，属于主动探测，必须获得授权。",
        }
    }
}

/// 端口范围维度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PortScopeKind {
    /// RustScan 内置 Top 1000 端口
    Top1000,
    /// 1–65535 全端口
    Full,
    /// 用户自定义端口列表 / 区间
    Custom,
}

impl PortScopeKind {
    pub fn zh(self) -> &'static str {
        match self {
            PortScopeKind::Top1000 => "常用端口（Top 1000）",
            PortScopeKind::Full => "全端口（1–65535）",
            PortScopeKind::Custom => "自定义端口",
        }
    }
}

/// 风险等级；派生的 `Ord` 依赖声明顺序（Info < Low < Medium < High < Critical），
/// 聚合整体风险时直接取最大值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RiskLevel {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Default for RiskLevel {
    fn default() -> Self {
        RiskLevel::Info
    }
}

impl RiskLevel {
    pub fn zh(self) -> &'static str {
        match self {
            RiskLevel::Info => "信息",
            RiskLevel::Low => "低风险",
            RiskLevel::Medium => "中风险",
            RiskLevel::High => "高风险",
            RiskLevel::Critical => "严重风险",
        }
    }

    /// 前端徽章色档：muted / info / warn / bad。
    pub fn tone(self) -> &'static str {
        match self {
            RiskLevel::Info => "muted",
            RiskLevel::Low => "info",
            RiskLevel::Medium => "warn",
            RiskLevel::High | RiskLevel::Critical => "bad",
        }
    }

    /// 报告中的分级定义说明。
    pub fn definition(self) -> &'static str {
        match self {
            RiskLevel::Info => "信息：仅作为资产与暴露面记录，通常属于正常业务端口，无明确安全风险。",
            RiskLevel::Low => "低风险：常见正常服务或仅端口发现，建议保持关注并核对业务必要性。",
            RiskLevel::Medium => "中风险：管理面、明文协议或数据库类服务暴露，存在被弱口令、暴力破解或版本漏洞利用的可能。",
            RiskLevel::High => "高风险：高危管理服务、未授权访问类服务或 fscan 验证命中的风险项，建议优先核实并收敛。",
            RiskLevel::Critical => "严重风险：可直接导致未授权访问、远程命令执行或数据泄露的服务暴露或验证结果，需立即处置。",
        }
    }
}

// ---------------------------------------------------------------- 请求

/// 扫描模式：标准模式按「目标 + 端口范围 + 深度」由应用组装命令；
/// 进阶模式由用户勾选 1–3 个工具并自由填写各自的命令行（应用只执行这三个工具本身）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScanMode {
    #[default]
    Standard,
    Custom,
}

/// 进阶模式中单个工具的自定义命令：`tool` 为 rustscan / nmap / fscan，`command` 为用户填写的完整命令行或参数串。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomToolCommand {
    pub tool: String,
    #[serde(default)]
    pub command: String,
}

/// 进阶模式扫描请求。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomScanRequest {
    /// 用户勾选的工具及其命令，可为 1–3 个，执行顺序由后端固定为 rustscan → nmap → fscan
    pub commands: Vec<CustomToolCommand>,
    /// 单工具执行超时（秒），缺省 900，夹取范围 10–7200
    #[serde(default = "default_custom_timeout_secs")]
    pub timeout_secs: u64,
    /// 用户已同意的授权协议版本，必须与 [`PORTSCAN_AGREEMENT_VERSION`] 一致
    #[serde(default)]
    pub agreement_version: String,
}

fn default_custom_timeout_secs() -> u64 {
    900
}

impl Default for CustomScanRequest {
    fn default() -> Self {
        Self {
            commands: Vec::new(),
            timeout_secs: default_custom_timeout_secs(),
            agreement_version: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanRequest {
    pub target: String,
    pub depth: ScanDepth,
    pub port_scope: PortScopeKind,
    #[serde(default)]
    pub custom_ports: String,
    #[serde(default = "default_batch_size")]
    pub batch_size: u32,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub fscan_poc: bool,
    #[serde(default)]
    pub authorized: bool,
    /// 用户已同意的授权协议版本，必须与 [`PORTSCAN_AGREEMENT_VERSION`] 一致
    #[serde(default)]
    pub agreement_version: String,
    /// 标准模式固定为 Standard；进阶模式由 `scan_custom` 构造内部请求时置为 Custom
    #[serde(default)]
    pub mode: ScanMode,
    /// 进阶模式下用户原始填写的工具命令（写入报告参数）
    #[serde(default)]
    pub custom_commands: Vec<CustomToolCommand>,
}

fn default_batch_size() -> u32 {
    1200
}

fn default_timeout_ms() -> u64 {
    2000
}

impl Default for PortScanRequest {
    fn default() -> Self {
        Self {
            target: String::new(),
            depth: ScanDepth::Service,
            port_scope: PortScopeKind::Top1000,
            custom_ports: String::new(),
            batch_size: default_batch_size(),
            timeout_ms: default_timeout_ms(),
            fscan_poc: false,
            authorized: false,
            agreement_version: String::new(),
            mode: ScanMode::Standard,
            custom_commands: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------- 目标解析

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TargetKind {
    Single,
    Cidr,
    Range,
    Hostname,
}

/// 解析后的扫描目标。
#[derive(Debug, Clone)]
pub struct TargetInput {
    pub raw: String,
    pub kind: TargetKind,
    /// 写给界面与报告的范围说明
    pub display: String,
    /// 传给 RustScan `-a` 的实参：区间会展开为逗号列表
    pub probe_addr: String,
    /// 已知主机列表（CIDR/区间展开，域名保留原文）
    pub hosts: Vec<String>,
    pub is_multi: bool,
}

/// 解析扫描目标，支持单个 IPv4、IPv4 CIDR、IPv4 区间（含末位简写）与域名。
pub fn parse_target(input: &str) -> CoreResult<TargetInput> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(CoreError::InvalidInput(
            "请填写扫描目标（IPv4、CIDR、IP 区间或域名）。".into(),
        ));
    }
    if raw.contains(':') {
        if raw.matches(':').count() == 1 {
            if let Some((host, port)) = raw.rsplit_once(':') {
                if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                    return Err(CoreError::InvalidInput(
                        "扫描目标只填写 IP、CIDR、IP 区间或域名，不要附带端口；端口请在「端口范围」中选择。"
                            .into(),
                    ));
                }
            }
        }
        return Err(CoreError::InvalidInput(
            "暂不支持 IPv6 目标，请填写 IPv4、CIDR、IP 区间或域名。".into(),
        ));
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CoreError::InvalidInput(
            "扫描目标不能包含空白或控制字符。".into(),
        ));
    }
    if raw.len() > 253 {
        return Err(CoreError::InvalidInput("扫描目标过长。".into()));
    }

    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        let s = ip.to_string();
        return Ok(TargetInput {
            raw: s.clone(),
            kind: TargetKind::Single,
            display: s.clone(),
            probe_addr: s.clone(),
            hosts: vec![s],
            is_multi: false,
        });
    }

    if raw.contains('/') {
        let scope = parse_scan_scope(raw, MAX_PORTSCAN_HOSTS)?;
        let (addr, prefix) = raw
            .split_once('/')
            .ok_or_else(|| CoreError::InvalidInput("CIDR 格式应为 地址/前缀。".into()))?;
        let ip: Ipv4Addr = addr
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidInput(format!("IP 段地址无效：{}", addr.trim())))?;
        let prefix: u8 = prefix
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidInput(format!("无效的前缀长度：{}", prefix.trim())))?;
        let mask: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        let cidr = format!("{network}/{prefix}");
        let hosts: Vec<String> = scope.hosts().iter().map(|h| h.to_string()).collect();
        return Ok(TargetInput {
            raw: raw.to_string(),
            kind: TargetKind::Cidr,
            display: format!("{cidr}（{} 个可用地址）", hosts.len()),
            probe_addr: cidr,
            is_multi: hosts.len() > 1,
            hosts,
        });
    }

    let starts_digit = raw.chars().next().is_some_and(|c| c.is_ascii_digit());
    if starts_digit && raw.contains('-') {
        let scope = parse_scan_scope(raw, MAX_PORTSCAN_HOSTS)?;
        let hosts: Vec<String> = scope.hosts().iter().map(|h| h.to_string()).collect();
        return Ok(TargetInput {
            raw: raw.to_string(),
            kind: TargetKind::Range,
            display: scope.desc.clone(),
            probe_addr: hosts.join(","),
            is_multi: hosts.len() > 1,
            hosts,
        });
    }

    validate_hostname(raw)?;
    Ok(TargetInput {
        raw: raw.to_string(),
        kind: TargetKind::Hostname,
        display: raw.to_string(),
        probe_addr: raw.to_string(),
        hosts: vec![raw.to_string()],
        is_multi: false,
    })
}

fn validate_hostname(raw: &str) -> CoreResult<()> {
    let host = raw.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return Err(CoreError::InvalidInput(format!("域名格式无效：{raw}")));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CoreError::InvalidInput(format!("域名格式无效：{raw}")));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::InvalidInput(format!("域名标签不能以连字符开头或结尾：{raw}")));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(CoreError::InvalidInput(format!(
                "目标既不是合法 IPv4/CIDR/IP 区间，也不是合法域名：{raw}"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- 端口解析

/// 解析自定义端口规格：支持逗号、中文逗号、分号或空白分隔的单端口与 `起始-结束` 区间。
///
/// 返回去重并升序排列的端口列表；外部工具对区间参数的支持不一致，
/// 统一在 Rust 侧展开后再传给工具，避免三处各自解析。
pub fn parse_port_spec(input: &str) -> CoreResult<Vec<u16>> {
    let s = input.trim();
    if s.is_empty() {
        return Err(CoreError::InvalidInput(
            "已选择自定义端口，请填写端口列表或区间，例如 80,443,8000-8100。".into(),
        ));
    }
    let mut set = BTreeSet::new();
    for token in s.split(|c: char| {
        c == ',' || c == '，' || c == ';' || c == '；' || c.is_whitespace()
    }) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((a, b)) = token.split_once('-') {
            let start: u32 = a
                .trim()
                .parse()
                .map_err(|_| CoreError::InvalidInput(format!("端口区间无效：{token}")))?;
            let end: u32 = b
                .trim()
                .parse()
                .map_err(|_| CoreError::InvalidInput(format!("端口区间无效：{token}")))?;
            if start == 0 || end == 0 || start > 65535 || end > 65535 || start > end {
                return Err(CoreError::InvalidInput(format!(
                    "端口区间无效（须在 1–65535 且起点不大于终点）：{token}"
                )));
            }
            for p in start..=end {
                set.insert(p as u16);
            }
        } else {
            let p: u32 = token
                .parse()
                .map_err(|_| CoreError::InvalidInput(format!("端口无效：{token}")))?;
            if p == 0 || p > 65535 {
                return Err(CoreError::InvalidInput(format!(
                    "端口超出范围（1–65535）：{token}"
                )));
            }
            set.insert(p as u16);
        }
    }
    if set.is_empty() {
        return Err(CoreError::InvalidInput("未解析到有效端口。".into()));
    }
    Ok(set.into_iter().collect())
}

// ---------------------------------------------------------------- 结果模型

/// 外部工具状态（也写进报告的工具清单）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolStatus {
    pub key: String,
    pub name: String,
    pub available: bool,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub required_for: String,
    #[serde(default)]
    pub hint: String,
    /// 官方下载 / 发布页地址，供页面引导用户获取工具
    #[serde(default)]
    pub download_url: String,
    /// 下载安装与配置步骤说明（中文），页面按语言词典翻译展示
    #[serde(default)]
    pub install_guide: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanScriptOutput {
    pub id: String,
    pub output: String,
}

/// fscan 在某个端口上识别到的服务信息。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FscanServiceInfo {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub banner: String,
    #[serde(default)]
    pub plugin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortEntry {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    /// Nmap 服务名或 fscan 服务名；仅端口发现时为空
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub extra_info: String,
    #[serde(default)]
    pub cpe: Vec<String>,
    #[serde(default)]
    pub scripts: Vec<ScanScriptOutput>,
    #[serde(default)]
    pub fscan: Option<FscanServiceInfo>,
    /// 服务中文名 / 通用名（来自内置知识库）
    #[serde(default)]
    pub service_name: String,
    /// 服务用途与协议说明
    #[serde(default)]
    pub description: String,
    pub risk: RiskLevel,
    #[serde(default)]
    pub risk_reason: String,
    #[serde(default)]
    pub advice: String,
    /// 该端口信息的来源：rustscan / nmap / fscan 组合
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostResult {
    pub address: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os_guess: String,
    #[serde(default)]
    pub ports: Vec<PortEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFinding {
    pub level: RiskLevel,
    /// fscan / rule
    pub source: String,
    /// vuln / exposure 等
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub advice: String,
}

/// 一次工具调用的留痕（命令、状态、耗时与原始输出位置）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StageRecord {
    pub key: String,
    pub title: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub command: String,
    /// ok / skipped / warning / failed
    pub status: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub output_file: String,
    #[serde(default)]
    pub output_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanParams {
    pub target: String,
    pub target_display: String,
    pub depth: ScanDepth,
    pub port_scope: PortScopeKind,
    #[serde(default)]
    pub custom_ports: String,
    #[serde(default)]
    pub port_spec_desc: String,
    pub batch_size: u32,
    pub timeout_ms: u64,
    pub fscan_poc: bool,
    pub authorized: bool,
    #[serde(default)]
    pub agreement_version: String,
    #[serde(default)]
    pub agreement_accepted_at: String,
    /// standard / custom
    #[serde(default)]
    pub mode: ScanMode,
    /// 进阶模式下用户填写的工具命令
    #[serde(default)]
    pub custom_commands: Vec<CustomToolCommand>,
    /// 进阶模式下单工具超时（秒）
    #[serde(default)]
    pub custom_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanSummary {
    pub headline: String,
    pub host_count: usize,
    pub open_port_count: usize,
    pub service_count: usize,
    pub high_risk_count: usize,
    pub finding_count: usize,
    pub overall_risk: RiskLevel,
    #[serde(default)]
    pub bullets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanReport {
    pub task_id: String,
    pub target: String,
    pub started_at: String,
    pub duration_ms: u64,
    pub params: PortScanParams,
    #[serde(default)]
    pub tools: Vec<ToolStatus>,
    #[serde(default)]
    pub stages: Vec<StageRecord>,
    #[serde(default)]
    pub hosts: Vec<HostResult>,
    #[serde(default)]
    pub findings: Vec<ScanFinding>,
    pub summary: PortScanSummary,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanProgress {
    pub stage: String,
    pub message: String,
}

// ---------------------------------------------------------------- 测试

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spec_expands_and_dedupes() {
        let ports = parse_port_spec("443, 80，443 8000-8002; 22").unwrap();
        assert_eq!(ports, vec![22, 80, 443, 8000, 8001, 8002]);
    }

    #[test]
    fn port_spec_rejects_bad_tokens() {
        for bad in ["", "  ", "0", "65536", "100-90", "80-", "-80", "abc", "80,,x"] {
            assert!(parse_port_spec(bad).is_err(), "{bad:?} 应被拒绝");
        }
    }

    #[test]
    fn target_accepts_single_cidr_range_hostname() {
        let single = parse_target("127.0.0.1").unwrap();
        assert_eq!(single.kind, TargetKind::Single);
        assert_eq!(single.hosts, vec!["127.0.0.1"]);

        let cidr = parse_target("192.168.1.77/24").unwrap();
        assert_eq!(cidr.kind, TargetKind::Cidr);
        assert_eq!(cidr.probe_addr, "192.168.1.0/24");
        assert_eq!(cidr.hosts.len(), 254);

        let range = parse_target("192.168.1.10-12").unwrap();
        assert_eq!(range.kind, TargetKind::Range);
        assert_eq!(range.hosts, vec!["192.168.1.10", "192.168.1.11", "192.168.1.12"]);
        assert_eq!(range.probe_addr, "192.168.1.10,192.168.1.11,192.168.1.12");

        let host = parse_target("web-01.example.com").unwrap();
        assert_eq!(host.kind, TargetKind::Hostname);
        assert!(!host.is_multi);
    }

    #[test]
    fn target_rejects_oversize_and_ipv6_and_junk() {
        assert!(parse_target("10.0.0.0/23").is_err(), "/23 超过 256 台上限");
        assert!(parse_target("::1").is_err(), "IPv6 暂不支持");
        assert!(parse_target("bad host").is_err());
        assert!(parse_target("-evil.com").is_err());
        assert!(parse_target("a;b.com").is_err());
        assert!(parse_target("").is_err());
        let e = parse_target("192.168.1.10:445").unwrap_err().to_string();
        assert!(e.contains("不要附带端口"), "带端口的输入应给出明确提示：{e}");
    }

    #[test]
    fn custom_scan_request_defaults_and_serializes_camel_case() {
        let req: CustomScanRequest = serde_json::from_str(
            r#"{"commands":[{"tool":"nmap","command":"nmap -Pn -sV 127.0.0.1"}]}"#,
        )
        .unwrap();
        assert_eq!(req.timeout_secs, 900);
        assert!(req.agreement_version.is_empty());
        assert_eq!(req.commands.len(), 1);
        assert_eq!(req.commands[0].tool, "nmap");

        let req = CustomScanRequest {
            commands: vec![CustomToolCommand {
                tool: "fscan".into(),
                command: "-h 127.0.0.1 -p 445".into(),
            }],
            timeout_secs: 1200,
            agreement_version: PORTSCAN_AGREEMENT_VERSION.into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"timeoutSecs\":1200"));
        assert!(json.contains("\"agreementVersion\""));
        let back: PortScanRequest = serde_json::from_str(
            r#"{"target":"127.0.0.1","depth":"service","portScope":"top1000"}"#,
        )
        .unwrap();
        assert_eq!(back.mode, ScanMode::Standard);
        assert!(back.custom_commands.is_empty());
    }

    #[test]
    fn risk_level_ordering_matches_severity() {
        assert!(RiskLevel::Critical > RiskLevel::High);
        assert!(RiskLevel::High > RiskLevel::Medium);
        assert!(RiskLevel::Medium > RiskLevel::Low);
        assert!(RiskLevel::Low > RiskLevel::Info);
    }

    #[test]
    fn report_serializes_camel_case() {
        let report = PortScanReport {
            task_id: "t".into(),
            target: "127.0.0.1".into(),
            started_at: "2026-12-29 10:00:00".into(),
            duration_ms: 1,
            params: PortScanParams {
                target: "127.0.0.1".into(),
                target_display: "127.0.0.1".into(),
                depth: ScanDepth::Discover,
                port_scope: PortScopeKind::Top1000,
                custom_ports: String::new(),
                port_spec_desc: "常用端口".into(),
                batch_size: 1200,
                timeout_ms: 2000,
                fscan_poc: false,
                authorized: false,
                agreement_version: PORTSCAN_AGREEMENT_VERSION.into(),
                agreement_accepted_at: "2026-12-29 10:00:00".into(),
                mode: ScanMode::Standard,
                custom_commands: vec![],
                custom_timeout_secs: 0,
            },
            tools: vec![],
            stages: vec![],
            hosts: vec![],
            findings: vec![],
            summary: PortScanSummary {
                headline: "未发现开放端口".into(),
                host_count: 0,
                open_port_count: 0,
                service_count: 0,
                high_risk_count: 0,
                finding_count: 0,
                overall_risk: RiskLevel::Info,
                bullets: vec![],
            },
            warnings: vec![],
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"taskId\""));
        assert!(json.contains("\"fscanPoc\""));
        assert!(json.contains("\"overallRisk\""));
        assert!(json.contains("\"agreementVersion\""));
        assert!(json.contains("\"agreementAcceptedAt\""));
        assert!(json.contains("\"mode\":\"standard\""));
        assert!(!json.contains("task_id"));
    }
}
