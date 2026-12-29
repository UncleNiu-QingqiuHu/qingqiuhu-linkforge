//! 基线核查的本机自动检查：只读取本机只读配置并给出「符合 / 不符合 / 未判定」与证据。
//!
//! 设计边界：
//! - 只覆盖能由本机客观读到的技术项（账号策略、登录锁定与锁屏、RDP / Telnet、安全启动、
//!   事件日志配置、防恶意代码状态），组织与流程类条款仍由核查人人工填写；
//! - 证据文本写清读了哪个接口、取到什么值，拿不到就明确说拿不到，不把「未检查」当「符合」；
//! - 当前仅 Windows 支持，macOS / Linux 返回 `supported = false` 并说明原因。

use serde::{Deserialize, Serialize};

/// 单条条款的自动检查结果。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AutoFinding {
    /// 对应清单条目 id，例如 `DJBH-8.1.4.1-01`、`ISO-A.8.15`。
    pub id: String,
    /// 自动结论：`pass` / `fail` / `unchecked`（未判定，仅补充证据）。
    pub verdict: String,
    /// 证据文本：读取到的实际值、阈值依据与覆盖范围。
    pub evidence: String,
}

/// 本机自动检查结果。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BaselineAutoCheck {
    pub supported: bool,
    pub reason: String,
    pub findings: Vec<AutoFinding>,
}

fn finding(id: &str, verdict: &str, evidence: impl Into<String>) -> AutoFinding {
    AutoFinding {
        id: id.to_string(),
        verdict: verdict.to_string(),
        evidence: evidence.into(),
    }
}

/// 执行本机自动检查。
pub fn auto_check() -> BaselineAutoCheck {
    #[cfg(windows)]
    {
        imp::collect()
    }
    #[cfg(not(windows))]
    {
        BaselineAutoCheck {
            supported: false,
            reason: "本机自动检查当前仅支持 Windows（读取本机账号策略、注册表与事件日志配置）；macOS / Linux 请按核查方法人工核对。".into(),
            findings: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------- 纯解析与评估（跨平台可单测）

/// 本机账号策略，字段缺失表示该项未读到。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AccountPolicy {
    pub min_length: Option<u32>,
    pub max_age_days: Option<u32>,
    pub min_age_days: Option<u32>,
    pub history: Option<u32>,
    pub lockout_threshold: Option<u32>,
    pub lockout_duration_min: Option<u32>,
    pub lockout_window_min: Option<u32>,
    /// 密码复杂度要求，仅管理员权限下通过 secedit 导出可读到。
    pub complexity: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DefenderFacts {
    pub available: bool,
    pub antivirus_enabled: bool,
    pub realtime_enabled: bool,
    pub signature_age_days: Option<u32>,
    pub other_products: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Facts {
    pub net_accounts: Option<AccountPolicy>,
    pub screen_lock_secs: Option<u32>,
    pub rdp_enabled: Option<bool>,
    pub rdp_nla: Option<bool>,
    pub telnet_running: Option<bool>,
    pub secure_boot: Option<u32>,
    pub eventlog_start: Option<u32>,
    pub security_log_max_bytes: Option<u32>,
    pub security_log_retention: Option<u32>,
    pub defender: DefenderFacts,
}

fn parse_first_u32(v: &str) -> Option<u32> {
    let v = v.trim();
    let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        if v.contains("从不") || v.to_lowercase().contains("never") {
            Some(0)
        } else {
            None
        }
    } else {
        digits.parse().ok()
    }
}

/// 解析 `net accounts` 输出，同时兼容简体中文与英文标签。
pub(crate) fn parse_net_accounts(text: &str) -> AccountPolicy {
    let mut p = AccountPolicy::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let k: String = key
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '.')
            .collect();
        let v = parse_first_u32(value);
        if v.is_none() {
            continue;
        }
        if k.contains("最短使用期限") || k.contains("minimumpasswordage") {
            p.min_age_days = v;
        } else if k.contains("最长使用期限") || k.contains("maximumpasswordage") {
            p.max_age_days = v;
        } else if k.contains("密码长度最小值") || k.contains("minimumpasswordlength") {
            p.min_length = v;
        } else if k.contains("历史") || k.contains("passwordhistory") {
            p.history = v;
        } else if k.contains("锁定阈值") || k.contains("lockoutthreshold") {
            p.lockout_threshold = v;
        } else if k.contains("锁定持续时间") || k.contains("lockoutduration") {
            p.lockout_duration_min = v;
        } else if k.contains("锁定观测窗口") || k.contains("lockoutobservationwindow") {
            p.lockout_window_min = v;
        }
    }
    p
}

/// 解析 `secedit /export /areas SECURITYPOLICY` 导出的 INI，只取本模块关心的键。
pub(crate) fn parse_secedit(text: &str) -> AccountPolicy {
    let mut p = AccountPolicy::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let k = key.trim();
        let v = parse_first_u32(value);
        match k {
            "MinimumPasswordLength" => p.min_length = v,
            "MaximumPasswordAge" => p.max_age_days = v,
            "MinimumPasswordAge" => p.min_age_days = v,
            "PasswordHistorySize" => p.history = v,
            "LockoutBadCount" => p.lockout_threshold = v,
            "LockoutDuration" => p.lockout_duration_min = v,
            "ResetLockoutCount" => p.lockout_window_min = v,
            "PasswordComplexity" => p.complexity = v.map(|n| n != 0),
            _ => {}
        }
    }
    p
}

/// 合并 `net accounts` 与 secedit 的结果，后者能补上复杂度等字段。
pub(crate) fn merge_policy(mut base: AccountPolicy, extra: Option<AccountPolicy>) -> AccountPolicy {
    if let Some(e) = extra {
        // secedit 直接读本地安全策略，字段更权威，有值时以它为准
        base.min_length = e.min_length.or(base.min_length);
        base.max_age_days = e.max_age_days.or(base.max_age_days);
        base.min_age_days = e.min_age_days.or(base.min_age_days);
        base.history = e.history.or(base.history);
        base.lockout_threshold = e.lockout_threshold.or(base.lockout_threshold);
        base.lockout_duration_min = e.lockout_duration_min.or(base.lockout_duration_min);
        base.lockout_window_min = e.lockout_window_min.or(base.lockout_window_min);
        base.complexity = e.complexity.or(base.complexity);
    }
    base
}

fn fmt_days(v: Option<u32>) -> String {
    match v {
        Some(0) => "0（永不过期）".to_string(),
        Some(n) => format!("{n} 天"),
        None => "未读取到".to_string(),
    }
}

fn fmt_opt(v: Option<u32>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "未读取到".into())
}

/// 依据采集到的事实推理出逐条结论。纯函数，便于用合成数据单测。
pub(crate) fn evaluate(f: &Facts) -> Vec<AutoFinding> {
    let mut out: Vec<AutoFinding> = Vec::new();

    // ---------------- 口令策略：DJBH-8.1.4.1-01
    match &f.net_accounts {
        None => out.push(finding(
            "DJBH-8.1.4.1-01",
            "unchecked",
            "未读取到本机账号策略（net accounts 输出无法解析或命令被拒绝），需人工核对口令长度、有效期与复杂度。",
        )),
        Some(p) => match (p.min_length, p.max_age_days) {
            (Some(len), Some(max_age)) => {
                let mut fails: Vec<String> = Vec::new();
                if len < 8 {
                    fails.push(format!("密码最小长度 {len} < 8"));
                }
                if max_age == 0 || max_age > 90 {
                    fails.push(format!("密码最长使用期限 {}", fmt_days(Some(max_age))));
                }
                if p.complexity == Some(false) {
                    fails.push("未启用密码复杂度要求".into());
                }
                let complexity_txt = match p.complexity {
                    Some(true) => "已启用密码复杂度".to_string(),
                    Some(false) => "未启用密码复杂度".to_string(),
                    None => "密码复杂度需管理员权限（secedit 导出）核对，本次未读到".to_string(),
                };
                let ev = format!(
                    "本机账号策略：密码最小长度 {len}，最长使用期限 {}，最短使用期限 {}，历史口令 {} 个，{complexity_txt}；判定阈值按等保三级常见整改口径（长度 ≥ 8、有效期 1–90 天）",
                    fmt_days(Some(max_age)),
                    fmt_days(p.min_age_days),
                    p.history.map(|n| n.to_string()).unwrap_or_else(|| "未读取到".into()),
                );
                if fails.is_empty() {
                    out.push(finding("DJBH-8.1.4.1-01", "pass", ev));
                } else {
                    out.push(finding(
                        "DJBH-8.1.4.1-01",
                        "fail",
                        format!("{ev}；不符合项：{}", fails.join("、")),
                    ));
                }
            }
            _ => out.push(finding(
                "DJBH-8.1.4.1-01",
                "unchecked",
                format!(
                    "账号策略部分字段未读到（最小长度 {}、最长使用期限 {}），需人工核对。",
                    fmt_opt(p.min_length),
                    fmt_opt(p.max_age_days)
                ),
            )),
        },
    }

    // ---------------- 登录失败处理与超时退出：DJBH-8.1.4.1-02
    match &f.net_accounts {
        None => out.push(finding(
            "DJBH-8.1.4.1-02",
            "unchecked",
            "未读取到本机账号策略，无法判断登录失败锁定配置，需人工核对。",
        )),
        Some(p) => match (p.lockout_threshold, p.lockout_duration_min) {
            (Some(t), Some(d)) => {
                let mut fails: Vec<String> = Vec::new();
                if t == 0 {
                    fails.push("未启用登录失败锁定（锁定阈值 0）".into());
                }
                if d == 0 {
                    fails.push("锁定持续时间为 0".into());
                }
                if f.screen_lock_secs.is_none() {
                    fails.push("未检测到自动锁屏或超时退出配置".into());
                }
                let lock_txt = match f.screen_lock_secs {
                    Some(s) => format!("自动锁屏/超时退出 {s} 秒"),
                    None => "自动锁屏/超时退出未配置".to_string(),
                };
                let ev = format!(
                    "登录失败阈值 {t} 次，锁定持续时间 {d} 分钟，观测窗口 {} 分钟；{lock_txt}（来源：net accounts 与本机锁屏策略注册表）",
                    fmt_opt(p.lockout_window_min)
                );
                if fails.is_empty() {
                    out.push(finding("DJBH-8.1.4.1-02", "pass", ev));
                } else {
                    out.push(finding(
                        "DJBH-8.1.4.1-02",
                        "fail",
                        format!("{ev}；不符合项：{}", fails.join("、")),
                    ));
                }
            }
            _ => out.push(finding(
                "DJBH-8.1.4.1-02",
                "unchecked",
                format!(
                    "锁定策略字段未读到（阈值 {}、锁定时间 {}），需人工核对。",
                    fmt_opt(p.lockout_threshold),
                    fmt_opt(p.lockout_duration_min)
                ),
            )),
        },
    }

    // ---------------- 远程管理防窃听：DJBH-8.1.4.1-03
    {
        let mut parts: Vec<String> = Vec::new();
        let mut fails: Vec<String> = Vec::new();
        match f.rdp_enabled {
            Some(true) => {
                let nla_txt = match f.rdp_nla {
                    Some(true) => "已强制 NLA",
                    Some(false) => "未强制 NLA",
                    None => "NLA 配置未读到",
                };
                parts.push(format!("RDP 已启用（{nla_txt}）"));
                if f.rdp_nla != Some(true) {
                    fails.push("RDP 已启用但未强制 NLA，存在弱认证与明文协商风险".into());
                }
            }
            Some(false) => parts.push("RDP 未启用".into()),
            None => parts.push("RDP 开关未读到".into()),
        }
        match f.telnet_running {
            Some(true) => {
                parts.push("Telnet 服务已启用".into());
                fails.push("Telnet 服务处于启用状态（明文远程管理）".into());
            }
            Some(false) => parts.push("Telnet 服务未安装或已禁用".into()),
            None => {}
        }
        let ev = format!(
            "{}；仅覆盖本机 RDP 与 Telnet，SSH、Web 管理、带外管理等其余远程管理面需人工核查",
            parts.join("，")
        );
        let verdict = if !fails.is_empty() {
            "fail"
        } else if f.rdp_enabled.is_some() || f.telnet_running.is_some() {
            "pass"
        } else {
            "unchecked"
        };
        if verdict == "fail" {
            out.push(finding(
                "DJBH-8.1.4.1-03",
                verdict,
                format!("{ev}；不符合项：{}", fails.join("、")),
            ));
        } else {
            out.push(finding("DJBH-8.1.4.1-03", verdict, ev));
        }
    }

    // ---------------- 启动链可信验证：DJBH-8.1.4.6-01
    match f.secure_boot {
        Some(1) => out.push(finding(
            "DJBH-8.1.4.6-01",
            "pass",
            "UEFI Secure Boot 已启用（注册表 HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State\\UEFISecureBootEnabled = 1）。",
        )),
        Some(0) => out.push(finding(
            "DJBH-8.1.4.6-01",
            "fail",
            "UEFI Secure Boot 未启用（UEFISecureBootEnabled = 0），启动链缺少可信根校验。",
        )),
        _ => out.push(finding(
            "DJBH-8.1.4.6-01",
            "unchecked",
            "未读取到 UEFI Secure Boot 状态（可能为 Legacy BIOS 或虚拟机），需人工确认启动链可信验证机制。",
        )),
    }

    // ---------------- 审计日志：DJBH-8.1.4.3-01 与 ISO-A.8.15
    {
        let ev;
        let verdict;
        match f.eventlog_start {
            Some(4) => {
                verdict = "fail";
                ev = "EventLog 服务启动类型为禁用（Start = 4），安全审计日志无法采集。".to_string();
            }
            Some(start) => {
                verdict = "unchecked";
                let size_mb = f.security_log_max_bytes.map(|b| {
                    if b >= 1024 * 1024 {
                        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
                    } else {
                        format!("{} KB", b / 1024)
                    }
                });
                let detail = match (size_mb, f.security_log_retention) {
                    (Some(sz), Some(ret)) => {
                        format!("Security 日志上限 {sz}，覆盖策略 Retention = {ret}")
                    }
                    _ => "Security 日志容量与留存策略需管理员权限读取（当前未提权或未读到）".to_string(),
                };
                ev = format!(
                    "EventLog 服务启动类型 {}，{detail}；本机无法证明日志实际留存不少于 6 个月，需结合日志产生速率与集中审计平台人工确认",
                    if start == 2 { "2（自动）" } else { "非自动" },
                );
            }
            None => {
                verdict = "unchecked";
                ev = "未读取到 EventLog 服务配置，需人工确认审计策略与日志留存。".to_string();
            }
        }
        out.push(finding("DJBH-8.1.4.3-01", verdict, ev.clone()));
        out.push(finding("ISO-A.8.15", verdict, ev));
    }

    // ---------------- 防恶意代码：DJBH-8.1.4.5-01 与 ISO-A.8.7
    {
        let d = &f.defender;
        let has_third = !d.other_products.is_empty();
        let defender_txt = format!(
            "Microsoft Defender：防病毒 {}，实时防护 {}，特征库年龄 {}",
            if d.antivirus_enabled { "已启用" } else { "未启用" },
            if d.realtime_enabled { "已启用" } else { "未启用" },
            d.signature_age_days
                .map(|a| format!("{a} 天"))
                .unwrap_or_else(|| "未知".into()),
        );
        let (verdict, ev) = if d.available && (!has_third || d.antivirus_enabled) {
            if !d.antivirus_enabled || !d.realtime_enabled {
                ("fail", format!("{defender_txt}；不符合项：防病毒或实时防护未启用"))
            } else {
                match d.signature_age_days {
                    Some(a) if a <= 7 => ("pass", defender_txt),
                    Some(a) if a > 30 => (
                        "fail",
                        format!("{defender_txt}；不符合项：特征库超过 30 天未更新"),
                    ),
                    Some(_) => (
                        "unchecked",
                        format!("{defender_txt}；特征库更新超过 7 天，需人工确认更新策略"),
                    ),
                    None => (
                        "unchecked",
                        format!("{defender_txt}；特征库更新时间未知，需人工确认"),
                    ),
                }
            }
        } else if has_third {
            (
                "unchecked",
                format!(
                    "本机注册的防恶意代码产品：{}；{defender_txt}（第三方产品接管时 Defender 自动停用属正常）；系统接口无法读取第三方产品的实时防护与特征库更新时间，需人工核对",
                    d.other_products.join("、")
                ),
            )
        } else {
            (
                "unchecked",
                "未能读取 Defender 或第三方防恶意代码状态（可能系统接口不可用或权限不足），需人工核对防护软件覆盖与特征库更新时间。".to_string(),
            )
        };
        out.push(finding("DJBH-8.1.4.5-01", verdict, ev.clone()));
        out.push(finding("ISO-A.8.7", verdict, ev));
    }

    // ---------------- ISO-A.8.5 安全认证机制：仅补充证据，不下结论
    {
        let ev = match &f.net_accounts {
            Some(p) => format!(
                "本机口令策略：最小长度 {}，最长使用期限 {}，锁定阈值 {}；本机操作系统层面未读取到 MFA 配置，认证协议与业务系统 MFA 需人工核查",
                fmt_opt(p.min_length),
                fmt_days(p.max_age_days),
                fmt_opt(p.lockout_threshold),
            ),
            None => "未读取到本机口令策略；认证机制与 MFA 需人工核查。".to_string(),
        };
        out.push(finding("ISO-A.8.5", "unchecked", ev));
    }

    out
}

// ---------------------------------------------------------------- Windows 采集

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_dword(root: HKEY, subkey: &str, value: &str) -> Option<u32> {
        let sk = wide(subkey);
        let vn = wide(value);
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegGetValueW(
                root,
                sk.as_ptr(),
                vn.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                &mut data as *mut u32 as *mut c_void,
                &mut size,
            )
        };
        if rc == 0 {
            Some(data)
        } else {
            None
        }
    }

    fn read_sz(root: HKEY, subkey: &str, value: &str) -> Option<String> {
        let sk = wide(subkey);
        let vn = wide(value);
        let mut buf = vec![0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                root,
                sk.as_ptr(),
                vn.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
            )
        };
        if rc != 0 {
            return None;
        }
        let n = (size as usize / 2).saturating_sub(1).min(buf.len());
        Some(String::from_utf16_lossy(&buf[..n]))
    }

    /// 运行只读命令并收集标准输出，超时则终止子进程并返回 None。
    fn run_capture(program: &str, args: &[&str], timeout: Duration) -> Option<Vec<u8>> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .ok()?;
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if start.elapsed() > timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return None,
            }
        }
        let mut out = Vec::new();
        child.stdout.take()?.read_to_end(&mut out).ok()?;
        Some(out)
    }

    fn decode_console(bytes: &[u8]) -> String {
        match std::str::from_utf8(bytes) {
            Ok(s) => s.to_string(),
            Err(_) => encoding_rs::GBK.decode(bytes).0.into_owned(),
        }
    }

    fn decode_text_file(bytes: &[u8]) -> String {
        if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
            let units: Vec<u16> = bytes[2..]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
            String::from_utf8_lossy(&bytes[3..]).into_owned()
        } else {
            decode_console(bytes)
        }
    }

    /// 管理员权限下用 secedit 导出本地安全策略，补全密码复杂度等字段。
    fn export_security_policy() -> Option<AccountPolicy> {
        let path = std::env::temp_dir().join(format!("qqhu-secpol-{}.inf", std::process::id()));
        let p = path.to_string_lossy().to_string();
        let out = run_capture(
            "secedit",
            &["/export", "/cfg", &p, "/areas", "SECURITYPOLICY"],
            Duration::from_secs(8),
        );
        let parsed = if out.is_some() {
            std::fs::read(&path)
                .ok()
                .map(|b| parse_secedit(&decode_text_file(&b)))
        } else {
            None
        };
        let _ = std::fs::remove_file(&path);
        parsed
    }

    #[derive(Debug, serde::Deserialize)]
    struct PsDefender {
        available: bool,
        #[serde(default)]
        antivirus: bool,
        #[serde(default)]
        realtime: bool,
        #[serde(default)]
        age: Option<i64>,
    }

    #[derive(Debug, serde::Deserialize)]
    struct PsAv {
        #[serde(default)]
        name: String,
        #[serde(default)]
        state: String,
    }

    #[derive(Debug, serde::Deserialize)]
    struct PsOut {
        defender: Option<PsDefender>,
        #[serde(default)]
        av: Vec<PsAv>,
    }

    fn collect_defender() -> DefenderFacts {
        let script = "$ErrorActionPreference='SilentlyContinue'; \
$d=@{available=$false}; \
try{$m=Get-MpComputerStatus -ErrorAction Stop; $d=@{available=$true;antivirus=[bool]$m.AntivirusEnabled;realtime=[bool]$m.RealTimeProtectionEnabled;age=[int]$m.AntivirusSignatureAge}}catch{}; \
$av=@(); try{$p=Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop; $av=@($p | ForEach-Object { @{name=[string]$_.displayName;state=('0x{0:x}' -f [int64]$_.productState)} })}catch{}; \
@{defender=$d;av=$av} | ConvertTo-Json -Compress -Depth 4";
        let Some(bytes) = run_capture(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            Duration::from_secs(15),
        ) else {
            return DefenderFacts::default();
        };
        let text = decode_console(&bytes);
        let trimmed = text.trim().trim_start_matches('\u{feff}');
        let Ok(parsed) = serde_json::from_str::<PsOut>(trimmed) else {
            return DefenderFacts::default();
        };
        let av: Vec<String> = parsed
            .av
            .into_iter()
            .map(|p| {
                let name = p.name.trim().to_string();
                if p.state.is_empty() {
                    name
                } else {
                    format!("{name}（productState={}）", p.state)
                }
            })
            .filter(|s| !s.is_empty())
            .collect();
        // 65535（0xFFFF）是 Defender 未运行时的占位值，不能当成特征库年龄
        let age = parsed
            .defender
            .as_ref()
            .and_then(|d| d.age)
            .filter(|a| *a >= 0 && *a < 65535)
            .map(|a| a as u32);
        match parsed.defender {
            Some(d) if d.available => DefenderFacts {
                available: true,
                antivirus_enabled: d.antivirus,
                realtime_enabled: d.realtime,
                signature_age_days: age,
                other_products: av,
            },
            _ => DefenderFacts {
                available: false,
                antivirus_enabled: false,
                realtime_enabled: false,
                signature_age_days: None,
                other_products: av,
            },
        }
    }

    pub(super) fn collect() -> BaselineAutoCheck {
        // 账号策略：net accounts 非管理员即可读；管理员再补 secedit 的复杂度等字段
        let net_policy = run_capture("net", &["accounts"], Duration::from_secs(8))
            .map(|b| parse_net_accounts(&decode_console(&b)))
            .filter(|p| {
                p.min_length.is_some()
                    || p.max_age_days.is_some()
                    || p.lockout_threshold.is_some()
            });
        let extra = if crate::host().is_elevated() {
            export_security_policy()
        } else {
            None
        };
        let accounts = net_policy.map(|p| merge_policy(p, extra));

        // 超时退出：组策略「交互式登录：机器不活动限制」或安全的屏幕保护
        let inactivity = read_dword(
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "InactivityTimeoutSecs",
        )
        .unwrap_or(0);
        let ss_active = read_sz(HKEY_CURRENT_USER, "Control Panel\\Desktop", "ScreenSaveActive")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let ss_secure = read_sz(
            HKEY_CURRENT_USER,
            "Control Panel\\Desktop",
            "ScreenSaverIsSecure",
        )
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
        let ss_timeout = read_sz(HKEY_CURRENT_USER, "Control Panel\\Desktop", "ScreenSaveTimeOut")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let screen_lock_secs = if inactivity > 0 {
            Some(inactivity)
        } else if ss_active && ss_secure && ss_timeout > 0 {
            Some(ss_timeout)
        } else {
            None
        };

        // 远程管理面
        let deny = read_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
            "fDenyTSConnections",
        );
        let rdp_enabled = deny.map(|v| v == 0);
        let rdp_nla = read_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
            "UserAuthentication",
        )
        .map(|v| v != 0);
        let telnet_running = read_dword(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Services\\TlntSvr",
            "Start",
        )
        .map(|v| v != 4);

        let facts = Facts {
            net_accounts: accounts,
            screen_lock_secs,
            rdp_enabled,
            rdp_nla,
            telnet_running,
            secure_boot: read_dword(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                "UEFISecureBootEnabled",
            ),
            eventlog_start: read_dword(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\EventLog",
                "Start",
            ),
            security_log_max_bytes: read_dword(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security",
                "MaxSize",
            ),
            security_log_retention: read_dword(
                HKEY_LOCAL_MACHINE,
                "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Security",
                "Retention",
            ),
            defender: collect_defender(),
        };

        BaselineAutoCheck {
            supported: true,
            reason: String::new(),
            findings: evaluate(&facts),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZH_NET_ACCOUNTS: &str = "强制用户在时间到期之后多久必须注销?:     从不\n\
密码最短使用期限(天):                    0\n\
密码最长使用期限(天):                    90\n\
密码长度最小值:                          8\n\
保持的密码历史记录长度:                  5\n\
锁定阈值:                                5\n\
锁定持续时间(分):                        10\n\
锁定观测窗口(分):                        10\n\
计算机角色:                              WORKSTATION\n";

    const EN_NET_ACCOUNTS: &str = "Minimum password age (days):                 0\n\
Maximum password age (days):                 90\n\
Minimum password length:                     8\n\
Length of password history maintained:       5\n\
Lockout threshold:                           5\n\
Lockout duration (minutes):                  10\n\
Lockout observation window (minutes):        10\n";

    #[test]
    fn parses_chinese_and_english_net_accounts() {
        let zh = parse_net_accounts(ZH_NET_ACCOUNTS);
        assert_eq!(zh.min_length, Some(8));
        assert_eq!(zh.max_age_days, Some(90));
        assert_eq!(zh.min_age_days, Some(0));
        assert_eq!(zh.history, Some(5));
        assert_eq!(zh.lockout_threshold, Some(5));
        assert_eq!(zh.lockout_duration_min, Some(10));
        assert_eq!(zh.lockout_window_min, Some(10));

        let en = parse_net_accounts(EN_NET_ACCOUNTS);
        assert_eq!(en.min_length, Some(8));
        assert_eq!(en.max_age_days, Some(90));
        assert_eq!(en.lockout_duration_min, Some(10));
    }

    #[test]
    fn parses_never_as_zero() {
        let p = parse_net_accounts("密码最长使用期限(天): 从不\n锁定阈值: 从不\n");
        assert_eq!(p.max_age_days, Some(0));
        assert_eq!(p.lockout_threshold, Some(0));
    }

    #[test]
    fn parses_secedit_and_merges_complexity() {
        let ini = "[Unicode]\nUnicode=yes\n[System Access]\nMinimumPasswordAge = 0\nMaximumPasswordAge = 60\nMinimumPasswordLength = 12\nPasswordComplexity = 1\nPasswordHistorySize = 10\nLockoutBadCount = 5\nLockoutDuration = 15\nResetLockoutCount = 15\n";
        let sec = parse_secedit(ini);
        assert_eq!(sec.complexity, Some(true));
        assert_eq!(sec.min_length, Some(12));
        assert_eq!(sec.max_age_days, Some(60));
        let base = parse_net_accounts(ZH_NET_ACCOUNTS);
        let merged = merge_policy(base, Some(sec));
        assert_eq!(merged.max_age_days, Some(60));
        assert_eq!(merged.complexity, Some(true));
    }

    fn strong_facts() -> Facts {
        Facts {
            net_accounts: Some(AccountPolicy {
                min_length: Some(8),
                max_age_days: Some(90),
                min_age_days: Some(0),
                history: Some(5),
                lockout_threshold: Some(5),
                lockout_duration_min: Some(10),
                lockout_window_min: Some(10),
                complexity: Some(true),
            }),
            screen_lock_secs: Some(600),
            rdp_enabled: Some(true),
            rdp_nla: Some(true),
            telnet_running: Some(false),
            secure_boot: Some(1),
            eventlog_start: Some(2),
            security_log_max_bytes: Some(20 * 1024 * 1024),
            security_log_retention: Some(0),
            defender: DefenderFacts {
                available: true,
                antivirus_enabled: true,
                realtime_enabled: true,
                signature_age_days: Some(2),
                other_products: vec![],
            },
        }
    }

    fn verdict_of<'a>(f: &'a [AutoFinding], id: &str) -> &'a str {
        f.iter().find(|x| x.id == id).map(|x| x.verdict.as_str()).unwrap_or("missing")
    }

    #[test]
    fn all_strong_facts_pass_and_carry_evidence() {
        let f = evaluate(&strong_facts());
        for id in ["DJBH-8.1.4.1-01", "DJBH-8.1.4.1-02", "DJBH-8.1.4.1-03", "DJBH-8.1.4.6-01", "DJBH-8.1.4.5-01", "ISO-A.8.7"] {
            assert_eq!(verdict_of(&f, id), "pass", "{id} 应判符合");
        }
        // 日志类只能给证据，不能自动判符合
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.3-01"), "unchecked");
        assert_eq!(verdict_of(&f, "ISO-A.8.15"), "unchecked");
        assert_eq!(verdict_of(&f, "ISO-A.8.5"), "unchecked");
        assert!(f.iter().all(|x| !x.evidence.trim().is_empty()));
    }

    #[test]
    fn weak_policy_fails_with_specific_reasons() {
        let mut facts = strong_facts();
        facts.net_accounts = Some(AccountPolicy {
            min_length: Some(6),
            max_age_days: Some(0),
            lockout_threshold: Some(0),
            lockout_duration_min: Some(0),
            complexity: Some(false),
            ..Default::default()
        });
        facts.screen_lock_secs = None;
        let f = evaluate(&facts);
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.1-01"), "fail");
        let ev1 = &f.iter().find(|x| x.id == "DJBH-8.1.4.1-01").unwrap().evidence;
        assert!(ev1.contains("最小长度 6"));
        assert!(ev1.contains("未启用密码复杂度"));
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.1-02"), "fail");
        let ev2 = &f.iter().find(|x| x.id == "DJBH-8.1.4.1-02").unwrap().evidence;
        assert!(ev2.contains("锁定阈值 0") || ev2.contains("未启用登录失败锁定"));
        assert!(ev2.contains("自动锁屏"));
    }

    #[test]
    fn rdp_without_nla_and_telnet_fail() {
        let mut facts = strong_facts();
        facts.rdp_nla = Some(false);
        facts.telnet_running = Some(true);
        let f = evaluate(&facts);
        let ev = &f.iter().find(|x| x.id == "DJBH-8.1.4.1-03").unwrap();
        assert_eq!(ev.verdict, "fail");
        assert!(ev.evidence.contains("未强制 NLA"));
        assert!(ev.evidence.contains("Telnet"));
    }

    #[test]
    fn missing_registry_values_stay_unchecked() {
        let facts = Facts::default();
        let f = evaluate(&facts);
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.1-01"), "unchecked");
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.1-02"), "unchecked");
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.1-03"), "unchecked");
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.6-01"), "unchecked");
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.3-01"), "unchecked");
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.5-01"), "unchecked");
    }

    #[test]
    fn stale_or_disabled_defender_is_reported() {
        let mut facts = strong_facts();
        facts.defender.signature_age_days = Some(45);
        assert_eq!(verdict_of(&evaluate(&facts), "DJBH-8.1.4.5-01"), "fail");

        let mut facts = strong_facts();
        facts.defender.realtime_enabled = false;
        let f = evaluate(&facts);
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.5-01"), "fail");
        assert_eq!(verdict_of(&f, "ISO-A.8.7"), "fail");

        // 第三方杀软接管 Defender 时不得误判为不符合
        let mut facts = strong_facts();
        facts.defender = DefenderFacts {
            available: true,
            antivirus_enabled: false,
            realtime_enabled: false,
            signature_age_days: None,
            other_products: vec!["某第三方杀毒（productState=0x61000）".into()],
        };
        let f = evaluate(&facts);
        assert_eq!(verdict_of(&f, "DJBH-8.1.4.5-01"), "unchecked");
        assert_eq!(verdict_of(&f, "ISO-A.8.7"), "unchecked");
        let ev = &f.iter().find(|x| x.id == "DJBH-8.1.4.5-01").unwrap().evidence;
        assert!(ev.contains("某第三方杀毒"));
        assert!(ev.contains("特征库年龄 未知"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_auto_check_produces_findings() {
        let r = auto_check();
        assert!(r.supported);
        assert!(r.findings.len() >= 8);
        assert!(r.findings.iter().any(|f| f.id == "DJBH-8.1.4.1-01"));
        for f in &r.findings {
            assert!(
                matches!(f.verdict.as_str(), "pass" | "fail" | "unchecked"),
                "非法的自动结论：{}",
                f.verdict
            );
            assert!(!f.evidence.trim().is_empty(), "{} 缺少证据", f.id);
        }
    }
}
