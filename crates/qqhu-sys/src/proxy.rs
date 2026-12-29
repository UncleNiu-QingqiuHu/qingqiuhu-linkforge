//! 代理摘要：进程环境变量与系统（Windows 用户级 WinHTTP / IE）代理配置。
//!
//! 仅做只读采集与展示，不修改任何代理设置；也**不做**外网探测。
//! Windows 使用 `WinHttpGetIEProxyConfigForCurrentUser`，不解析本地化的命令行文本。

use serde::{Deserialize, Serialize};

/// 命中的代理环境变量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEnvEntry {
    pub name: String,
    pub value: String,
}

/// 系统级代理配置摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxy {
    /// 当前平台是否提供系统代理读取 API
    pub available: bool,
    /// 是否存在显式代理、PAC 或自动检测配置
    pub enabled: bool,
    /// 代理服务器，如 `127.0.0.1:7890` 或 `http=...;https=...`
    pub server: String,
    /// 绕过代理的地址列表
    pub bypass: String,
    /// 自动配置脚本（PAC）地址
    pub pac_url: String,
    /// 是否启用自动检测设置
    pub auto_detect: bool,
    /// 数据来源说明
    pub source: String,
    /// 面向用户的补充说明
    pub note: String,
}

/// 代理摘要：环境变量 + 系统代理。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxySummary {
    pub env: Vec<ProxyEnvEntry>,
    pub system: SystemProxy,
}

const ENV_KEYS: [&str; 4] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];

/// 采集当前进程的代理摘要。
pub fn proxy_summary() -> ProxySummary {
    proxy_summary_with(|k| std::env::var(k).ok())
}

/// 注入式环境变量读取，便于单元测试。
fn proxy_summary_with<F>(get: F) -> ProxySummary
where
    F: Fn(&str) -> Option<String>,
{
    let mut env: Vec<ProxyEnvEntry> = Vec::new();
    for key in ENV_KEYS {
        // 同时检查大写与小写形式；Windows 环境变量大小写不敏感，Unix 上两者都可能出现
        for candidate in [key.to_string(), key.to_ascii_lowercase()] {
            if env.iter().any(|e| e.name.eq_ignore_ascii_case(&candidate)) {
                continue;
            }
            if let Some(v) = get(&candidate) {
                let v = v.trim().to_string();
                if !v.is_empty() {
                    env.push(ProxyEnvEntry {
                        name: candidate,
                        value: v,
                    });
                }
            }
        }
    }
    ProxySummary {
        env,
        system: system_proxy(),
    }
}

#[cfg(windows)]
fn system_proxy() -> SystemProxy {
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpGetIEProxyConfigForCurrentUser, WINHTTP_CURRENT_USER_IE_PROXY_CONFIG,
    };

    const SOURCE: &str = "Windows 用户代理配置（WinHTTP / IE）";

    let mut raw = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    // SAFETY: raw 是零初始化的输出结构，API 成功时填充由 GlobalAlloc 分配的字符串指针
    let ok = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut raw) };
    if ok == 0 {
        return SystemProxy {
            available: false,
            enabled: false,
            server: String::new(),
            bypass: String::new(),
            pac_url: String::new(),
            auto_detect: false,
            source: SOURCE.into(),
            note: "读取系统代理配置失败，请在系统网络设置中手动查看。".into(),
        };
    }

    // SAFETY: 指针要么为空，要么是 API 分配的以 0 结尾的 UTF-16 字符串；读取后立即释放
    let server = unsafe { take_wide(raw.lpszProxy) };
    let bypass = unsafe { take_wide(raw.lpszProxyBypass) };
    let pac_url = unsafe { take_wide(raw.lpszAutoConfigUrl) };
    let auto_detect = raw.fAutoDetect != 0;
    let enabled = !server.is_empty() || !pac_url.is_empty() || auto_detect;

    let note = if enabled {
        "来自 WinHTTP / IE 用户代理配置，仅影响遵循系统代理的应用；TUN 或浏览器插件代理不在此体现。".into()
    } else {
        "直接访问（没有代理服务器）".into()
    };

    SystemProxy {
        available: true,
        enabled,
        server,
        bypass,
        pac_url,
        auto_detect,
        source: SOURCE.into(),
        note,
    }
}

#[cfg(windows)]
unsafe fn take_wide(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
    windows_sys::Win32::Foundation::GlobalFree(p as *mut core::ffi::c_void);
    s
}

#[cfg(not(windows))]
fn system_proxy() -> SystemProxy {
    SystemProxy {
        available: false,
        enabled: false,
        server: String::new(),
        bypass: String::new(),
        pac_url: String::new(),
        auto_detect: false,
        source: "当前平台未接入系统代理 API".into(),
        note: "仅检测进程环境变量中的代理设置；系统代理请在操作系统网络设置中查看。".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_proxy_env_case_insensitively_and_skips_empty() {
        let summary = proxy_summary_with(|k| match k {
            "http_proxy" => Some(" http://127.0.0.1:8080 ".into()),
            "HTTPS_PROXY" => Some("http://127.0.0.1:8443".into()),
            "NO_PROXY" => Some("   ".into()),
            _ => None,
        });
        assert_eq!(
            summary.env,
            vec![
                ProxyEnvEntry {
                    name: "http_proxy".into(),
                    value: "http://127.0.0.1:8080".into(),
                },
                ProxyEnvEntry {
                    name: "HTTPS_PROXY".into(),
                    value: "http://127.0.0.1:8443".into(),
                },
            ]
        );
        assert!(summary.system.note.len() > 0 || !summary.system.available);
    }

    #[test]
    fn upper_case_wins_when_both_forms_exist() {
        let summary = proxy_summary_with(|k| match k {
            "ALL_PROXY" => Some("socks5://127.0.0.1:1080".into()),
            "all_proxy" => Some("socks5://127.0.0.1:9999".into()),
            _ => None,
        });
        assert_eq!(summary.env.len(), 1);
        assert_eq!(summary.env[0].name, "ALL_PROXY");
        assert_eq!(summary.env[0].value, "socks5://127.0.0.1:1080");
    }

    /// 真实环境：不 panic；Windows 上应能读到系统代理配置接口。
    #[test]
    fn live_proxy_summary_is_infallible() {
        let s = proxy_summary();
        assert!(!s.system.source.is_empty());
        #[cfg(windows)]
        assert!(s.system.available, "Windows 上应能调用 WinHttpGetIEProxyConfigForCurrentUser");
    }
}
