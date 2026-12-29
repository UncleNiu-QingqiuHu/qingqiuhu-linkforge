//! 子域名枚举：证书透明日志（crt.sh）+ 常见前缀 DNS 探测。
//!
//! 两条来源互补：证书透明日志能发现历史上签发过证书的子域，DNS 探测能发现
//! 没有公开证书但解析存在的主机；两条来源都只做查询与解析，不做任何爆破式请求。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

use crate::dns_tool;

/// 常见子域前缀（固定清单，用于 DNS 解析探测）。
pub const COMMON_PREFIXES: [&str; 44] = [
    "www", "mail", "smtp", "pop", "imap", "webmail", "mx", "mx1", "vpn", "oa", "erp", "crm",
    "git", "gitlab", "jenkins", "test", "dev", "staging", "uat", "pre", "api", "admin", "portal",
    "sso", "auth", "ldap", "dns", "ns1", "ns2", "ftp", "ssh", "remote", "vdi", "monitor",
    "zabbix", "grafana", "kibana", "backup", "cdn", "static", "img", "m", "app", "nas",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubdomainEntry {
    pub host: String,
    /// crt.sh / dns
    pub sources: Vec<String>,
    pub addresses: Vec<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubdomainReport {
    pub domain: String,
    pub entries: Vec<SubdomainEntry>,
    /// crt.sh 查询失败原因（失败不影响 DNS 探测结果）
    pub crt_error: Option<String>,
    pub dns_probed: usize,
    pub warnings: Vec<String>,
}

fn normalize_domain(input: &str) -> Result<String, String> {
    let d = input
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty() || !d.contains('.') || d.contains(' ') || d.contains('*') {
        return Err(format!("域名格式不正确：{}", input.trim()));
    }
    Ok(d)
}

/// 从证书透明日志 JSON 中提取子域名（纯函数，便于单测）。
pub fn extract_crt_names(domain: &str, json: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    let suffix = format!(".{domain}");
    let mut names: Vec<String> = Vec::new();
    for item in arr {
        for field in ["name_value", "common_name"] {
            let Some(text) = item.get(field).and_then(|x| x.as_str()) else {
                continue;
            };
            for raw in text.split(['\n', '\r']) {
                let h = raw.trim().trim_start_matches("*.").to_ascii_lowercase();
                if h.is_empty() || h.contains(' ') {
                    continue;
                }
                if h == domain || h.ends_with(&suffix) {
                    if !names.contains(&h) {
                        names.push(h);
                    }
                }
            }
        }
    }
    names.sort();
    names
}

async fn fetch_crt(domain: &str, timeout: Duration) -> Result<String, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("Mozilla/5.0 (compatible; QingqiuhuLinkforge-SubdomainEnum/1.0)")
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败：{e}"))?;
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("crt.sh 请求失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("crt.sh 返回 HTTP {}", resp.status().as_u16()));
    }
    resp.text().await.map_err(|e| format!("读取 crt.sh 响应失败：{e}"))
}

/// 枚举指定主域的疑似子域：证书透明日志 + 常见前缀 DNS 解析。
pub async fn enumerate(domain: &str, timeout_ms: u64) -> Result<SubdomainReport, String> {
    let domain = normalize_domain(domain)?;
    let timeout = Duration::from_millis(timeout_ms.clamp(1000, 15_000));

    // 1) 证书透明日志
    let (crt_names, crt_error) = match fetch_crt(&domain, timeout).await {
        Ok(body) => (extract_crt_names(&domain, &body), None),
        Err(e) => (Vec::new(), Some(e)),
    };

    // 2) 常见前缀 DNS 探测
    let resolver = dns_tool::default_resolvers()
        .into_iter()
        .next()
        .map(|(_, _, ip)| ip)
        .ok_or("没有可用的 DNS 解析器")?;

    let mut set = tokio::task::JoinSet::new();
    for prefix in COMMON_PREFIXES {
        let host = format!("{prefix}.{domain}");
        set.spawn(async move {
            let res = dns_tool::query_resolver(resolver, &host, 1, Duration::from_millis(1500)).await;
            (host, res)
        });
    }

    let mut merged: BTreeMap<String, SubdomainEntry> = BTreeMap::new();
    for name in &crt_names {
        merged.insert(
            name.clone(),
            SubdomainEntry {
                host: name.clone(),
                sources: vec!["crt.sh".into()],
                addresses: Vec::new(),
                note: "来自证书透明日志".into(),
            },
        );
    }

    let mut dns_probed = 0usize;
    while let Some(joined) = set.join_next().await {
        let Ok((host, res)) = joined else { continue };
        dns_probed += 1;
        let addrs: Vec<String> = match res {
            Ok(p) if p.rcode == 0 => p.answers.into_iter().map(|a| a.value).collect(),
            _ => Vec::new(),
        };
        if addrs.is_empty() {
            continue;
        }
        let entry = merged.entry(host.clone()).or_insert_with(|| SubdomainEntry {
            host: host.clone(),
            sources: Vec::new(),
            addresses: Vec::new(),
            note: "DNS 解析存在".into(),
        });
        if !entry.sources.iter().any(|s| s == "dns") {
            entry.sources.push("dns".into());
        }
        for a in addrs {
            if !entry.addresses.contains(&a) {
                entry.addresses.push(a);
            }
        }
    }

    // 对 crt.sh 来源但尚未解析的条目补一次 A 查询（并发，短超时）
    let need_resolve: Vec<String> = merged
        .iter()
        .filter(|(_, e)| e.addresses.is_empty())
        .map(|(h, _)| h.clone())
        .collect();
    if !need_resolve.is_empty() {
        let mut set2 = tokio::task::JoinSet::new();
        for host in need_resolve {
            set2.spawn(async move {
                let res =
                    dns_tool::query_resolver(resolver, &host, 1, Duration::from_millis(1500)).await;
                (host, res)
            });
        }
        while let Some(joined) = set2.join_next().await {
            let Ok((host, res)) = joined else { continue };
            if let Ok(p) = res {
                if p.rcode == 0 && !p.answers.is_empty() {
                    if let Some(entry) = merged.get_mut(&host) {
                        for a in p.answers {
                            if !entry.addresses.contains(&a.value) {
                                entry.addresses.push(a.value);
                            }
                        }
                    }
                }
            }
        }
    }

    let entries: Vec<SubdomainEntry> = merged.into_values().collect();
    let mut warnings = Vec::new();
    if let Some(e) = &crt_error {
        warnings.push(format!("证书透明日志查询失败：{e}；当前结果仅包含 DNS 探测命中的子域。"));
    }
    if entries.is_empty() {
        warnings.push("未发现子域：证书透明日志无记录，常见前缀也未解析到地址。".into());
    }

    Ok(SubdomainReport {
        domain,
        entries,
        crt_error,
        dns_probed,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_domain_strips_scheme_and_path() {
        assert_eq!(normalize_domain("https://Example.com/a/b").unwrap(), "example.com");
        assert_eq!(normalize_domain("example.com.").unwrap(), "example.com");
        assert!(normalize_domain("localhost").is_err());
        assert!(normalize_domain("*.example.com").is_err());
    }

    #[test]
    fn extracts_names_from_crt_json() {
        let json = r#"[
            {"name_value": "www.example.com\n*.example.com", "common_name": "example.com"},
            {"name_value": "api.example.com", "common_name": "api.example.com"},
            {"name_value": "evil-example.com", "common_name": "evil-example.com"}
        ]"#;
        let names = extract_crt_names("example.com", json);
        assert_eq!(names, vec!["api.example.com", "example.com", "www.example.com"]);
    }

    #[test]
    fn bad_crt_json_yields_empty() {
        assert!(extract_crt_names("example.com", "not json").is_empty());
        assert!(extract_crt_names("example.com", "{}").is_empty());
    }

    #[tokio::test]
    #[ignore = "需要外网与 crt.sh 可达"]
    async fn real_enum_example_com() {
        let r = enumerate("example.com", 5000).await.unwrap();
        assert!(r.dns_probed == COMMON_PREFIXES.len());
        assert!(!r.entries.is_empty());
    }
}
