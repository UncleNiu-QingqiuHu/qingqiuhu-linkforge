//! 公网出口地址查询：多源并发 HTTP，仅用于展示参考，不参与任何探测决策。
//!
//! 每个源独立设置超时并并发执行，单源失败不影响其余源；
//! 结果保留每个源的原始状态，由前端/报告自行判断是否存在多个出口地址。

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// 单个查询源的返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicIpSource {
    /// 源名称（页面展示用）
    pub name: String,
    pub url: String,
    /// 查询到的 IPv4 地址；失败时为 None
    pub ip: Option<String>,
    /// 归属地或地区说明（仅部分源提供）
    pub location: String,
    /// 失败原因；成功时为空串
    pub error: String,
    pub elapsed_ms: u64,
}

/// 公网 IPv4 查询源：(名称, URL)。国内可达性优先，海外源用于交叉验证。
pub const PUBLIC_IP_SOURCES: &[(&str, &str)] = &[
    ("3322.net", "https://ip.3322.net"),
    ("ifconfig.me", "https://ifconfig.me/ip"),
    ("icanhazip.com", "https://icanhazip.com"),
    ("ip.sb", "https://api.ip.sb/ip"),
    ("Cloudflare trace", "https://www.cloudflare.com/cdn-cgi/trace"),
    // ipip.net 可额外返回归属地，但实测对请求频率敏感、偶发 HTTP 400，放在最后作为补充源
    ("ipip.net", "https://myip.ipip.net/"),
];

/// 默认单源超时（毫秒）。
pub const DEFAULT_PUBLIC_IP_TIMEOUT_MS: u64 = 4500;

fn http_client(timeout: Duration) -> reqwest::Client {
    static PROVIDER: OnceLock<()> = OnceLock::new();
    PROVIDER.get_or_init(|| {
        // reqwest 选用不带默认加密后端的构建，需显式安装 ring provider；
        // 若进程内已安装过会返回 Err，忽略即可。
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    reqwest::Client::builder()
        .user_agent(concat!("qqhu-linkforge/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .connect_timeout(timeout / 2)
        .build()
        .unwrap_or_default()
}

fn truncate(s: &str, max_chars: usize) -> String {
    let t: String = s.chars().take(max_chars).collect();
    if t.len() < s.len() {
        format!("{t}…")
    } else {
        t
    }
}

/// 从任意文本中提取第一个合法 IPv4 地址。
///
/// 仅接受四段点分十进制且每段 0–255；用于纯文本响应、回调脚本与键值对文本。
pub fn extract_ipv4(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let token = &text[start..j];
            if token.parse::<std::net::Ipv4Addr>().is_ok() {
                return Some(token.to_string());
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

/// 解析 ipip.net 文本响应：`当前 IP：1.2.3.4  来自于：中国 广东 深圳  电信`。
pub fn parse_ipip(text: &str) -> (Option<String>, String) {
    let ip = extract_ipv4(text);
    let location = text
        .split_once("来自于")
        .map(|(_, rest)| {
            rest.trim_start_matches(|c: char| c == '：' || c == ':' || c.is_whitespace())
                .trim()
                .to_string()
        })
        .unwrap_or_default();
    (ip, location)
}

/// 解析 Cloudflare `/cdn-cgi/trace` 的 `ip=` 与 `loc=` 行。
pub fn parse_cloudflare_trace(text: &str) -> (Option<String>, String) {
    let mut ip: Option<String> = None;
    let mut loc = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            let v = v.trim();
            if v.parse::<std::net::Ipv4Addr>().is_ok() {
                ip = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("loc=") {
            let v = v.trim();
            if !v.is_empty() {
                loc = format!("地区代码 {v}");
            }
        }
    }
    (ip, loc)
}

/// 按源名称选择解析方式。
pub fn parse_source(name: &str, body: &str) -> (Option<String>, String) {
    match name {
        "ipip.net" => parse_ipip(body),
        "Cloudflare trace" => parse_cloudflare_trace(body),
        _ => (extract_ipv4(body), String::new()),
    }
}

/// 并发查询全部公网 IPv4 源，返回顺序与 [`PUBLIC_IP_SOURCES`] 一致。
///
/// `timeout_ms` 夹取到 1000–15000 毫秒，作用于每个源的单次请求。
pub async fn public_ip_probe(timeout_ms: u64) -> Vec<PublicIpSource> {
    let timeout = Duration::from_millis(timeout_ms.clamp(1000, 15000));
    let client = http_client(timeout);

    let mut handles = Vec::with_capacity(PUBLIC_IP_SOURCES.len());
    for (name, url) in PUBLIC_IP_SOURCES {
        let client = client.clone();
        let name = name.to_string();
        let url = url.to_string();
        handles.push(tokio::spawn(async move {
            let started = Instant::now();
            let result = fetch_one(&client, &name, &url).await;
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let (ip, location, error) = match result {
                Ok((ip, location)) => (Some(ip), location, String::new()),
                Err(e) => (None, String::new(), e),
            };
            PublicIpSource {
                name,
                url,
                ip,
                location,
                error,
                elapsed_ms,
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        match h.await {
            Ok(v) => out.push(v),
            Err(e) => out.push(PublicIpSource {
                name: "未知源".into(),
                url: String::new(),
                ip: None,
                location: String::new(),
                error: format!("查询任务异常：{}", truncate(&e.to_string(), 120)),
                elapsed_ms: 0,
            }),
        }
    }
    out
}

async fn fetch_one(client: &reqwest::Client, name: &str, url: &str) -> Result<(String, String), String> {
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "text/plain, */*")
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "请求超时".to_string()
            } else {
                format!("请求失败：{}", truncate(&e.to_string(), 140))
            }
        })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("读取响应失败：{}", truncate(&e.to_string(), 140)))?;
    let head: String = body.chars().take(4096).collect();
    let (ip, location) = parse_source(name, &head);
    match ip {
        Some(ip) => Ok((ip, location)),
        None => Err("响应中未找到 IPv4 地址".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ipv4_from_various_bodies() {
        assert_eq!(
            extract_ipv4("当前 IP：120.234.219.251  来自于：中国 广东 惠州  移动"),
            Some("120.234.219.251".into())
        );
        assert_eq!(
            extract_ipv4("ipCallback({ip:\"183.58.8.154\"})"),
            Some("183.58.8.154".into())
        );
        assert_eq!(extract_ipv4("183.58.8.154\n"), Some("183.58.8.154".into()));
        assert_eq!(extract_ipv4("no address here"), None);
        assert_eq!(extract_ipv4("999.1.1.1 and 1.2.3"), None);
        assert_eq!(
            extract_ipv4("first 10.0.0.1 then 10.0.0.2"),
            Some("10.0.0.1".into())
        );
    }

    #[test]
    fn parses_ipip_text_with_location() {
        let (ip, loc) = parse_ipip("当前 IP：120.234.219.251  来自于：中国 广东 惠州  移动\n");
        assert_eq!(ip.as_deref(), Some("120.234.219.251"));
        assert_eq!(loc, "中国 广东 惠州  移动");

        let (ip, loc) = parse_ipip("unexpected body");
        assert!(ip.is_none());
        assert!(loc.is_empty());
    }

    #[test]
    fn parses_cloudflare_trace() {
        let text = "fl=1\nh=www.cloudflare.com\nip=183.58.8.154\nts=1\nloc=CN\n";
        let (ip, loc) = parse_cloudflare_trace(text);
        assert_eq!(ip.as_deref(), Some("183.58.8.154"));
        assert_eq!(loc, "地区代码 CN");
    }

    #[test]
    fn parse_source_dispatches_by_name() {
        assert_eq!(
            parse_source("Cloudflare trace", "ip=1.2.3.4\nloc=CN\n"),
            (Some("1.2.3.4".into()), "地区代码 CN".into())
        );
        assert_eq!(
            parse_source("3322.net", "183.58.8.154"),
            (Some("183.58.8.154".into()), String::new())
        );
        assert_eq!(parse_source("other", "text"), (None, String::new()));
    }

    /// 真实网络验证：至少有一个源返回公网 IPv4。默认忽略，手动执行。
    #[tokio::test]
    #[ignore]
    async fn real_public_ip_probe_returns_at_least_one_address() {
        let results = public_ip_probe(DEFAULT_PUBLIC_IP_TIMEOUT_MS).await;
        for r in &results {
            eprintln!(
                "{:<18} ip={:?} loc={:?} err={:?} {}ms",
                r.name, r.ip, r.location, r.error, r.elapsed_ms
            );
        }
        assert_eq!(results.len(), PUBLIC_IP_SOURCES.len());
        let ok: Vec<&PublicIpSource> = results.iter().filter(|r| r.ip.is_some()).collect();
        assert!(!ok.is_empty(), "多源查询至少应有一个源成功");
    }
}
