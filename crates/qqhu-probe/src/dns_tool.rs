//! DNS 深度诊断：记录类型查询、多解析器对比、SPF / DMARC 检查。
//!
//! 不引入额外依赖：直接按 RFC 1035 构造 UDP 查询并解析响应，支持
//! A / AAAA / CNAME / MX / TXT / NS / SOA 与压缩指针，查询时附带 EDNS0 OPT
//! 记录并读取响应中的 AD 位，用于判断解析器是否完成了 DNSSEC 验证。

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// 支持的记录类型（界面顺序）。
pub const RECORD_TYPES: [&str; 7] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"];

static QUERY_ID: AtomicU16 = AtomicU16::new(0x4c00);

pub fn qtype_of(name: &str) -> Option<u16> {
    match name.trim().to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        _ => None,
    }
}

fn type_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        _ => "OTHER",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolverResult {
    pub resolver: String,
    pub label: String,
    pub ok: bool,
    pub rcode: String,
    pub answers: Vec<DnsRecord>,
    pub elapsed_ms: f64,
    /// 响应头 AD 位：解析器声明已完成 DNSSEC 验证
    pub dnssec_ad: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailAuth {
    pub kind: String,
    pub present: bool,
    pub record: Option<String>,
    /// SPF 的 all 限定符或 DMARC 的 p= 策略
    pub policy: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsToolReport {
    pub target: String,
    pub record_type: String,
    pub results: Vec<ResolverResult>,
    pub spf: EmailAuth,
    pub dmarc: EmailAuth,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------- 报文编解码

fn encode_name(name: &str) -> Result<Vec<u8>, String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(vec![0]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(format!("域名包含空标签：{name}"));
        }
        if label.len() > 63 {
            return Err(format!("域名标签过长：{label}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len() > 255 {
        return Err(format!("域名总长度超过 255 字节：{name}"));
    }
    Ok(out)
}

/// 构造标准查询报文：RD=1，附加 EDNS0 OPT（UDP 4096，DO=1）。
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT（OPT）
    pkt.extend_from_slice(&encode_name(name)?);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    // OPT RR：root / type 41 / class 4096 / TTL DO=1 / RDLEN 0
    pkt.push(0);
    pkt.extend_from_slice(&41u16.to_be_bytes());
    pkt.extend_from_slice(&4096u16.to_be_bytes());
    pkt.extend_from_slice(&0x0000_8000u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    Ok(pkt)
}

fn read_name(buf: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut next_pos = start;
    let mut guard = 0usize;

    loop {
        guard += 1;
        if guard > 64 {
            return Err("DNS 名称压缩指针成环".into());
        }
        if pos >= buf.len() {
            return Err("DNS 报文截断".into());
        }
        let len = buf[pos];
        if len == 0 {
            if !jumped {
                next_pos = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err("DNS 报文截断".into());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | buf[pos + 1] as usize;
            if !jumped {
                next_pos = pos + 2;
                jumped = true;
            }
            if ptr >= buf.len() {
                return Err("DNS 压缩指针越界".into());
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err("DNS 标签类型不支持".into());
        }
        let end = pos + 1 + len as usize;
        if end > buf.len() {
            return Err("DNS 报文截断".into());
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..end]).to_string());
        pos = end;
        if !jumped {
            next_pos = pos;
        }
    }
    Ok((labels.join("."), next_pos))
}

fn rcode_name(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

pub struct ParsedResponse {
    pub rcode: u8,
    pub ad: bool,
    pub answers: Vec<DnsRecord>,
}

fn parse_response(buf: &[u8], expect_id: u16) -> Result<ParsedResponse, String> {
    if buf.len() < 12 {
        return Err("DNS 响应过短".into());
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expect_id {
        return Err("DNS 响应 ID 不匹配".into());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS 报文不是响应".into());
    }
    let rcode = (flags & 0x000F) as u8;
    let ad = flags & 0x0020 != 0;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, next) = read_name(buf, pos)?;
        pos = next + 4;
        if pos > buf.len() {
            return Err("DNS 问题区截断".into());
        }
    }

    let mut answers = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(buf, pos)?;
        pos = next;
        if pos + 10 > buf.len() {
            return Err("DNS 应答记录截断".into());
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > buf.len() {
            return Err("DNS 应答数据截断".into());
        }
        let value = decode_rdata(buf, rtype, rdata_start, rdata_end)?;
        if let Some(v) = value {
            answers.push(DnsRecord {
                record_type: type_name(rtype).to_string(),
                value: v,
                ttl,
            });
        }
        pos = rdata_end;
    }

    Ok(ParsedResponse { rcode, ad, answers })
}

fn decode_rdata(
    buf: &[u8],
    rtype: u16,
    start: usize,
    end: usize,
) -> Result<Option<String>, String> {
    let rd = &buf[start..end];
    let value = match rtype {
        1 => {
            if rd.len() != 4 {
                return Err("A 记录长度异常".into());
            }
            format!("{}.{}.{}.{}", rd[0], rd[1], rd[2], rd[3])
        }
        28 => {
            if rd.len() != 16 {
                return Err("AAAA 记录长度异常".into());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rd);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        2 | 5 | 12 => read_name(buf, start)?.0,
        15 => {
            if rd.len() < 3 {
                return Err("MX 记录长度异常".into());
            }
            let pref = u16::from_be_bytes([rd[0], rd[1]]);
            let host = read_name(buf, start + 2)?.0;
            format!("{pref} {host}")
        }
        16 => {
            let mut parts: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < rd.len() {
                let l = rd[i] as usize;
                i += 1;
                if i + l > rd.len() {
                    return Err("TXT 记录长度异常".into());
                }
                parts.push(String::from_utf8_lossy(&rd[i..i + l]).to_string());
                i += l;
            }
            parts.join("")
        }
        6 => {
            let (mname, p1) = read_name(buf, start)?;
            let (rname, p2) = read_name(buf, p1)?;
            if p2 + 20 > end {
                return Err("SOA 记录长度异常".into());
            }
            let serial = u32::from_be_bytes([buf[p2], buf[p2 + 1], buf[p2 + 2], buf[p2 + 3]]);
            let refresh = u32::from_be_bytes([buf[p2 + 4], buf[p2 + 5], buf[p2 + 6], buf[p2 + 7]]);
            let retry = u32::from_be_bytes([buf[p2 + 8], buf[p2 + 9], buf[p2 + 10], buf[p2 + 11]]);
            let expire = u32::from_be_bytes([buf[p2 + 12], buf[p2 + 13], buf[p2 + 14], buf[p2 + 15]]);
            let minimum = u32::from_be_bytes([buf[p2 + 16], buf[p2 + 17], buf[p2 + 18], buf[p2 + 19]]);
            format!("{mname} {rname} serial={serial} refresh={refresh} retry={retry} expire={expire} min={minimum}")
        }
        _ => return Ok(None),
    };
    Ok(Some(value))
}

// ---------------------------------------------------------------- 查询执行

/// 向指定解析器发一次 UDP 查询。
pub async fn query_resolver(
    resolver: IpAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<ParsedResponse, String> {
    let id = QUERY_ID.fetch_add(1, Ordering::Relaxed);
    let pkt = build_query(id, name, qtype)?;
    let bind: SocketAddr = if resolver.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("创建 UDP 套接字失败：{e}"))?;
    sock.connect(SocketAddr::new(resolver, 53))
        .await
        .map_err(|e| format!("连接解析器失败：{e}"))?;
    sock.send(&pkt)
        .await
        .map_err(|e| format!("发送 DNS 查询失败：{e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| "查询超时".to_string())?
        .map_err(|e| format!("接收 DNS 响应失败：{e}"))?;
    parse_response(&buf[..n], id)
}

/// 默认解析器清单：系统 DNS 优先，其后是常见公共 DNS。
pub fn default_resolvers() -> Vec<(String, String, IpAddr)> {
    let mut out: Vec<(String, String, IpAddr)> = Vec::new();
    let mut push = |label: &str, ip: IpAddr| {
        if !out.iter().any(|(_, _, x)| *x == ip) {
            out.push((label.to_string(), ip.to_string(), ip));
        }
    };

    for iface in qqhu_sys::host().interfaces() {
        for s in &iface.dns_servers {
            if let Ok(ip) = s.parse::<IpAddr>() {
                push("系统默认", ip);
            }
        }
    }
    push("阿里公共 DNS", "223.5.5.5".parse().unwrap());
    push("腾讯 DNSPod", "119.29.29.29".parse().unwrap());
    push("Google DNS", "8.8.8.8".parse().unwrap());
    push("Cloudflare DNS", "1.1.1.1".parse().unwrap());
    out
}

/// 解析用户传入的解析器列表（IP 字面量，留空则用默认清单）。
pub fn parse_resolvers(spec: &[String]) -> Vec<(String, String, IpAddr)> {
    let mut out = Vec::new();
    for s in spec {
        let t = s.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(ip) = t.parse::<IpAddr>() {
            if !out.iter().any(|(_, _, x): &(String, String, IpAddr)| *x == ip) {
                out.push(("自定义解析器".to_string(), ip.to_string(), ip));
            }
        }
    }
    out
}

/// 对一个解析器执行查询并整理成结果行。
pub async fn query_one(
    label: &str,
    resolver: IpAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> ResolverResult {
    let started = Instant::now();
    let res = query_resolver(resolver, name, qtype, timeout).await;
    let elapsed_ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    match res {
        Ok(p) => ResolverResult {
            resolver: resolver.to_string(),
            label: label.to_string(),
            ok: p.rcode == 0,
            rcode: rcode_name(p.rcode).to_string(),
            answers: p.answers,
            elapsed_ms,
            dnssec_ad: p.ad,
            error: if p.rcode == 0 {
                None
            } else {
                Some(format!("解析器返回 {}", rcode_name(p.rcode)))
            },
        },
        Err(e) => ResolverResult {
            resolver: resolver.to_string(),
            label: label.to_string(),
            ok: false,
            rcode: "ERROR".to_string(),
            answers: Vec::new(),
            elapsed_ms,
            dnssec_ad: false,
            error: Some(e),
        },
    }
}

fn evaluate_spf(records: &[DnsRecord]) -> EmailAuth {
    let spf = records
        .iter()
        .map(|r| r.value.as_str())
        .find(|v| v.to_ascii_lowercase().starts_with("v=spf1"));
    match spf {
        None => EmailAuth {
            kind: "SPF".into(),
            present: false,
            record: None,
            policy: None,
            note: "未发现 SPF 记录：外部可直接伪造该域发信，建议发布 v=spf1 记录。".into(),
        },
        Some(v) => {
            let lower = v.to_ascii_lowercase();
            let policy = if lower.contains("+all") {
                Some("+all".to_string())
            } else if lower.contains("-all") {
                Some("-all".to_string())
            } else if lower.contains("~all") {
                Some("~all".to_string())
            } else if lower.contains("?all") {
                Some("?all".to_string())
            } else {
                None
            };
            let note = match policy.as_deref() {
                Some("+all") => "SPF 以 +all 结尾，等于允许任意主机发信，配置无效。".to_string(),
                Some("-all") => "SPF 以 -all 结尾，未授权发信方将被直接拒绝，策略最严格。".to_string(),
                Some("~all") => "SPF 以 ~all 结尾，未授权发信方标记为软失败，属于常见折中配置。".to_string(),
                Some("?all") => "SPF 以 ?all 结尾，未明确授权策略，防护效果有限。".to_string(),
                _ => "SPF 记录未包含 all 限定符，策略不完整。".to_string(),
            };
            EmailAuth {
                kind: "SPF".into(),
                present: true,
                record: Some(v.to_string()),
                policy,
                note,
            }
        }
    }
}

fn evaluate_dmarc(records: &[DnsRecord]) -> EmailAuth {
    let rec = records
        .iter()
        .map(|r| r.value.as_str())
        .find(|v| v.to_ascii_lowercase().starts_with("v=dmarc1"));
    match rec {
        None => EmailAuth {
            kind: "DMARC".into(),
            present: false,
            record: None,
            policy: None,
            note: "未发现 DMARC 记录（_dmarc 子域 TXT）：收件方无法按策略处置伪造邮件。".into(),
        },
        Some(v) => {
            let policy = v.split(';').find_map(|part| {
                let p = part.trim();
                let lower = p.to_ascii_lowercase();
                lower.strip_prefix("p=").map(|x| x.trim().to_string())
            });
            let note = match policy.as_deref() {
                Some("reject") => "DMARC 策略 p=reject：伪造邮件将被拒收。".to_string(),
                Some("quarantine") => "DMARC 策略 p=quarantine：伪造邮件将进入隔离区。".to_string(),
                Some("none") => "DMARC 策略 p=none：仅监控不拦截，建议观察后收紧到 quarantine 或 reject。".to_string(),
                _ => "DMARC 记录缺少 p= 策略字段，配置不完整。".to_string(),
            };
            EmailAuth {
                kind: "DMARC".into(),
                present: true,
                record: Some(v.to_string()),
                policy,
                note,
            }
        }
    }
}

/// 完整 DNS 诊断：指定记录类型在多解析器上并发查询，并补充 SPF / DMARC 检查。
pub async fn diagnose(
    target: &str,
    record_type: &str,
    resolvers: Option<Vec<String>>,
    timeout_ms: u64,
) -> Result<DnsToolReport, String> {
    let name = target.trim().trim_end_matches('.').to_string();
    if name.is_empty() {
        return Err("请填写要查询的域名。".into());
    }
    let qtype = qtype_of(record_type).ok_or_else(|| format!("不支持的记录类型：{record_type}"))?;
    let list = match resolvers.filter(|v| !v.is_empty()) {
        Some(v) => parse_resolvers(&v),
        None => default_resolvers(),
    };
    if list.is_empty() {
        return Err("没有可用的解析器，请至少填写一个 DNS 服务器 IP。".into());
    }
    let timeout = Duration::from_millis(timeout_ms.clamp(500, 10_000));

    let mut results = Vec::with_capacity(list.len());
    for (label, _, ip) in &list {
        results.push(query_one(label, *ip, &name, qtype, timeout).await);
    }

    // 邮件认证记录只对 TXT 查询顺带做一次，失败不影响主结果
    let (spf, dmarc) = if qtype == 16 {
        let resolver = list[0].2;
        let txt = query_resolver(resolver, &name, 16, timeout)
            .await
            .map(|p| p.answers)
            .unwrap_or_default();
        let dmarc_name = format!("_dmarc.{name}");
        let dmarc_txt = query_resolver(resolver, &dmarc_name, 16, timeout)
            .await
            .map(|p| p.answers)
            .unwrap_or_default();
        (evaluate_spf(&txt), evaluate_dmarc(&dmarc_txt))
    } else {
        (
            EmailAuth {
                kind: "SPF".into(),
                present: false,
                record: None,
                policy: None,
                note: "选择 TXT 记录类型后一并检查 SPF / DMARC。".into(),
            },
            EmailAuth {
                kind: "DMARC".into(),
                present: false,
                record: None,
                policy: None,
                note: "选择 TXT 记录类型后一并检查 SPF / DMARC。".into(),
            },
        )
    };

    let mut warnings = Vec::new();
    let answered: Vec<&ResolverResult> = results.iter().filter(|r| r.ok).collect();
    if answered.is_empty() {
        if results.iter().any(|r| r.rcode == "NXDOMAIN") {
            warnings.push("解析器返回 NXDOMAIN：域名不存在。".to_string());
        } else {
            warnings.push("所有解析器均未返回成功结果，请检查域名或本机网络。".to_string());
        }
    } else {
        // 不同解析器返回的答案集合不一致时给出提示
        let mut sets: Vec<Vec<String>> = answered
            .iter()
            .map(|r| {
                let mut v: Vec<String> = r.answers.iter().map(|a| a.value.clone()).collect();
                v.sort();
                v
            })
            .collect();
        sets.sort();
        sets.dedup();
        if sets.len() > 1 {
            warnings.push("不同解析器返回结果不一致，可能存在线路调度、缓存差异或 DNS 污染。".to_string());
        }
        if qtype == 16 {
            if !spf.present {
                warnings.push("未发现 SPF 记录。".to_string());
            }
            if spf.policy.as_deref() == Some("+all") {
                warnings.push("SPF 记录为 +all，等同于允许任意来源发信。".to_string());
            }
            if !dmarc.present {
                warnings.push("未发现 DMARC 记录。".to_string());
            }
        }
    }

    Ok(DnsToolReport {
        target: name,
        record_type: record_type.trim().to_ascii_uppercase(),
        results,
        spf,
        dmarc,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_name_basic() {
        let out = encode_name("example.com").unwrap();
        assert_eq!(out, vec![7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        assert_eq!(encode_name(".").unwrap(), vec![0]);
        assert!(encode_name("a..b").is_err());
    }

    #[test]
    fn build_query_has_edns_opt() {
        let q = build_query(0x1234, "example.com", 1).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        // ARCOUNT = 1
        assert_eq!(&q[10..12], &[0x00, 0x01]);
        // 末尾 11 字节为 OPT RR
        let tail = &q[q.len() - 11..];
        assert_eq!(tail[0], 0);
        assert_eq!(&tail[1..3], &[0x00, 0x29]);
        assert_eq!(&tail[3..5], &[0x10, 0x00]);
    }

    /// 构造一个 A 记录的响应报文，校验解析逻辑（含名称压缩指针）。
    #[test]
    fn parse_a_answer_with_pointer() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        // question: example.com A IN
        pkt.extend_from_slice(&encode_name("example.com").unwrap());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // answer: name pointer to offset 12, A 93.184.216.34 ttl 300
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 34]);

        let parsed = parse_response(&pkt, 0x1234).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert!(!parsed.ad);
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.answers[0].record_type, "A");
        assert_eq!(parsed.answers[0].value, "93.184.216.34");
        assert_eq!(parsed.answers[0].ttl, 300);
    }

    #[test]
    fn parse_txt_and_mx() {
        // TXT: "v=spf1 -all"
        let txt = b"v=spf1 -all";
        let mut rdata = Vec::new();
        rdata.push(txt.len() as u8);
        rdata.extend_from_slice(txt);
        let mut pkt2 = Vec::new();
        pkt2.extend_from_slice(&7u16.to_be_bytes());
        pkt2.extend_from_slice(&0x8180u16.to_be_bytes());
        pkt2.extend_from_slice(&1u16.to_be_bytes());
        pkt2.extend_from_slice(&1u16.to_be_bytes());
        pkt2.extend_from_slice(&0u16.to_be_bytes());
        pkt2.extend_from_slice(&0u16.to_be_bytes());
        pkt2.extend_from_slice(&encode_name("example.com").unwrap());
        pkt2.extend_from_slice(&16u16.to_be_bytes());
        pkt2.extend_from_slice(&1u16.to_be_bytes());
        pkt2.extend_from_slice(&[0xC0, 0x0C]);
        pkt2.extend_from_slice(&16u16.to_be_bytes());
        pkt2.extend_from_slice(&1u16.to_be_bytes());
        pkt2.extend_from_slice(&60u32.to_be_bytes());
        pkt2.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt2.extend_from_slice(&rdata);

        let parsed = parse_response(&pkt2, 7).unwrap();
        assert_eq!(parsed.answers[0].value, "v=spf1 -all");
    }

    #[test]
    fn evaluate_spf_policies() {
        let mk = |v: &str| vec![DnsRecord { record_type: "TXT".into(), value: v.into(), ttl: 60 }];
        assert!(!evaluate_spf(&[]).present);
        let strict = evaluate_spf(&mk("v=spf1 include:_spf.example.com -all"));
        assert_eq!(strict.policy.as_deref(), Some("-all"));
        assert!(strict.note.contains("-all"));
        let bad = evaluate_spf(&mk("v=spf1 +all"));
        assert!(bad.note.contains("+all"));
    }

    #[test]
    fn evaluate_dmarc_policy() {
        let mk = |v: &str| vec![DnsRecord { record_type: "TXT".into(), value: v.into(), ttl: 60 }];
        let r = evaluate_dmarc(&mk("v=DMARC1; p=reject; rua=mailto:a@example.com"));
        assert!(r.present);
        assert_eq!(r.policy.as_deref(), Some("reject"));
        assert!(evaluate_dmarc(&[]).note.contains("未发现"));
    }

    #[test]
    fn qtype_mapping() {
        assert_eq!(qtype_of("a"), Some(1));
        assert_eq!(qtype_of("AAAA"), Some(28));
        assert_eq!(qtype_of("MX"), Some(15));
        assert_eq!(qtype_of("TXT"), Some(16));
        assert_eq!(qtype_of("NOPE"), None);
    }

    #[tokio::test]
    #[ignore = "需要外网 DNS 可达"]
    async fn real_query_example_com() {
        let r = diagnose("example.com", "A", None, 3000).await.unwrap();
        assert!(r.results.iter().any(|x| x.ok && !x.answers.is_empty()));
    }
}
