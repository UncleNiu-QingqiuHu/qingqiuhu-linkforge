//! 三类外部工具输出的解析：RustScan 文本、Nmap XML、fscan JSON。

use crate::knowledge::parse_risk_text;
use qqhu_core::RiskLevel;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use serde_json::Value;

// ---------------------------------------------------------------- RustScan

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredHost {
    pub host: String,
    pub ports: Vec<u16>,
}

/// 解析 RustScan `-g` 输出。2.4.1 的格式是每台主机一行：`127.0.0.1 -> [135,445]`。
///
/// 解析失败的行直接跳过而不是整段失败，避免个别进度/日志行污染结果；
/// 同一主机出现多行时合并端口并去重。
pub fn parse_rustscan(text: &str) -> Vec<DiscoveredHost> {
    let mut hosts: Vec<DiscoveredHost> = Vec::new();
    for line in text.lines() {
        let line = strip_ansi(line);
        let line = line.trim();
        let Some((left, right)) = line.split_once("->") else {
            continue;
        };
        let host = left
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim()
            .to_string();
        if host.is_empty() {
            continue;
        }
        let Some(open) = right.find('[') else { continue };
        let Some(close_rel) = right[open + 1..].find(']') else {
            continue;
        };
        let ports_part = &right[open + 1..open + 1 + close_rel];
        let mut ports: Vec<u16> = ports_part
            .split(',')
            .filter_map(|p| p.trim().parse::<u16>().ok())
            .filter(|p| *p > 0)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            continue;
        }
        if let Some(existing) = hosts.iter_mut().find(|h| h.host == host) {
            existing.ports.extend(ports);
            existing.ports.sort_unstable();
            existing.ports.dedup();
        } else {
            hosts.push(DiscoveredHost { host, ports });
        }
    }
    sort_hosts(&mut hosts);
    hosts
}

pub fn sort_hosts(hosts: &mut [DiscoveredHost]) {
    hosts.sort_by(|a, b| host_sort_key(&a.host).cmp(&host_sort_key(&b.host)));
}

fn host_sort_key(host: &str) -> (u32, String) {
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => (u32::from(ip), String::new()),
        Err(_) => (u32::MAX, host.to_string()),
    }
}

fn strip_ansi(s: &str) -> String {
    if !s.contains('\u{1b}') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------- Nmap XML

#[derive(Debug, Clone, Default)]
pub struct NmapPort {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    pub service: String,
    pub product: String,
    pub version: String,
    pub extra_info: String,
    pub cpe: Vec<String>,
    pub scripts: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct NmapHost {
    pub address: String,
    pub hostname: String,
    pub os_guess: String,
    pub ports: Vec<NmapPort>,
}

fn attr(e: &BytesStart, name: &str) -> String {
    e.try_get_attribute(name)
        .ok()
        .flatten()
        .and_then(|a| a.normalized_value(quick_xml::XmlVersion::Implicit1_0).ok().map(|v| v.into_owned()))
        .unwrap_or_default()
}

fn tag(e: &BytesStart) -> String {
    e.name().as_ref().to_string()
}

fn open_element(
    e: &BytesStart,
    state: &mut NmapParseState,
    self_closing: bool,
) {
    match tag(e).as_str() {
        "host" => {
            if self_closing {
                return;
            }
            state.host = Some(NmapHost::default());
            state.port = None;
        }
        "address" => {
            let addr = attr(e, "addr");
            let kind = attr(e, "addrtype");
            if let Some(h) = state.host.as_mut() {
                if !addr.is_empty()
                    && (kind == "ipv4" || kind == "ipv6")
                    && (h.address.is_empty() || kind == "ipv4")
                {
                    h.address = addr;
                }
            }
        }
        "hostname" => {
            let name = attr(e, "name");
            let kind = attr(e, "type");
            if let Some(h) = state.host.as_mut() {
                if !name.is_empty() && (h.hostname.is_empty() || kind == "PTR") {
                    h.hostname = name;
                }
            }
        }
        "osmatch" => {
            let name = attr(e, "name");
            if let Some(h) = state.host.as_mut() {
                if h.os_guess.is_empty() && !name.is_empty() {
                    h.os_guess = name;
                }
            }
        }
        "port" => {
            if self_closing {
                return;
            }
            let port = attr(e, "portid").parse::<u16>().ok();
            if let Some(port) = port {
                state.port = Some(NmapPort {
                    port,
                    protocol: {
                        let p = attr(e, "protocol");
                        if p.is_empty() { "tcp".into() } else { p }
                    },
                    ..Default::default()
                });
            }
        }
        "state" => {
            if let Some(p) = state.port.as_mut() {
                p.state = attr(e, "state");
            }
        }
        "service" => {
            if let Some(p) = state.port.as_mut() {
                p.service = attr(e, "name");
                p.product = attr(e, "product");
                p.version = attr(e, "version");
                let extra = attr(e, "extrainfo");
                let tunnel = attr(e, "tunnel");
                let ostype = attr(e, "ostype");
                let mut extras: Vec<String> = Vec::new();
                if !extra.is_empty() {
                    extras.push(extra);
                }
                if !tunnel.is_empty() {
                    extras.push(format!("tunnel={tunnel}"));
                }
                if !ostype.is_empty() {
                    extras.push(format!("os={ostype}"));
                }
                p.extra_info = extras.join("; ");
            }
            state.in_service = !self_closing;
        }
        "cpe" => {
            state.in_cpe = !self_closing;
        }
        "script" => {
            let id = attr(e, "id");
            let output = attr(e, "output");
            if let Some(p) = state.port.as_mut() {
                if !id.is_empty() {
                    p.scripts.push((id, output));
                }
            }
        }
        _ => {}
    }
}

struct NmapParseState {
    host: Option<NmapHost>,
    port: Option<NmapPort>,
    in_service: bool,
    in_cpe: bool,
    hosts: Vec<NmapHost>,
}

impl NmapParseState {
    fn new() -> Self {
        Self {
            host: None,
            port: None,
            in_service: false,
            in_cpe: false,
            hosts: Vec::new(),
        }
    }

    fn close_element(&mut self, name: &str) {
        match name {
            "cpe" => self.in_cpe = false,
            "service" => self.in_service = false,
            "port" => {
                self.in_service = false;
                if let (Some(h), Some(p)) = (self.host.as_mut(), self.port.take()) {
                    h.ports.push(p);
                }
            }
            "host" => {
                if let Some(h) = self.host.take() {
                    if !h.address.is_empty() {
                        self.hosts.push(h);
                    }
                }
            }
            _ => {}
        }
    }
}

/// 解析 Nmap `-oX` 输出的 XML，提取主机、开放端口、服务指纹、CPE 与脚本输出。
pub fn parse_nmap_xml(xml: &str) -> Vec<NmapHost> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut state = NmapParseState::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => open_element(&e, &mut state, false),
            Ok(Event::Empty(e)) => open_element(&e, &mut state, true),
            Ok(Event::Text(e)) => {
                if state.in_cpe && state.in_service {
                    let text = e.xml10_content();
                    let text = text.trim();
                    if !text.is_empty() {
                        if let Some(p) = state.port.as_mut() {
                            p.cpe.push(text.to_string());
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = e.name().as_ref().to_string();
                state.close_element(&name);
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }
    state.hosts
}

// ---------------------------------------------------------------- fscan JSON

#[derive(Debug, Clone, Default)]
pub struct FscanServiceRecord {
    pub target: String,
    pub port: u16,
    pub service: String,
    pub product: String,
    pub os: String,
    pub banner: String,
    pub plugin: String,
}

#[derive(Debug, Clone)]
pub struct FscanFindingRecord {
    pub target: String,
    pub port: Option<u16>,
    pub title: String,
    pub detail: String,
    pub level: RiskLevel,
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct FscanParsed {
    pub services: Vec<FscanServiceRecord>,
    pub findings: Vec<FscanFindingRecord>,
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn sanitize_banner(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, 400)
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn split_target(raw: &str) -> (String, Option<u16>) {
    let raw = raw.trim();
    if let Some((left, right)) = raw.rsplit_once(':') {
        if let Ok(port) = right.parse::<u16>() {
            if port > 0 {
                return (left.to_string(), Some(port));
            }
        }
    }
    (raw.to_string(), None)
}

fn port_from(details: Option<&Value>, target: &str) -> Option<u16> {
    if let Some(d) = details {
        for key in ["port", "portid", "dst_port"] {
            if let Some(v) = d.get(key) {
                if let Some(p) = value_text(v).parse::<u16>().ok().filter(|p| *p > 0) {
                    return Some(p);
                }
            }
        }
    }
    split_target(target).1
}

/// 把 details 对象拍平成 `key: value` 文本，banner 截断，保留可读证据。
fn flatten_details(details: &Value) -> String {
    let mut lines = Vec::new();
    if let Value::Object(map) = details {
        for (k, v) in map {
            let val = match v {
                Value::String(s) => {
                    if k == "banner" || k.eq_ignore_ascii_case("raw") {
                        sanitize_banner(s)
                    } else {
                        truncate_chars(s.trim(), 600)
                    }
                }
                Value::Null => String::new(),
                other => truncate_chars(&other.to_string(), 600),
            };
            if !val.is_empty() {
                lines.push(format!("{k}: {val}"));
            }
        }
    } else if !details.is_null() {
        lines.push(truncate_chars(&details.to_string(), 600));
    }
    lines.join("\n")
}

fn looks_like_vuln(kind: &str, status: &str, details: Option<&Value>) -> bool {
    let blob = format!("{} {}", kind, status).to_ascii_lowercase();
    if blob.contains("vuln") || blob.contains("poc") || blob.contains("exploit") || blob.contains("weak") {
        return true;
    }
    if let Some(Value::Object(map)) = details {
        for key in ["cve", "cve_id", "vuln", "vulnerability", "severity", "level", "risk"] {
            if map.contains_key(key) {
                return true;
            }
        }
    }
    false
}

fn finding_level(details: Option<&Value>, status: &str, kind: &str, detail: &str) -> RiskLevel {
    if let Some(Value::Object(map)) = details {
        for key in ["severity", "level", "risk", "cvss_level"] {
            if let Some(v) = map.get(key) {
                if let Some(level) = parse_risk_text(&value_text(v)) {
                    return level;
                }
            }
        }
    }
    if let Some(level) = parse_risk_text(status) {
        return level;
    }
    let blob = format!("{} {} {}", kind, status, detail).to_ascii_lowercase();
    if blob.contains("cve") || blob.contains("rce") || blob.contains("shell") || blob.contains("unauth") || blob.contains("weak") || blob.contains("password") || blob.contains("poc") || blob.contains("vuln") || blob.contains("exploit") {
        return RiskLevel::High;
    }
    RiskLevel::Medium
}

fn finding_title(item: &Value, details: Option<&Value>, kind: &str) -> String {
    if let Some(Value::Object(map)) = details {
        for key in ["name", "title", "vuln", "vulnerability", "plugin", "poc"] {
            if let Some(v) = map.get(key) {
                let s = value_text(v);
                if !s.is_empty() {
                    return truncate_chars(&s, 120);
                }
            }
        }
    }
    for key in ["title", "name", "type", "plugin"] {
        if let Some(v) = item.get(key) {
            let s = value_text(v);
            if !s.is_empty() {
                return truncate_chars(&s, 120);
            }
        }
    }
    if kind.is_empty() {
        "fscan 验证结果".to_string()
    } else {
        truncate_chars(kind, 120)
    }
}

fn parse_finding_item(item: &Value, fallback_kind: &str, out: &mut FscanParsed) {
    let Some(obj) = item.as_object() else { return };
    let details = obj.get("details");
    let target_raw = value_text(obj.get("target").unwrap_or(&Value::Null));
    let (target, target_port) = split_target(&target_raw);
    let kind_raw = value_text(obj.get("type").unwrap_or(&Value::Null));
    let status_raw = value_text(obj.get("status").unwrap_or(&Value::Null));
    let kind = if kind_raw.is_empty() { fallback_kind.to_string() } else { kind_raw };
    let port = port_from(details, &target_raw).or(target_port);
    let detail = flatten_details(details.unwrap_or(&Value::Null));
    let detail = if detail.is_empty() {
        truncate_chars(&item.to_string(), 600)
    } else {
        detail
    };
    let level = finding_level(details, &status_raw, &kind, &detail);
    let title = finding_title(item, details, &kind);
    let is_vuln = looks_like_vuln(&kind, &status_raw, details);
    out.findings.push(FscanFindingRecord {
        target,
        port,
        title,
        detail,
        level,
        kind: if is_vuln { "vuln".into() } else { "finding".into() },
    });
}

/// 解析 fscan `-f json -o` 的输出；结构按 2.2.2 实测结果（scan_time / summary /
/// ports / services）并兼容可能新增的漏洞数组（vulns / vulnerabilities 等）或
/// 出现在 services 中的漏洞条目。
pub fn parse_fscan_json(text: &str) -> FscanParsed {
    let mut out = FscanParsed::default();
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return out;
    };
    let Some(root) = value.as_object() else {
        // 个别旧版本可能直接输出数组
        if let Some(items) = value.as_array() {
            for item in items {
                parse_finding_item(item, "finding", &mut out);
            }
        }
        return out;
    };

    for (key, val) in root {
        let Some(items) = val.as_array() else { continue };
        match key.as_str() {
            "ports" => {}
            "services" => {
                for item in items {
                    let Some(obj) = item.as_object() else { continue };
                    let details = obj.get("details");
                    let type_raw = value_text(obj.get("type").unwrap_or(&Value::Null));
                    let status_raw = value_text(obj.get("status").unwrap_or(&Value::Null));
                    if looks_like_vuln(&type_raw, &status_raw, details) {
                        parse_finding_item(item, "service", &mut out);
                        continue;
                    }
                    let target_raw = value_text(obj.get("target").unwrap_or(&Value::Null));
                    let (_, target_port) = split_target(&target_raw);
                    let target = split_target(&target_raw).0;
                    let port = port_from(details, &target_raw).or(target_port).unwrap_or(0);
                    let d = details.and_then(|v| v.as_object());
                    let get = |name: &str| {
                        d.and_then(|m| m.get(name))
                            .map(value_text)
                            .unwrap_or_default()
                    };
                    let banner_raw = d
                        .and_then(|m| m.get("banner"))
                        .map(value_text)
                        .unwrap_or_default();
                    let rec = FscanServiceRecord {
                        target,
                        port,
                        service: get("service"),
                        product: get("product"),
                        os: get("os"),
                        banner: sanitize_banner(&banner_raw),
                        plugin: get("plugin"),
                    };
                    if rec.port > 0
                        && (!rec.service.is_empty()
                            || !rec.product.is_empty()
                            || !rec.plugin.is_empty()
                            || !rec.banner.is_empty())
                    {
                        out.services.push(rec);
                    }
                }
            }
            _ => {
                for item in items {
                    parse_finding_item(item, key, &mut out);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rustscan_output_parses_single_and_multi_host() {
        let text = "127.0.0.1 -> [135,445,2179,445]\n192.168.1.10 -> [22,80]\n";
        let hosts = parse_rustscan(text);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].host, "127.0.0.1");
        assert_eq!(hosts[0].ports, vec![135, 445, 2179]);
        assert_eq!(hosts[1].ports, vec![22, 80]);
    }

    #[test]
    fn rustscan_garbage_lines_ignored() {
        let hosts = parse_rustscan("noise\n[~] progress\n10.0.0.5 -> []\n");
        assert!(hosts.is_empty());
    }

    #[test]
    fn nmap_xml_extracts_service_cpe_and_scripts() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.99">
<host><status state="up" reason="user-set"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="localhost" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="135"><state state="open" reason="syn-ack"/><service name="msrpc" product="Microsoft Windows RPC" ostype="Windows" method="probed" conf="10"><cpe>cpe:/o:microsoft:windows</cpe></service></port>
<port protocol="tcp" portid="445"><state state="open" reason="syn-ack"/><service name="microsoft-ds" method="table" conf="3"><script id="smb-os-discovery" output="OS: Windows 11"/></service></port>
<port protocol="tcp" portid="22"><state state="closed" reason="reset"/><service name="ssh" method="table" conf="3"/></port>
</ports>
<os><osmatch name="Microsoft Windows 11" accuracy="98"/></os>
</host>
<runstats><finished time="1" timestr="now" summary="done"/></runstats>
</nmaprun>"#;
        let hosts = parse_nmap_xml(xml);
        assert_eq!(hosts.len(), 1);
        let h = &hosts[0];
        assert_eq!(h.address, "127.0.0.1");
        assert_eq!(h.hostname, "localhost");
        assert_eq!(h.os_guess, "Microsoft Windows 11");
        assert_eq!(h.ports.len(), 3);
        let p135 = &h.ports[0];
        assert_eq!(p135.port, 135);
        assert_eq!(p135.state, "open");
        assert_eq!(p135.service, "msrpc");
        assert_eq!(p135.product, "Microsoft Windows RPC");
        assert!(p135.cpe.contains(&"cpe:/o:microsoft:windows".to_string()));
        let p445 = &h.ports[1];
        assert_eq!(p445.scripts.len(), 1);
        assert_eq!(p445.scripts[0].0, "smb-os-discovery");
        assert!(p445.scripts[0].1.contains("Windows 11"));
        assert_eq!(h.ports[2].state, "closed");
    }

    #[test]
    fn fscan_json_parses_services_and_vuln_arrays() {
        let json = r#"{
          "scan_time": "2026-12-29T09:56:38+08:00",
          "summary": {"total_hosts": 1, "total_ports": 2, "total_services": 1, "total_vulns": 1},
          "ports": [{"type":"PORT","target":"127.0.0.1","status":"open","details":{"port":445}}],
          "services": [
            {"type":"SERVICE","target":"127.0.0.1:445","status":"identified","details":{"banner":"SMB@abc","os":"Windows","plugin":"smb","port":445,"product":"Microsoft Windows SMB2","service":"microsoft-ds"}}
          ],
          "vulns": [
            {"type":"VULN","target":"127.0.0.1:445","status":"vulnerable","details":{"name":"MS17-010","severity":"high","cve":"CVE-2017-0144","description":"SMB remote code execution"}}
          ]
        }"#;
        let p = parse_fscan_json(json);
        assert_eq!(p.services.len(), 1);
        assert_eq!(p.services[0].target, "127.0.0.1");
        assert_eq!(p.services[0].port, 445);
        assert_eq!(p.services[0].service, "microsoft-ds");
        assert_eq!(p.services[0].os, "Windows");
        assert_eq!(p.findings.len(), 1);
        let f = &p.findings[0];
        assert_eq!(f.target, "127.0.0.1");
        assert_eq!(f.port, Some(445));
        assert_eq!(f.title, "MS17-010");
        assert_eq!(f.level, RiskLevel::High);
        assert_eq!(f.kind, "vuln");
        assert!(f.detail.contains("CVE-2017-0144"));
    }

    #[test]
    fn fscan_non_json_is_empty() {
        let p = parse_fscan_json("not-json");
        assert!(p.services.is_empty());
        assert!(p.findings.is_empty());
    }
}
