//! 端口扫描复测对比：对两次扫描报告做端口级差异分析。
//!
//! 以「主机地址 + 端口 + 协议」为键比对开放端口集合，并比较服务指纹
//! （服务名 / 产品 / 版本）判断是否发生变更，供整改后复测确认闭环。

use crate::portscan::PortScanReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortDiff {
    pub address: String,
    pub port: u16,
    pub protocol: String,
    pub before_service: String,
    pub after_service: String,
    /// added / removed / changed
    pub change: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PortScanDiff {
    pub before_task_id: String,
    pub after_task_id: String,
    pub before_target: String,
    pub after_target: String,
    pub before_started_at: String,
    pub after_started_at: String,
    pub added: Vec<PortDiff>,
    pub removed: Vec<PortDiff>,
    pub changed: Vec<PortDiff>,
    pub unchanged: usize,
    pub hosts_added: Vec<String>,
    pub hosts_removed: Vec<String>,
    pub summary: String,
}

fn fingerprint(service: &str, product: &str, version: &str) -> String {
    let parts: Vec<&str> = [service, product, version]
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    parts.join(" ")
}

type Key = (String, u16, String);

/// 比对前后两份端口扫描报告。
pub fn compare_reports(before: &PortScanReport, after: &PortScanReport) -> PortScanDiff {
    let mut map_before: BTreeMap<Key, (String, String)> = BTreeMap::new();
    let mut map_after: BTreeMap<Key, (String, String)> = BTreeMap::new();
    let mut hosts_before: Vec<String> = Vec::new();
    let mut hosts_after: Vec<String> = Vec::new();

    for h in &before.hosts {
        hosts_before.push(h.address.clone());
        for p in &h.ports {
            map_before.insert(
                (h.address.clone(), p.port, p.protocol.to_ascii_lowercase()),
                (
                    p.service.clone(),
                    fingerprint(&p.service, &p.product, &p.version),
                ),
            );
        }
    }
    for h in &after.hosts {
        hosts_after.push(h.address.clone());
        for p in &h.ports {
            map_after.insert(
                (h.address.clone(), p.port, p.protocol.to_ascii_lowercase()),
                (
                    p.service.clone(),
                    fingerprint(&p.service, &p.product, &p.version),
                ),
            );
        }
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0usize;

    for (key, (svc_after, sig_after)) in &map_after {
        match map_before.get(key) {
            None => added.push(PortDiff {
                address: key.0.clone(),
                port: key.1,
                protocol: key.2.clone(),
                before_service: String::new(),
                after_service: sig_after.clone(),
                change: "added".into(),
            }),
            Some((_, sig_before)) => {
                if sig_before == sig_after {
                    unchanged += 1;
                } else {
                    changed.push(PortDiff {
                        address: key.0.clone(),
                        port: key.1,
                        protocol: key.2.clone(),
                        before_service: sig_before.clone(),
                        after_service: sig_after.clone(),
                        change: "changed".into(),
                    });
                }
            }
        }
        let _ = svc_after;
    }
    for (key, (_, sig_before)) in &map_before {
        if !map_after.contains_key(key) {
            removed.push(PortDiff {
                address: key.0.clone(),
                port: key.1,
                protocol: key.2.clone(),
                before_service: sig_before.clone(),
                after_service: String::new(),
                change: "removed".into(),
            });
        }
    }

    let mut hosts_added: Vec<String> = hosts_after
        .iter()
        .filter(|h| !hosts_before.contains(h))
        .cloned()
        .collect();
    hosts_added.sort();
    let mut hosts_removed: Vec<String> = hosts_before
        .iter()
        .filter(|h| !hosts_after.contains(h))
        .cloned()
        .collect();
    hosts_removed.sort();

    let summary = format!(
        "新增 {} 个开放端口，消失 {} 个，服务指纹变化 {} 个，未变化 {} 个；主机新增 {} 台、减少 {} 台。",
        added.len(),
        removed.len(),
        changed.len(),
        unchanged,
        hosts_added.len(),
        hosts_removed.len()
    );

    PortScanDiff {
        before_task_id: before.task_id.clone(),
        after_task_id: after.task_id.clone(),
        before_target: before.target.clone(),
        after_target: after.target.clone(),
        before_started_at: before.started_at.clone(),
        after_started_at: after.started_at.clone(),
        added,
        removed,
        changed,
        unchanged,
        hosts_added,
        hosts_removed,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::{
        HostResult, PortEntry, PortScanParams, PortScanSummary, RiskLevel, ScanDepth,
        PortScopeKind, ScanMode,
    };

    fn entry(port: u16, service: &str, product: &str, version: &str) -> PortEntry {
        PortEntry {
            port,
            protocol: "tcp".into(),
            state: "open".into(),
            service: service.into(),
            product: product.into(),
            version: version.into(),
            extra_info: String::new(),
            cpe: Vec::new(),
            scripts: Vec::new(),
            fscan: None,
            service_name: service.into(),
            description: String::new(),
            risk: RiskLevel::Info,
            risk_reason: String::new(),
            advice: String::new(),
            source: "nmap".into(),
            notes: Vec::new(),
        }
    }

    fn report(task: &str, hosts: Vec<HostResult>) -> PortScanReport {
        PortScanReport {
            task_id: task.into(),
            target: "127.0.0.1".into(),
            started_at: "2026-12-29 10:00:00".into(),
            duration_ms: 1000,
            params: PortScanParams {
                target: "127.0.0.1".into(),
                target_display: "127.0.0.1".into(),
                depth: ScanDepth::Discover,
                port_scope: PortScopeKind::Top1000,
                custom_ports: String::new(),
                port_spec_desc: "top1000".into(),
                batch_size: 256,
                timeout_ms: 1000,
                fscan_poc: false,
                authorized: true,
                agreement_version: "1.0".into(),
                agreement_accepted_at: String::new(),
                mode: ScanMode::Standard,
                custom_commands: Vec::new(),
                custom_timeout_secs: 0,
            },
            tools: Vec::new(),
            stages: Vec::new(),
            hosts,
            findings: Vec::new(),
            summary: PortScanSummary {
                headline: String::new(),
                host_count: 1,
                open_port_count: 1,
                service_count: 1,
                high_risk_count: 0,
                finding_count: 0,
                overall_risk: RiskLevel::Low,
                bullets: Vec::new(),
            },
            warnings: Vec::new(),
        }
    }

    #[test]
    fn detects_added_removed_and_changed_ports() {
        let before = report(
            "t1",
            vec![HostResult {
                address: "10.0.0.5".into(),
                hostname: String::new(),
                os_guess: String::new(),
                ports: vec![
                    entry(22, "ssh", "OpenSSH", "8.0"),
                    entry(80, "http", "nginx", "1.20"),
                    entry(445, "microsoft-ds", "", ""),
                ],
            }],
        );
        let after = report(
            "t2",
            vec![HostResult {
                address: "10.0.0.5".into(),
                hostname: String::new(),
                os_guess: String::new(),
                ports: vec![
                    entry(22, "ssh", "OpenSSH", "9.6"),
                    entry(80, "http", "nginx", "1.20"),
                    entry(3389, "ms-wbt-server", "", ""),
                ],
            }],
        );
        let d = compare_reports(&before, &after);
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].port, 3389);
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.removed[0].port, 445);
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.changed[0].port, 22);
        assert_eq!(d.unchanged, 1);
        assert!(d.summary.contains("新增 1 个开放端口"));
    }

    #[test]
    fn detects_host_changes() {
        let before = report(
            "t1",
            vec![HostResult {
                address: "10.0.0.5".into(),
                hostname: String::new(),
                os_guess: String::new(),
                ports: Vec::new(),
            }],
        );
        let after = report(
            "t2",
            vec![HostResult {
                address: "10.0.0.6".into(),
                hostname: String::new(),
                os_guess: String::new(),
                ports: Vec::new(),
            }],
        );
        let d = compare_reports(&before, &after);
        assert_eq!(d.hosts_added, vec!["10.0.0.6".to_string()]);
        assert_eq!(d.hosts_removed, vec!["10.0.0.5".to_string()]);
    }
}
