//! 扩展能力 IPC：DNS 深度诊断、Web 暴露面检查、基线核查清单、端口扫描复测对比。
//!
//! 这些命令只做参数收敛、数据目录读写与调用探针/核心层，不在这里实现业务逻辑，
//! 保持与既有命令一致的 camelCase 出参与 String 错误口径。

use qqhu_core::{
    compare_portscan_reports, merge_saved, render_baseline_report, summarize, BaselineItem,
    BaselineSummary, PortScanDiff, PortScanReport,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

// ---------------------------------------------------------------- DNS 诊断

#[tauri::command]
pub fn dns_record_types() -> Vec<&'static str> {
    qqhu_probe::dns_tool::RECORD_TYPES.to_vec()
}

#[tauri::command]
pub async fn dns_diagnose(
    target: String,
    record_type: String,
    resolvers: Option<Vec<String>>,
    timeout_ms: Option<u64>,
) -> Result<qqhu_probe::dns_tool::DnsToolReport, String> {
    qqhu_probe::dns_tool::diagnose(
        &target,
        &record_type,
        resolvers,
        timeout_ms.unwrap_or(3000),
    )
    .await
}

// ---------------------------------------------------------------- Web 暴露面

#[tauri::command]
pub async fn web_exposure_check(
    target: String,
    timeout_ms: Option<u64>,
) -> Result<qqhu_probe::webcheck::WebExposureReport, String> {
    qqhu_probe::webcheck::check_exposure(&target, timeout_ms.unwrap_or(8000)).await
}

// ---------------------------------------------------------------- 子域名枚举

#[tauri::command]
pub async fn subdomain_enum(
    domain: String,
    timeout_ms: Option<u64>,
) -> Result<qqhu_probe::subdomain::SubdomainReport, String> {
    qqhu_probe::subdomain::enumerate(&domain, timeout_ms.unwrap_or(8000)).await
}

// ---------------------------------------------------------------- 基线核查

/// 基线核查页面加载结果：静态清单合并已保存结论，并带上主机快照。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineState {
    pub framework: String,
    pub items: Vec<BaselineItem>,
    pub summary: BaselineSummary,
    pub hostname: String,
    pub os_summary: String,
    pub elevated: bool,
    pub saved_at: Option<String>,
}

fn baseline_file(framework: &str) -> PathBuf {
    let fw = if framework == "iso27001" { "iso27001" } else { "djbh" };
    crate::paths::config_dir().join(format!("baseline-{fw}.json"))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SavedBaseline {
    #[serde(default)]
    saved_at: String,
    #[serde(default)]
    items: Vec<BaselineItem>,
}

fn load_saved(framework: &str) -> SavedBaseline {
    let path = baseline_file(framework);
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<SavedBaseline>(&s).ok())
        .unwrap_or_default()
}

#[tauri::command]
pub fn baseline_load(framework: String) -> BaselineState {
    let fw = if framework == "iso27001" { "iso27001" } else { "djbh" };
    let saved = load_saved(fw);
    let items = merge_saved(fw, &saved.items);
    let summary = summarize(&items);
    let h = qqhu_sys::host();
    BaselineState {
        framework: fw.to_string(),
        items,
        summary,
        hostname: h.hostname(),
        os_summary: h.os_summary(),
        elevated: h.is_elevated(),
        saved_at: if saved.saved_at.is_empty() {
            None
        } else {
            Some(saved.saved_at)
        },
    }
}

#[tauri::command]
pub fn baseline_save(framework: String, items: Vec<BaselineItem>) -> Result<BaselineState, String> {
    let fw = if framework == "iso27001" { "iso27001" } else { "djbh" };
    let dir = crate::paths::config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建配置目录失败：{e}"))?;
    let saved = SavedBaseline {
        saved_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        items,
    };
    let json = serde_json::to_string_pretty(&saved).map_err(|e| e.to_string())?;
    std::fs::write(baseline_file(fw), json).map_err(|e| format!("保存基线结论失败：{e}"))?;
    Ok(baseline_load(fw.to_string()))
}

/// 导出 Markdown 核查报告到 `reports/baseline/`，返回落盘路径。
#[tauri::command]
pub fn baseline_export(framework: String, items: Vec<BaselineItem>) -> Result<String, String> {
    let fw = if framework == "iso27001" { "iso27001" } else { "djbh" };
    let dir = crate::paths::report_root().join("baseline");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建报告目录失败：{e}"))?;
    let h = qqhu_sys::host();
    let now = chrono::Local::now();
    let md = render_baseline_report(
        fw,
        &items,
        &h.hostname(),
        &h.os_summary(),
        &now.format("%Y-%m-%d %H:%M:%S").to_string(),
    );
    let path = dir.join(format!("baseline-{fw}-{}.md", now.format("%Y%m%d-%H%M%S")));
    std::fs::write(&path, md).map_err(|e| format!("写入报告失败：{e}"))?;
    Ok(path.to_string_lossy().to_string())
}

/// 本机自动检查结果：逐条给出结论与证据，由前端合并进当前清单。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BaselineAutoCheckResult {
    pub checked_at: String,
    pub supported: bool,
    pub reason: String,
    pub elevated: bool,
    pub findings: Vec<qqhu_sys::AutoFinding>,
}

/// 执行本机自动检查（只读本机账号策略、注册表与防护软件状态，不修改系统）。
#[tauri::command]
pub fn baseline_auto_check() -> BaselineAutoCheckResult {
    let r = qqhu_sys::baseline_auto_check();
    let h = qqhu_sys::host();
    BaselineAutoCheckResult {
        checked_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        supported: r.supported,
        reason: r.reason,
        elevated: h.is_elevated(),
        findings: r.findings,
    }
}

// ---------------------------------------------------------------- 端口扫描复测对比

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanHistoryItem {
    pub task_id: String,
    pub target: String,
    pub started_at: String,
    pub host_count: usize,
    pub open_port_count: usize,
    pub finding_count: usize,
    pub headline: String,
}

fn read_portscan_report(task_id: &str) -> Result<PortScanReport, String> {
    // 只接受任务编号字符，避免路径穿越
    if task_id.is_empty()
        || !task_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("任务编号不合法：{task_id}"));
    }
    let path = crate::paths::portscan_dir()
        .join(task_id)
        .join("report.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("读取报告失败（{task_id}）：{e}"))?;
    serde_json::from_str::<PortScanReport>(&text)
        .map_err(|e| format!("解析报告失败（{task_id}）：{e}"))
}

/// 列出 `reports/portscan/` 下的历史扫描报告，按开始时间倒序。
#[tauri::command]
pub fn portscan_history() -> Vec<PortScanHistoryItem> {
    let base = crate::paths::portscan_dir();
    let mut out: Vec<PortScanHistoryItem> = Vec::new();
    let Ok(rd) = std::fs::read_dir(&base) else {
        return out;
    };
    for entry in rd.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(dir.join("report.json")) else {
            continue;
        };
        let Ok(rep) = serde_json::from_str::<PortScanReport>(&text) else {
            continue;
        };
        out.push(PortScanHistoryItem {
            task_id: rep.task_id.clone(),
            target: rep.target.clone(),
            started_at: rep.started_at.clone(),
            host_count: rep.summary.host_count,
            open_port_count: rep.summary.open_port_count,
            finding_count: rep.summary.finding_count,
            headline: rep.summary.headline.clone(),
        });
    }
    out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    out
}

/// 对比两次端口扫描报告（before 为基线，after 为复测）。
#[tauri::command]
pub fn portscan_compare(before: String, after: String) -> Result<PortScanDiff, String> {
    let b = read_portscan_report(&before)?;
    let a = read_portscan_report(&after)?;
    Ok(compare_portscan_reports(&b, &a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_task_ids() {
        assert!(read_portscan_report("../etc").is_err());
        assert!(read_portscan_report("a/b").is_err());
        assert!(read_portscan_report("").is_err());
    }

    #[test]
    fn baseline_file_names_are_normalized() {
        assert!(baseline_file("iso27001").ends_with("baseline-iso27001.json"));
        assert!(baseline_file("whatever").ends_with("baseline-djbh.json"));
    }
}
