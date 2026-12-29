//! 端口扫描 IPC：工具检测/配置、启动扫描、取消与进度事件推送。
//!
//! 扫描编排与报告生成都在 `qqhu-portscan`，这里只负责把 Tauri 的应用句柄、
//! 托管状态与数据目录接进去，保持与 `ip_scan_start` 等命令一致的错误口径（String）。

use qqhu_core::{CustomScanRequest, PortScanProgress, PortScanRequest, ToolStatus};
use qqhu_portscan::{AgreementStatus, PortScanOutcome, ScanContext};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};

/// 事件名：端口扫描阶段进度。
pub const PORTSCAN_PROGRESS_EVENT: &str = "portscan-progress";

/// 扫描取消开关：放在 Tauri 托管状态里，前端「取消」命令置位，编排层轮询后强杀外部工具。
#[derive(Default)]
pub struct PortScanState {
    cancel: Arc<AtomicBool>,
}

impl PortScanState {
    pub fn reset(&self) {
        self.cancel.store(false, Ordering::Relaxed);
    }

    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    fn flag(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanProgressPayload {
    pub stage: String,
    pub message: String,
}

fn config_path() -> PathBuf {
    crate::paths::config_dir().join("portscan.json")
}

/// 读取端口扫描用户授权协议的当前状态（版本、是否已同意及同意留痕）。
#[tauri::command]
pub fn portscan_agreement() -> AgreementStatus {
    qqhu_portscan::agreement_status(&config_path())
}

/// 记录用户同意当前版本的《端口扫描用户授权协议》，返回最新状态。
#[tauri::command]
pub fn portscan_accept_agreement(version: String) -> Result<AgreementStatus, String> {
    let hostname = qqhu_sys::host().hostname();
    let username = qqhu_portscan::current_username();
    qqhu_portscan::accept_agreement(&config_path(), &version, &hostname, &username)
}

/// 撤回授权协议同意记录：撤回后必须重新阅读并同意才能继续扫描。
#[tauri::command]
pub fn portscan_revoke_agreement() -> Result<AgreementStatus, String> {
    qqhu_portscan::revoke_agreement(&config_path())
}

/// 检测 RustScan / Nmap / fscan 的可用性与版本。
#[tauri::command]
pub async fn portscan_tools() -> Vec<ToolStatus> {
    qqhu_portscan::tool_statuses(&config_path()).await
}

/// 保存单个工具的可执行文件路径（空串恢复自动探测），返回最新工具状态。
#[tauri::command]
pub async fn portscan_set_tool_path(key: String, path: String) -> Result<Vec<ToolStatus>, String> {
    qqhu_portscan::set_tool_path(&config_path(), &key, &path).await
}

/// 执行一次端口扫描并落盘详细报告。
#[tauri::command]
pub async fn portscan_start(
    app: AppHandle,
    state: State<'_, PortScanState>,
    req: PortScanRequest,
) -> Result<PortScanOutcome, String> {
    state.reset();
    let cancel = state.flag();
    let h = qqhu_sys::host();
    let ctx = ScanContext {
        report_base: crate::paths::portscan_dir(),
        config_path: config_path(),
        hostname: h.hostname(),
        os_summary: h.os_summary(),
    };
    let emitter = app.clone();
    let on_progress = move |p: PortScanProgress| {
        let _ = emitter.emit(
            PORTSCAN_PROGRESS_EVENT,
            PortScanProgressPayload {
                stage: p.stage,
                message: p.message,
            },
        );
    };
    qqhu_portscan::scan(req, &ctx, cancel, on_progress)
        .await
        .map_err(|e| e.to_string())
}

/// 进阶模式：按用户勾选的 1–3 个工具执行自定义命令并落盘报告。
#[tauri::command]
pub async fn portscan_custom_start(
    app: AppHandle,
    state: State<'_, PortScanState>,
    req: CustomScanRequest,
) -> Result<PortScanOutcome, String> {
    state.reset();
    let cancel = state.flag();
    let h = qqhu_sys::host();
    let ctx = ScanContext {
        report_base: crate::paths::portscan_dir(),
        config_path: config_path(),
        hostname: h.hostname(),
        os_summary: h.os_summary(),
    };
    let emitter = app.clone();
    let on_progress = move |p: PortScanProgress| {
        let _ = emitter.emit(
            PORTSCAN_PROGRESS_EVENT,
            PortScanProgressPayload {
                stage: p.stage,
                message: p.message,
            },
        );
    };
    qqhu_portscan::scan_custom(req, &ctx, cancel, on_progress)
        .await
        .map_err(|e| e.to_string())
}

/// 请求取消当前扫描：正在运行的外部工具会被强制结束，扫描命令返回「扫描已取消。」。
#[tauri::command]
pub fn portscan_cancel(state: State<'_, PortScanState>) {
    state.request_cancel();
}
