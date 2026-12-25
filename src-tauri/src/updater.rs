//! 在线更新：检查、后台自动下载、验签、安装与重启。
//!
//! 设计取舍：
//! - **复用官方 `tauri-plugin-updater`**：签名校验、Windows NSIS / MSI 与 macOS / Linux 安装流程由插件负责，
//!   本模块只做状态机、后台调度、配置持久化与事件推送，不自行实现安装器调用。
//! - **自动下载但不自动安装**：下载完成即验签，随后停在 `Ready` 等用户确认安装并重启，
//!   避免用户正在操作时被安装器强行打断；下载字节留在内存，应用重启后丢弃并在下一轮重新检查。
//! - **同一时刻只跑一轮检查或下载**：用原子标志互斥，重复触发直接返回当前快照，避免并发覆盖状态。
//! - **检查超时**：仅对 `check()` 套 20 秒超时，下载不设总超时，防止大安装包在慢网下被截断重来。

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, Runtime, State};
use tauri_plugin_updater::{Update, UpdaterExt};

/// 更新状态事件名：任何阶段变化与下载进度都通过它推送给前端。
pub const UPDATE_EVENT: &str = "update-status";

/// 更新偏好文件名，落在数据根目录的 `config/` 下。
const CONFIG_FILE: &str = "update.json";

/// 后台检查周期：6 小时。
const CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;

/// 启动后延迟多久做首轮检查，避开窗口初始化与首屏渲染。
const INITIAL_DELAY_SECS: u64 = 8;

/// 单次检查更新的超时时间。
const CHECK_TIMEOUT_SECS: u64 = 20;

/// 下载进度事件的最小间隔，防止每个分片都发一次 IPC。
const PROGRESS_EMIT_MS: u64 = 150;

/// 更新阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UpdatePhase {
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Ready,
    Installing,
    Error,
}

/// 推送给界面的完整更新状态快照。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    pub phase: UpdatePhase,
    pub current_version: String,
    /// 远端最新版本，仅在发现更新或下载 / 安装阶段有值。
    pub version: Option<String>,
    pub notes: Option<String>,
    pub published_at: Option<String>,
    /// 已下载字节数。
    pub downloaded: u64,
    /// 下载总字节数；服务端未返回 Content-Length 时为空。
    pub total: Option<u64>,
    pub last_check: Option<String>,
    pub next_check: Option<String>,
    pub error: Option<String>,
}

/// 自动更新偏好，持久化到 `config/update.json`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateConfig {
    #[serde(default = "default_true")]
    pub auto_check: bool,
    #[serde(default = "default_true")]
    pub auto_download: bool,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            auto_check: true,
            auto_download: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// 已发现但尚未安装的更新：`Update` 保留验签上下文，`bytes` 为下载并验签后的安装包。
#[derive(Clone)]
struct PendingUpdate {
    update: Update,
    bytes: Option<Vec<u8>>,
}

/// 更新状态机，放在 Tauri 的 manage 里由命令与后台任务共享。
pub struct UpdateState {
    status: Mutex<UpdateStatus>,
    pending: Mutex<Option<PendingUpdate>>,
    config: Mutex<UpdateConfig>,
    checking: AtomicBool,
    downloading: AtomicBool,
    installing: AtomicBool,
}

impl UpdateState {
    /// 读取上次保存的偏好并构造初始状态。
    pub fn new() -> Self {
        Self::from_config(load_config())
    }

    fn from_config(config: UpdateConfig) -> Self {
        Self {
            status: Mutex::new(UpdateStatus {
                phase: UpdatePhase::Idle,
                current_version: qqhu_core::APP_VERSION.to_string(),
                version: None,
                notes: None,
                published_at: None,
                downloaded: 0,
                total: None,
                last_check: None,
                next_check: None,
                error: None,
            }),
            pending: Mutex::new(None),
            config: Mutex::new(config),
            checking: AtomicBool::new(false),
            downloading: AtomicBool::new(false),
            installing: AtomicBool::new(false),
        }
    }

    fn config(&self) -> UpdateConfig {
        lock(&self.config).clone()
    }

    fn pending(&self) -> Option<PendingUpdate> {
        lock(&self.pending).clone()
    }

    fn set_pending(&self, pending: Option<PendingUpdate>) {
        *lock(&self.pending) = pending;
    }
}

impl Default for UpdateState {
    fn default() -> Self {
        Self::new()
    }
}

/// 锁中毒时取回内部数据：状态展示与配置读取不值得因为某次 panic 让整个更新模块瘫痪。
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn snapshot(state: &UpdateState) -> UpdateStatus {
    lock(&state.status).clone()
}

fn iso(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn next_check_at(now: DateTime<Utc>, config: &UpdateConfig) -> Option<DateTime<Utc>> {
    if config.auto_check {
        Some(now + chrono::Duration::seconds(CHECK_INTERVAL_SECS as i64))
    } else {
        None
    }
}

/// 锁内修改状态并在释放锁后广播事件，避免持锁调用前端回调造成死锁。
fn mutate_status<R: Runtime, F>(app: &AppHandle<R>, state: &UpdateState, f: F) -> UpdateStatus
where
    F: FnOnce(&mut UpdateStatus),
{
    let snapshot = {
        let mut guard = lock(&state.status);
        f(&mut guard);
        guard.clone()
    };
    let _ = app.emit(UPDATE_EVENT, &snapshot);
    snapshot
}

/// 只广播当前状态，不修改字段（用于下载进度节流刷新）。
fn emit_status<R: Runtime>(app: &AppHandle<R>, state: &UpdateState) {
    let status = snapshot(state);
    let _ = app.emit(UPDATE_EVENT, &status);
}

fn config_path() -> PathBuf {
    crate::paths::config_dir().join(CONFIG_FILE)
}

/// 解析配置文本；缺字段按默认开启，坏文件由调用方回退默认值。
fn parse_config(text: &str) -> Result<UpdateConfig, serde_json::Error> {
    serde_json::from_str(text)
}

fn load_config() -> UpdateConfig {
    let path = config_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_config(&text).unwrap_or_else(|e| {
            tracing::warn!(path = %path.display(), error = %e, "更新偏好解析失败，沿用默认值");
            UpdateConfig::default()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => UpdateConfig::default(),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "读取更新偏好失败，沿用默认值");
            UpdateConfig::default()
        }
    }
}

fn save_config(config: &UpdateConfig) -> Result<(), String> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let text = serde_json::to_string_pretty(config).map_err(|e| format!("序列化更新偏好失败：{e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写入更新偏好失败：{e}"))
}

// ---------------------------------------------------------------- 后台调度

/// 启动后台循环：启动后延迟片刻检查一次，之后每 6 小时检查一轮。
/// 是否真正发起请求由 `auto_check` 决定，开关在每轮循环前重新读取。
pub fn spawn(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(INITIAL_DELAY_SECS)).await;
        loop {
            let auto_check = app
                .try_state::<UpdateState>()
                .map(|s| s.config().auto_check)
                .unwrap_or(false);
            if auto_check {
                run_check(&app).await;
            }
            tokio::time::sleep(Duration::from_secs(CHECK_INTERVAL_SECS)).await;
        }
    });
}

struct FlagGuard<'a>(&'a AtomicBool);

impl Drop for FlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// 构建 updater；`QQHU_UPDATE_ENDPOINT` 非空时覆盖内置地址，供内网镜像与灰度验证使用。
fn build_updater<R: Runtime>(app: &AppHandle<R>) -> Result<tauri_plugin_updater::Updater, String> {
    let mut builder = app.updater_builder();
    if let Ok(raw) = std::env::var("QQHU_UPDATE_ENDPOINT") {
        let raw = raw.trim();
        if !raw.is_empty() {
            let url = url::Url::parse(raw).map_err(|e| format!("更新地址无效：{e}"))?;
            builder = builder.endpoints(vec![url]).map_err(|e| e.to_string())?;
        }
    }
    builder.build().map_err(|e| e.to_string())
}

/// 检查更新；发现新版本且开启自动下载时会接着下载，返回最终状态。
pub async fn run_check<R: Runtime>(app: &AppHandle<R>) -> UpdateStatus {
    let Some(managed) = app.try_state::<UpdateState>() else {
        return UpdateStatus {
            phase: UpdatePhase::Error,
            current_version: qqhu_core::APP_VERSION.to_string(),
            version: None,
            notes: None,
            published_at: None,
            downloaded: 0,
            total: None,
            last_check: None,
            next_check: None,
            error: Some("更新模块尚未初始化".into()),
        };
    };
    let state = managed.inner();

    if state.checking.swap(true, Ordering::SeqCst) {
        return snapshot(state);
    }
    let _guard = FlagGuard(&state.checking);

    // 下载中、安装中或已有待安装安装包时，不重复检查覆盖现有进度。
    let busy = state.downloading.load(Ordering::SeqCst)
        || state.installing.load(Ordering::SeqCst)
        || state
            .pending()
            .map(|p| p.bytes.is_some())
            .unwrap_or(false);
    if busy {
        return snapshot(state);
    }

    state.set_pending(None);
    mutate_status(app, state, |s| {
        s.phase = UpdatePhase::Checking;
        s.error = None;
    });

    let checked: Result<Option<Update>, String> = match tokio::time::timeout(
        Duration::from_secs(CHECK_TIMEOUT_SECS),
        async {
            let updater = build_updater(app)?;
            updater.check().await.map_err(|e| e.to_string())
        },
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(format!("检查更新超时（{CHECK_TIMEOUT_SECS} 秒）")),
    };

    let config = state.config();
    let now = Utc::now();
    let next = next_check_at(now, &config).map(iso);

    match checked {
        Ok(None) => mutate_status(app, state, |s| {
            s.phase = UpdatePhase::UpToDate;
            s.version = None;
            s.notes = None;
            s.published_at = None;
            s.downloaded = 0;
            s.total = None;
            s.error = None;
            s.last_check = Some(iso(now));
            s.next_check = next;
        }),
        Ok(Some(update)) => {
            let version = update.version.clone();
            let notes = update
                .body
                .clone()
                .filter(|text| !text.trim().is_empty());
            let published_at = update
                .raw_json
                .get("pub_date")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            state.set_pending(Some(PendingUpdate {
                update,
                bytes: None,
            }));
            mutate_status(app, state, |s| {
                s.phase = UpdatePhase::Available;
                s.version = Some(version);
                s.notes = notes;
                s.published_at = published_at;
                s.downloaded = 0;
                s.total = None;
                s.error = None;
                s.last_check = Some(iso(now));
                s.next_check = next;
            });
            if config.auto_download {
                run_download(app).await
            } else {
                snapshot(state)
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "检查更新失败");
            mutate_status(app, state, |s| {
                s.phase = UpdatePhase::Error;
                s.version = None;
                s.notes = None;
                s.published_at = None;
                s.downloaded = 0;
                s.total = None;
                s.error = Some(e);
                s.last_check = Some(iso(now));
                s.next_check = next;
            })
        }
    }
}

/// 下载并验签当前待更新安装包；已下载过则直接返回就绪状态。
pub async fn run_download<R: Runtime>(app: &AppHandle<R>) -> UpdateStatus {
    let Some(managed) = app.try_state::<UpdateState>() else {
        return UpdateStatus {
            phase: UpdatePhase::Error,
            current_version: qqhu_core::APP_VERSION.to_string(),
            version: None,
            notes: None,
            published_at: None,
            downloaded: 0,
            total: None,
            last_check: None,
            next_check: None,
            error: Some("更新模块尚未初始化".into()),
        };
    };
    let state = managed.inner();

    if state.downloading.swap(true, Ordering::SeqCst) {
        return snapshot(state);
    }
    let _guard = FlagGuard(&state.downloading);
    if state.installing.load(Ordering::SeqCst) {
        return snapshot(state);
    }

    let Some(mut pending) = state.pending() else {
        return mutate_status(app, state, |s| {
            s.phase = UpdatePhase::Error;
            s.error = Some("尚未发现可下载的新版本，请先检查更新".into());
        });
    };
    if let Some(bytes) = pending.bytes.as_ref() {
        let len = bytes.len() as u64;
        return mutate_status(app, state, |s| {
            s.phase = UpdatePhase::Ready;
            s.downloaded = len;
            s.total = Some(len);
            s.error = None;
        });
    }

    mutate_status(app, state, |s| {
        s.phase = UpdatePhase::Downloading;
        s.downloaded = 0;
        s.total = None;
        s.error = None;
    });

    let update = pending.update.clone();
    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now()
        .checked_sub(Duration::from_millis(PROGRESS_EMIT_MS))
        .unwrap_or_else(Instant::now);

    let on_chunk = |chunk_len: usize, content_len: Option<u64>| {
        downloaded = downloaded.saturating_add(chunk_len as u64);
        {
            let mut status = lock(&state.status);
            status.downloaded = downloaded;
            if let Some(total) = content_len {
                status.total = Some(total);
            }
        }
        if last_emit.elapsed() >= Duration::from_millis(PROGRESS_EMIT_MS) {
            last_emit = Instant::now();
            emit_status(app, state);
        }
    };
    let on_finish = || {
        emit_status(app, state);
    };

    match update.download(on_chunk, on_finish).await {
        Ok(bytes) => {
            let len = bytes.len() as u64;
            pending.bytes = Some(bytes);
            state.set_pending(Some(pending));
            mutate_status(app, state, |s| {
                s.phase = UpdatePhase::Ready;
                s.downloaded = len;
                s.total = Some(len);
                s.error = None;
            })
        }
        Err(e) => {
            tracing::warn!(error = %e, "下载更新失败");
            // 保留 Update 以便直接重试下载，不必重新请求更新清单。
            state.set_pending(Some(pending));
            mutate_status(app, state, |s| {
                s.phase = UpdatePhase::Error;
                s.downloaded = 0;
                s.total = None;
                s.error = Some(format!("下载更新失败：{e}"));
            })
        }
    }
}

// ---------------------------------------------------------------- IPC 命令

#[tauri::command]
pub fn update_status(state: State<'_, UpdateState>) -> UpdateStatus {
    snapshot(state.inner())
}

#[tauri::command]
pub fn update_config_get(state: State<'_, UpdateState>) -> UpdateConfig {
    state.inner().config()
}

#[tauri::command]
pub fn update_config_set(
    app: AppHandle,
    state: State<'_, UpdateState>,
    config: UpdateConfig,
) -> Result<UpdateConfig, String> {
    save_config(&config)?;
    let prev = {
        let inner = state.inner();
        let mut guard = lock(&inner.config);
        let prev = guard.clone();
        *guard = config.clone();
        prev
    };

    let inner = state.inner();
    if !config.auto_check {
        mutate_status(&app, inner, |s| {
            s.next_check = None;
        });
    } else if !prev.auto_check {
        let now = Utc::now();
        let next = next_check_at(now, &config).map(iso);
        mutate_status(&app, inner, |s| {
            s.next_check = next;
        });
        // 重新开启自动检查时立即补查一轮，不等下一个 6 小时周期。
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            run_check(&handle).await;
        });
    }

    if config.auto_download && !prev.auto_download && snapshot(inner).phase == UpdatePhase::Available {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            run_download(&handle).await;
        });
    }

    Ok(config)
}

#[tauri::command]
pub async fn update_check(app: AppHandle) -> UpdateStatus {
    run_check(&app).await
}

#[tauri::command]
pub async fn update_download(app: AppHandle) -> UpdateStatus {
    run_download(&app).await
}

/// 安装已下载的更新：Windows 上插件会启动安装器并退出当前进程，macOS / Linux 安装后由这里重启。
#[tauri::command]
pub fn update_install(app: AppHandle) -> Result<(), String> {
    let managed = app.state::<UpdateState>();
    let state = managed.inner();
    if state.installing.swap(true, Ordering::SeqCst) {
        return Err("正在安装更新，请稍候".into());
    }

    let Some(pending) = state.pending() else {
        state.installing.store(false, Ordering::SeqCst);
        return Err("当前没有可安装的更新，请先检查并下载".into());
    };
    let Some(bytes) = pending.bytes.clone() else {
        state.installing.store(false, Ordering::SeqCst);
        return Err("更新尚未下载完成，请先下载".into());
    };

    mutate_status(&app, state, |s| {
        s.phase = UpdatePhase::Installing;
        s.error = None;
    });

    match pending.update.install(&bytes) {
        Ok(()) => {
            // Windows 上 install 内部已调用 process::exit，走到这里只可能是 macOS / Linux。
            #[cfg(target_os = "windows")]
            {
                Ok(())
            }
            #[cfg(not(target_os = "windows"))]
            {
                app.restart();
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "安装更新失败");
            state.installing.store(false, Ordering::SeqCst);
            // 保留已下载字节，停在就绪并带上错误原因，用户可直接重试安装。
            mutate_status(&app, state, |s| {
                s.phase = UpdatePhase::Ready;
                s.error = Some(format!("安装更新失败：{e}"));
            });
            Err(format!("安装更新失败：{e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_enable_check_and_download() {
        let defaults = UpdateConfig::default();
        assert!(defaults.auto_check);
        assert!(defaults.auto_download);

        let parsed = parse_config("{}").expect("空对象应回落到默认值");
        assert_eq!(parsed, defaults);

        let partial = parse_config(r#"{"autoCheck":false}"#).expect("缺字段应使用默认值");
        assert!(!partial.auto_check);
        assert!(partial.auto_download);
    }

    #[test]
    fn config_serializes_camel_case() {
        let text = serde_json::to_string(&UpdateConfig::default()).unwrap();
        assert!(text.contains("\"autoCheck\":true"));
        assert!(text.contains("\"autoDownload\":true"));
    }

    #[test]
    fn phases_serialize_camel_case() {
        assert_eq!(serde_json::to_string(&UpdatePhase::UpToDate).unwrap(), "\"upToDate\"");
        assert_eq!(serde_json::to_string(&UpdatePhase::Available).unwrap(), "\"available\"");
        assert_eq!(serde_json::to_string(&UpdatePhase::Downloading).unwrap(), "\"downloading\"");
        assert_eq!(serde_json::to_string(&UpdatePhase::Ready).unwrap(), "\"ready\"");
    }

    #[test]
    fn status_serializes_camel_case() {
        let status = UpdateStatus {
            phase: UpdatePhase::Downloading,
            current_version: "4.0.0".into(),
            version: Some("4.0.1".into()),
            notes: None,
            published_at: None,
            downloaded: 10,
            total: Some(100),
            last_check: None,
            next_check: None,
            error: None,
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(value["phase"], "downloading");
        assert_eq!(value["currentVersion"], "4.0.0");
        assert_eq!(value["downloaded"], 10);
        assert_eq!(value["total"], 100);
    }

    #[test]
    fn next_check_tracks_auto_check_flag() {
        let now = Utc::now();
        let on = UpdateConfig {
            auto_check: true,
            auto_download: true,
        };
        let off = UpdateConfig {
            auto_check: false,
            auto_download: true,
        };
        let scheduled = next_check_at(now, &on).expect("开启自动检查时应给出下次时间");
        assert_eq!(
            (scheduled - now).num_seconds(),
            CHECK_INTERVAL_SECS as i64,
            "下次检查应落在 6 小时后"
        );
        assert!(next_check_at(now, &off).is_none());
    }

}
