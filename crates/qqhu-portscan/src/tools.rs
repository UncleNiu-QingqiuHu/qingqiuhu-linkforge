//! 外部工具发现、配置与统一执行封装。
//!
//! 工具解析顺序：配置覆盖（`config/portscan.json`）→ 环境变量（`QQHU_*`）→
//! 随包 / 仓库 `ThirdParty` 目录 → `PATH` → 常见安装位置。配置覆盖一旦填写就
//! 只认配置值（即使文件不存在也不再悄悄回退），避免用户写错路径却以为在用新工具。

use chrono::Local;
use qqhu_core::{ToolStatus, PORTSCAN_AGREEMENT_VERSION};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

pub const TOOL_RUSTSCAN: &str = "rustscan";
pub const TOOL_NMAP: &str = "nmap";
pub const TOOL_FSCAN: &str = "fscan";

/// Windows 下隐藏外部工具的控制台窗口。
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn configure(cmd: &mut Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

/// 用户同意授权协议的留痕记录（写入 `config/portscan.json`，随报告可追溯）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgreementRecord {
    pub version: String,
    pub accepted_at: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub username: String,
}

/// 授权协议当前状态：界面据此决定是否需要弹出协议并要求同意。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgreementStatus {
    /// 当前协议版本
    pub version: String,
    /// 是否已同意当前版本（旧版本同意记录不算）
    pub accepted: bool,
    #[serde(default)]
    pub accepted_version: String,
    #[serde(default)]
    pub accepted_at: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub username: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolConfig {
    #[serde(default)]
    pub rustscan: String,
    #[serde(default)]
    pub nmap: String,
    #[serde(default)]
    pub fscan: String,
    /// 授权协议同意记录；未同意时为 None
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreement: Option<AgreementRecord>,
}

impl ToolConfig {
    fn get(&self, key: &str) -> &str {
        match key {
            TOOL_RUSTSCAN => &self.rustscan,
            TOOL_NMAP => &self.nmap,
            TOOL_FSCAN => &self.fscan,
            _ => "",
        }
    }

    fn set(&mut self, key: &str, value: String) -> Result<(), String> {
        match key {
            TOOL_RUSTSCAN => self.rustscan = value,
            TOOL_NMAP => self.nmap = value,
            TOOL_FSCAN => self.fscan = value,
            _ => return Err(format!("未知工具：{key}")),
        }
        Ok(())
    }
}

pub fn load_config(path: &Path) -> ToolConfig {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => ToolConfig::default(),
    }
}

pub fn save_config(path: &Path, cfg: &ToolConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建配置目录失败：{}（{e}）", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("写入工具配置失败：{}（{e}）", path.display()))
}

/// 当前系统登录用户名，仅用于同意留痕。
pub fn current_username() -> String {
    for key in ["USERNAME", "USER", "LOGNAME"] {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    "未知用户".to_string()
}

fn status_from(cfg: &ToolConfig) -> AgreementStatus {
    match &cfg.agreement {
        Some(rec) => AgreementStatus {
            version: PORTSCAN_AGREEMENT_VERSION.to_string(),
            accepted: rec.version == PORTSCAN_AGREEMENT_VERSION,
            accepted_version: rec.version.clone(),
            accepted_at: rec.accepted_at.clone(),
            hostname: rec.hostname.clone(),
            username: rec.username.clone(),
        },
        None => AgreementStatus {
            version: PORTSCAN_AGREEMENT_VERSION.to_string(),
            accepted: false,
            accepted_version: String::new(),
            accepted_at: String::new(),
            hostname: String::new(),
            username: String::new(),
        },
    }
}

/// 读取当前授权协议状态。
pub fn agreement_status(config_path: &Path) -> AgreementStatus {
    status_from(&load_config(config_path))
}

/// 记录用户同意当前版本的授权协议；版本号不一致时拒绝写入，避免前端缓存旧协议绕过。
pub fn accept_agreement(
    config_path: &Path,
    version: &str,
    hostname: &str,
    username: &str,
) -> Result<AgreementStatus, String> {
    let version = version.trim();
    if version != PORTSCAN_AGREEMENT_VERSION {
        return Err(format!(
            "授权协议版本不一致（提交 {version:?}，当前 {PORTSCAN_AGREEMENT_VERSION:?}），请刷新页面后重新阅读并同意。"
        ));
    }
    let mut cfg = load_config(config_path);
    let username = if username.trim().is_empty() {
        current_username()
    } else {
        username.trim().to_string()
    };
    cfg.agreement = Some(AgreementRecord {
        version: version.to_string(),
        accepted_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        hostname: hostname.trim().to_string(),
        username,
    });
    save_config(config_path, &cfg)?;
    Ok(status_from(&cfg))
}

/// 撤回同意记录：清除后必须重新阅读并同意才能继续扫描。
pub fn revoke_agreement(config_path: &Path) -> Result<AgreementStatus, String> {
    let mut cfg = load_config(config_path);
    cfg.agreement = None;
    save_config(config_path, &cfg)?;
    Ok(status_from(&cfg))
}

fn env_var_for(key: &str) -> &'static str {
    match key {
        TOOL_RUSTSCAN => "QQHU_RUSTSCAN",
        TOOL_NMAP => "QQHU_NMAP",
        TOOL_FSCAN => "QQHU_FSCAN",
        _ => "",
    }
}

fn exe_names(key: &str) -> Vec<&'static str> {
    match key {
        TOOL_RUSTSCAN => {
            if cfg!(windows) {
                vec!["rustscan.exe"]
            } else {
                vec!["rustscan"]
            }
        }
        TOOL_NMAP => {
            if cfg!(windows) {
                vec!["nmap.exe"]
            } else {
                vec!["nmap"]
            }
        }
        TOOL_FSCAN => {
            if cfg!(windows) {
                vec!["fscan.exe"]
            } else {
                vec!["fscan"]
            }
        }
        _ => vec![],
    }
}

/// 在指定目录里找名字以 prefix 开头的可执行文件，同名多版本时取文件名排序靠后的
/// （fscan 的发行文件形如 `fscan_2.2.2_windows_x64.exe`，字典序与版本号一致）。
fn scan_dir_for_prefix(dir: &Path, prefix: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut hits: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            name.starts_with(prefix) && (!cfg!(windows) || name.ends_with(".exe"))
        })
        .collect();
    hits.sort();
    hits.pop()
}

fn bundled_candidates(key: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let rel: &[&[&str]] = match key {
        TOOL_RUSTSCAN => &[&["ThirdParty", "rustscan", "rustscan.exe"], &["ThirdParty", "RustScan", "rustscan.exe"]],
        TOOL_NMAP => &[&["ThirdParty", "Nmap", "nmap.exe"]],
        TOOL_FSCAN => &[&["ThirdParty", "fscan", "fscan.exe"]],
        _ => &[],
    };
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            bases.push(dir.to_path_buf());
            bases.push(dir.join("resources"));
            if let Some(parent) = dir.parent() {
                bases.push(parent.to_path_buf());
            }
        }
    }
    // 开发态：crate 位于 <repo>/crates/qqhu-portscan
    bases.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    if let Ok(cwd) = std::env::current_dir() {
        bases.push(cwd);
    }
    for base in bases {
        for parts in rel {
            let mut p = base.clone();
            for seg in *parts {
                p.push(seg);
            }
            out.push(p);
        }
    }
    // 目录内带版本号的 fscan 发行文件
    if key == TOOL_FSCAN {
        for base in [
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ThirdParty/fscan"),
            std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|p| p.join("ThirdParty/fscan")))
                .unwrap_or_default(),
        ] {
            if let Some(p) = scan_dir_for_prefix(&base, "fscan") {
                out.push(p);
            }
        }
    }
    out
}

fn path_candidates(key: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in exe_names(key) {
                out.push(dir.join(name));
            }
        }
    }
    out
}

fn well_known_candidates(key: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        match key {
            TOOL_NMAP => {
                out.push(PathBuf::from(r"C:\Program Files (x86)\Nmap\nmap.exe"));
                out.push(PathBuf::from(r"C:\Program Files\Nmap\nmap.exe"));
            }
            TOOL_RUSTSCAN => {
                out.push(PathBuf::from(r"D:\DevEnv\cybersecurity\rustscan.exe"));
            }
            TOOL_FSCAN => {
                if let Some(p) = scan_dir_for_prefix(Path::new(r"D:\DevEnv\cybersecurity"), "fscan") {
                    out.push(p);
                }
            }
            _ => {}
        }
    }
    #[cfg(not(windows))]
    {
        let bins = ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/opt/local/bin"];
        for dir in bins {
            for name in exe_names(key) {
                out.push(Path::new(dir).join(name));
            }
        }
        let _ = key;
    }
    let _ = key;
    out
}

struct Resolved {
    path: Option<PathBuf>,
    available: bool,
    from_config: bool,
}

fn first_existing(candidates: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    candidates.into_iter().find(|p| p.is_file())
}

fn resolve_tool(key: &str, cfg: &ToolConfig) -> Resolved {
    let configured = cfg.get(key).trim();
    if !configured.is_empty() {
        let p = PathBuf::from(configured);
        let available = p.is_file();
        return Resolved {
            path: Some(p),
            available,
            from_config: true,
        };
    }
    let env_key = env_var_for(key);
    if !env_key.is_empty() {
        if let Ok(v) = std::env::var(env_key) {
            let v = v.trim();
            if !v.is_empty() {
                let p = PathBuf::from(v);
                if p.is_file() {
                    return Resolved {
                        path: Some(p),
                        available: true,
                        from_config: false,
                    };
                }
            }
        }
    }
    let mut all = bundled_candidates(key);
    all.extend(path_candidates(key));
    all.extend(well_known_candidates(key));
    match first_existing(all) {
        Some(p) => Resolved {
            path: Some(p),
            available: true,
            from_config: false,
        },
        None => Resolved {
            path: None,
            available: false,
            from_config: false,
        },
    }
}

fn display_name(key: &str) -> String {
    match key {
        TOOL_RUSTSCAN => "RustScan".into(),
        TOOL_NMAP => "Nmap".into(),
        TOOL_FSCAN => "fscan".into(),
        _ => key.to_string(),
    }
}

fn required_for(key: &str) -> &'static str {
    match key {
        TOOL_RUSTSCAN => "端口发现与服务识别必需",
        TOOL_NMAP => "服务识别与深度验证必需",
        TOOL_FSCAN => "深度验证必需",
        _ => "",
    }
}

/// 工具官方下载 / 发布页地址；仅在界面展示与复制，不参与任何自动下载。
pub fn download_url(key: &str) -> &'static str {
    match key {
        TOOL_RUSTSCAN => "https://github.com/bee-san/RustScan/releases",
        TOOL_NMAP => "https://nmap.org/download.html",
        TOOL_FSCAN => "https://github.com/shadow1ng/fscan/releases",
        _ => "",
    }
}

/// 下载安装与路径配置指引，与 [`download_url`] 配套展示给用户。
pub fn install_guide(key: &str) -> &'static str {
    match key {
        TOOL_RUSTSCAN => "打开 GitHub Releases 页面下载 Windows 版压缩包（rustscan_*_windows.zip 或带 windows 标识的资产），解压得到 rustscan.exe，然后在页面「配置路径」中填入该 exe 的绝对路径；也可以把 rustscan.exe 放到 PATH 中，或设置环境变量 QQHU_RUSTSCAN 指向它。",
        TOOL_NMAP => "打开 nmap.org 下载页获取 Windows 自安装版（nmap-*-setup.exe）并按向导安装，默认位于 Program Files (x86)\\Nmap；也可以直接使用随包 ThirdParty\\Nmap 便携目录，页面仍未识别时在「配置路径」中填入 nmap.exe 的绝对路径，或设置环境变量 QQHU_NMAP。",
        TOOL_FSCAN => "打开 GitHub Releases 页面下载与系统匹配的压缩包（Windows 选文件名含 windows 的资产，通常为 fscan_*_windows_amd64.zip），解压得到 fscan.exe，在页面「配置路径」中填入该 exe 的绝对路径，或设置环境变量 QQHU_FSCAN；fscan 属于主动探测工具，请仅在已获授权的环境使用。",
        _ => "",
    }
}

fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::GB18030.decode(bytes).0.into_owned(),
    }
}

async fn probe_version(key: &str, path: &Path) -> String {
    let (args, flag): (&[&str], &str) = match key {
        TOOL_RUSTSCAN => (&["--version"], "--version"),
        TOOL_NMAP => (&["--version"], "--version"),
        // fscan 没有干净的 --version，-help 的首屏会打印版本号
        _ => (&["-help"], "-help"),
    };
    let mut cmd = Command::new(path);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    configure(&mut cmd);
    let output = match tokio::time::timeout(Duration::from_secs(6), cmd.output()).await {
        Ok(Ok(o)) => o,
        _ => return String::new(),
    };
    let text = format!("{}\n{}", decode(&output.stdout), decode(&output.stderr));
    match key {
        TOOL_RUSTSCAN => text
            .lines()
            .find(|l| l.to_ascii_lowercase().contains("rustscan"))
            .map(|l| l.trim().to_string())
            .unwrap_or_default(),
        TOOL_NMAP => text
            .lines()
            .find(|l| l.to_ascii_lowercase().contains("nmap version"))
            .map(|l| l.split('(').next().unwrap_or(l).trim().to_string())
            .unwrap_or_default(),
        _ => {
            let lower = text.to_ascii_lowercase();
            if let Some(idx) = lower.find("fscan") {
                let tail = &text[idx..];
                tail.split('(').next().unwrap_or(tail).trim().to_string()
            } else {
                let _ = flag;
                String::new()
            }
        }
    }
}

/// 探测三个外部工具的状态与版本。
pub async fn tool_statuses(config_path: &Path) -> Vec<ToolStatus> {
    let cfg = load_config(config_path);
    let keys = [TOOL_RUSTSCAN, TOOL_NMAP, TOOL_FSCAN];
    let mut resolved = Vec::new();
    for key in keys {
        resolved.push((key, resolve_tool(key, &cfg)));
    }
    let version_futs = resolved.iter().map(|(key, r)| {
        let key = *key;
        let path = r.path.clone();
        async move {
            match (r.available, path) {
                (true, Some(p)) => probe_version(key, &p).await,
                _ => String::new(),
            }
        }
    });
    let versions = futures_join_all(version_futs).await;
    resolved
        .into_iter()
        .zip(versions)
        .map(|((key, r), version)| {
            let path = r
                .path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let hint = if r.available {
                if r.from_config { "来自工具配置".into() } else { String::new() }
            } else if r.from_config {
                "配置的路径不存在，请检查工具配置。".to_string()
            } else {
                format!(
                    "未找到可执行文件，可在工具配置中填写路径，或加入 PATH / 设置环境变量 {}。",
                    env_var_for(key)
                )
            };
            ToolStatus {
                key: key.to_string(),
                name: display_name(key),
                available: r.available,
                path,
                version,
                required_for: required_for(key).to_string(),
                hint,
                download_url: download_url(key).to_string(),
                install_guide: install_guide(key).to_string(),
            }
        })
        .collect()
}

/// 不引入 futures 依赖的小型 join_all（保持顺序）。
async fn futures_join_all<F, T>(futs: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T>,
{
    let mut out = Vec::new();
    let mut pinned: Vec<_> = futs.into_iter().map(Box::pin).collect();
    for fut in pinned.iter_mut() {
        out.push(fut.await);
    }
    out
}

/// 设置某个工具的可执行文件路径；空串表示恢复自动探测。
pub async fn set_tool_path(config_path: &Path, key: &str, path: &str) -> Result<Vec<ToolStatus>, String> {
    let mut cfg = load_config(config_path);
    let trimmed = path.trim().trim_matches('"');
    if !trimmed.is_empty() && !Path::new(trimmed).is_file() {
        return Err(format!("文件不存在：{trimmed}"));
    }
    cfg.set(key, trimmed.to_string())?;
    save_config(config_path, &cfg)?;
    Ok(tool_statuses(config_path).await)
}

// ---------------------------------------------------------------- 命令执行

#[derive(Debug, Clone)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub command_line: String,
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".into();
    }
    if arg.contains(' ') || arg.contains('"') {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

/// 展示用命令行（不执行），写入阶段记录与 commands.txt。
pub fn display_command(program: &Path, args: &[String]) -> String {
    format!(
        "{} {}",
        quote_arg(&program.to_string_lossy()),
        args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
    )
}

/// 执行外部工具：隐藏控制台窗口、流式排空管道防止死锁、轮询取消标志并在超时后强杀。
///
/// 取消/超时都会先 `kill` 再 `wait`，确保子进程不会遗留继续对目标发包。
pub async fn run_tool(
    program: &Path,
    args: &[String],
    timeout: Duration,
    cancel: Arc<AtomicBool>,
) -> Result<RunOutput, String> {
    let command_line = format!(
        "{} {}",
        quote_arg(&program.to_string_lossy()),
        args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
    );
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure(&mut cmd);

    let started = std::time::Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 {} 失败：{e}", program.display()))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf).await;
        }
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf).await;
        }
        buf
    });

    let deadline = tokio::time::Instant::now() + timeout;
    let mut ticker = tokio::time::interval(Duration::from_millis(150));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut cancelled = false;
    let mut timed_out = false;
    let status = loop {
        tokio::select! {
            res = child.wait() => break res.ok(),
            _ = ticker.tick() => {
                if cancel.load(Ordering::Relaxed) {
                    cancelled = true;
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    break None;
                }
                if tokio::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    break None;
                }
            }
        }
    };

    let drain = |mut task: tokio::task::JoinHandle<Vec<u8>>| async move {
        match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
            Ok(Ok(buf)) => buf,
            _ => {
                task.abort();
                Vec::new()
            }
        }
    };
    let out_bytes = drain(out_task).await;
    let err_bytes = drain(err_task).await;

    let exit_code = status.and_then(|s| s.code());
    let success = !cancelled && !timed_out && status.is_some_and(|s| s.success());
    Ok(RunOutput {
        exit_code,
        success,
        stdout: decode(&out_bytes),
        stderr: decode(&err_bytes),
        duration_ms: started.elapsed().as_millis() as u64,
        timed_out,
        cancelled,
        command_line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qqhu-portscan-tools-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("portscan.json")
    }

    #[test]
    fn config_roundtrip_and_override_missing_is_unavailable() {
        let path = temp_path("cfg");
        let mut cfg = ToolConfig::default();
        cfg.set("nmap", "C:\\not-exist\\nmap.exe".into()).unwrap();
        save_config(&path, &cfg).unwrap();
        let loaded = load_config(&path);
        assert_eq!(loaded.nmap, "C:\\not-exist\\nmap.exe");
        let r = resolve_tool(TOOL_NMAP, &loaded);
        assert!(!r.available, "配置了不存在的路径必须报不可用，不能静默回退");
        assert!(r.from_config);
        assert!(cfg.set("unknown", String::new()).is_err());
    }

    #[test]
    fn agreement_accept_persists_and_revoke_clears() {
        let path = temp_path("agreement");
        let st = agreement_status(&path);
        assert!(!st.accepted, "未同意时不得视为已同意");
        assert_eq!(st.version, PORTSCAN_AGREEMENT_VERSION);

        let err = accept_agreement(&path, "0.9", "pc", "tester").unwrap_err();
        assert!(err.contains("版本不一致"), "{err}");
        assert!(!agreement_status(&path).accepted);

        let st = accept_agreement(&path, PORTSCAN_AGREEMENT_VERSION, "pc", "tester").unwrap();
        assert!(st.accepted);
        assert_eq!(st.hostname, "pc");
        assert_eq!(st.username, "tester");
        assert!(!st.accepted_at.is_empty());
        assert!(agreement_status(&path).accepted, "同意记录应持久化");

        // 同意记录与工具配置共存，保存工具路径不会覆盖同意状态
        let mut cfg = load_config(&path);
        cfg.set(TOOL_NMAP, "C:////nmap.exe".into()).unwrap();
        save_config(&path, &cfg).unwrap();
        assert!(agreement_status(&path).accepted);
        assert_eq!(load_config(&path).nmap, "C:////nmap.exe");

        let st = revoke_agreement(&path).unwrap();
        assert!(!st.accepted);
        assert!(!agreement_status(&path).accepted);
    }

    #[test]
    fn download_guides_point_to_official_sources() {
        for key in [TOOL_RUSTSCAN, TOOL_NMAP, TOOL_FSCAN] {
            let url = download_url(key);
            let guide = install_guide(key);
            assert!(url.starts_with("https://"), "{key} 下载地址必须是 https 官方链接：{url}");
            assert!(!guide.is_empty(), "{key} 应给出安装配置指引");
            let exe = if key == TOOL_FSCAN { "fscan.exe" } else if key == TOOL_RUSTSCAN { "rustscan.exe" } else { "nmap.exe" };
            assert!(guide.contains(exe), "{key} 指引应说明可执行文件名 {exe}：{guide}");
        }
        assert_eq!(download_url("unknown"), "");
        assert_eq!(install_guide("unknown"), "");
    }

    #[tokio::test]
    async fn set_tool_path_rejects_missing_file_and_unknown_key() {
        let path = temp_path("set");
        assert!(set_tool_path(&path, TOOL_NMAP, "C:\\definitely-not-here.exe").await.is_err());
        assert!(set_tool_path(&path, "unknown", "").await.is_err());
    }

    #[tokio::test]
    async fn run_tool_captures_output_and_exit_code() {
        let cancel = Arc::new(AtomicBool::new(false));
        #[cfg(windows)]
        let (program, args) = (
            PathBuf::from(std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into())),
            vec!["/C".to_string(), "echo hello".to_string()],
        );
        #[cfg(not(windows))]
        let (program, args) = (
            PathBuf::from("/bin/sh"),
            vec!["-c".to_string(), "echo hello".to_string()],
        );
        let out = run_tool(&program, &args, Duration::from_secs(10), cancel).await.unwrap();
        assert!(out.success);
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.contains("hello"));
        assert!(!out.command_line.is_empty());
    }
}
