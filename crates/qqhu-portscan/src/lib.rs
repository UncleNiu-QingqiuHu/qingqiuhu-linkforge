//! 端口扫描编排：RustScan（端口发现）→ Nmap（服务识别）→ fscan（深度验证），
//! 并把三者的结果融合为带中文服务说明、风险分级与加固建议的结构化报告。
//!
//! 对外只暴露 [`scan`]、[`tool_statuses`]、[`set_tool_path`] 与结果类型；
//! 所有外部进程调用都走 [`tools::run_tool`]，统一支持超时、取消与窗口隐藏。

pub mod knowledge;
pub mod parse;
pub mod report;
pub mod tools;

use chrono::Local;
use qqhu_core::{
    parse_port_spec, parse_target, FscanServiceInfo, HostResult, PortEntry, PortScanParams,
    PortScanProgress, PortScanReport, PortScanRequest, PortScanSummary, PortScopeKind, RiskLevel,
    ScanDepth, ScanFinding, ScanScriptOutput, StageRecord, ToolStatus, PORTSCAN_AGREEMENT_VERSION,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub use tools::{
    accept_agreement, agreement_status, current_username, revoke_agreement, set_tool_path,
    tool_statuses, AgreementRecord, AgreementStatus, ToolConfig,
};

const RUSTSCAN_TIMEOUT: Duration = Duration::from_secs(600);
const NMAP_TIMEOUT: Duration = Duration::from_secs(900);
const FSCAN_TIMEOUT: Duration = Duration::from_secs(900);
const RUSTSCAN_PORT_CHUNK: usize = 1500;
const NMAP_PORT_CHUNK: usize = 400;
const FSCAN_PORT_CHUNK: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum PortScanError {
    #[error("{0}")]
    Message(String),
    #[error("扫描已取消。")]
    Cancelled,
    #[error("写入扫描结果失败：{0}")]
    Io(#[from] std::io::Error),
}

fn msg(s: impl Into<String>) -> PortScanError {
    PortScanError::Message(s.into())
}

/// 扫描上下文：报告根目录、工具配置路径与本机信息。
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub report_base: PathBuf,
    pub config_path: PathBuf,
    pub hostname: String,
    pub os_summary: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortScanOutcome {
    pub report: PortScanReport,
    pub report_path: String,
    pub report_dir: String,
}

fn tool_available(tools: &[ToolStatus], key: &str) -> bool {
    tools.iter().any(|t| t.key == key && t.available)
}

fn tool_path(tools: &[ToolStatus], key: &str) -> Result<PathBuf, PortScanError> {
    tools
        .iter()
        .find(|t| t.key == key && t.available && !t.path.is_empty())
        .map(|t| PathBuf::from(&t.path))
        .ok_or_else(|| msg(format!("未找到可用的 {key} 工具，请先在「工具配置」中指定可执行文件路径。")))
}

fn chunked<T: Clone>(items: &[T], size: usize) -> Vec<Vec<T>> {
    if items.is_empty() {
        return Vec::new();
    }
    items.chunks(size.max(1)).map(|c| c.to_vec()).collect()
}

fn ports_csv(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn compact_ports(ports: &[u16]) -> String {
    if ports.len() <= 12 {
        return ports_csv(ports);
    }
    let head = ports
        .iter()
        .take(12)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!("{head},…（共 {} 个）", ports.len())
}

fn snippet(text: &str, max_chars: usize) -> String {
    let t = text.trim();
    if t.chars().count() <= max_chars {
        t.to_string()
    } else {
        let mut s: String = t.chars().take(max_chars).collect();
        s.push('…');
        s
    }
}

fn log_command(cmd_log: &mut Vec<String>, out: &tools::RunOutput, note: &str) {
    cmd_log.push(format!(
        "$ {}  # {}\n  退出码={:?} 耗时={} ms 成功={} 超时={} 取消={}",
        out.command_line, note, out.exit_code, out.duration_ms, out.success, out.timed_out, out.cancelled
    ));
}

fn write_text(path: &Path, text: &str) -> Result<(), PortScanError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, text)?;
    Ok(())
}

/// 执行一次完整端口扫描并落盘报告。
///
/// 取消通过共享的 `cancel` 标志实现：正在运行的外部工具会被强制结束，
/// 后续阶段立即停止并返回 [`PortScanError::Cancelled`]。
pub async fn scan<F>(
    req: PortScanRequest,
    ctx: &ScanContext,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<PortScanOutcome, PortScanError>
where
    F: Fn(PortScanProgress) + Send + Sync,
{
    let started = Local::now();
    let started_instant = std::time::Instant::now();

    // ---- 输入校验
    let target = parse_target(&req.target).map_err(|e| msg(e.to_string()))?;

    // ---- 授权协议校验：任何深度的扫描都必须已同意当前版本的用户授权协议
    let agreement = tools::agreement_status(&ctx.config_path);
    if req.agreement_version.trim() != PORTSCAN_AGREEMENT_VERSION {
        return Err(msg(
            "授权协议版本与当前版本不一致，请刷新页面后重新阅读并同意《端口扫描用户授权协议》。",
        ));
    }
    if !agreement.accepted {
        return Err(msg(
            "尚未同意《端口扫描用户授权协议》，请先在页面阅读并同意协议后再执行扫描。",
        ));
    }
    if req.depth == ScanDepth::Deep && !req.authorized {
        return Err(msg(
            "深度验证会执行 fscan 服务插件与漏洞 POC 探测，必须确认已同意《端口扫描用户授权协议》后方可执行。",
        ));
    }
    let batch_size = req.batch_size.clamp(64, 8192);
    let timeout_ms = req.timeout_ms.clamp(200, 10_000);
    let fscan_poc = req.depth == ScanDepth::Deep && req.fscan_poc;

    let mut warnings: Vec<String> = Vec::new();
    let (port_spec_desc, custom_ports_norm, custom_ports_vec): (String, String, Option<Vec<u16>>) =
        match req.port_scope {
            PortScopeKind::Top1000 => ("常用端口（RustScan Top 1000）".to_string(), String::new(), None),
            PortScopeKind::Full => ("全端口（1–65535）".to_string(), String::new(), None),
            PortScopeKind::Custom => {
                let ports = parse_port_spec(&req.custom_ports).map_err(|e| msg(e.to_string()))?;
                let desc = format!("自定义端口（{} 个：{}）", ports.len(), compact_ports(&ports));
                (desc, req.custom_ports.trim().to_string(), Some(ports))
            }
        };

    // ---- 工具检查
    on_progress(PortScanProgress {
        stage: "tools".into(),
        message: "正在检测外部工具…".into(),
    });
    let tools = tool_statuses(&ctx.config_path).await;
    let mut missing: Vec<&str> = Vec::new();
    if !tool_available(&tools, tools::TOOL_RUSTSCAN) {
        missing.push("RustScan");
    }
    if req.depth != ScanDepth::Discover && !tool_available(&tools, tools::TOOL_NMAP) {
        missing.push("Nmap");
    }
    if req.depth == ScanDepth::Deep && !tool_available(&tools, tools::TOOL_FSCAN) {
        missing.push("fscan");
    }
    if !missing.is_empty() {
        return Err(msg(format!(
            "缺少扫描所需的外部工具：{}。请在页面的「工具配置」中填写可执行文件路径，或将其加入 PATH 后重试。",
            missing.join("、")
        )));
    }

    // ---- 任务目录
    let task_id = qqhu_core::new_task_id();
    let task_dir = ctx.report_base.join(&task_id);
    let raw_dir = task_dir.join("raw");
    std::fs::create_dir_all(&raw_dir)?;
    let mut cmd_log: Vec<String> = Vec::new();

    // ---- 阶段 1：RustScan 端口发现
    on_progress(PortScanProgress {
        stage: "rustscan".into(),
        message: format!(
            "正在用 RustScan 发现开放端口（{} / {}）…",
            target.display,
            req.port_scope.zh()
        ),
    });
    let rustscan = tool_path(&tools, tools::TOOL_RUSTSCAN)?;
    let base_args = vec![
        "-a".to_string(),
        target.probe_addr.clone(),
        "-g".into(),
        "--no-banner".into(),
        "--scripts".into(),
        "none".into(),
        "-b".into(),
        batch_size.to_string(),
        "-t".into(),
        timeout_ms.to_string(),
    ];
    let rustscan_arg_sets: Vec<Vec<String>> = match &custom_ports_vec {
        None => {
            let mut args = base_args.clone();
            if req.port_scope == PortScopeKind::Top1000 {
                args.push("--top".into());
            }
            vec![args]
        }
        Some(ports) => chunked(ports, RUSTSCAN_PORT_CHUNK)
            .into_iter()
            .map(|chunk| {
                let mut args = base_args.clone();
                args.push("-p".into());
                args.push(ports_csv(&chunk));
                args
            })
            .collect(),
    };

    let discrete = rustscan_arg_sets.len() > 1;
    let mut discovered: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let mut rs_total_duration = 0u64;
    let mut rs_status = "ok";
    let mut rs_excerpt = String::new();
    let mut rs_output_files: Vec<String> = Vec::new();
    let mut rs_last_error = String::new();
    for (idx, args) in rustscan_arg_sets.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(PortScanError::Cancelled);
        }
        let out = tools::run_tool(&rustscan, args, RUSTSCAN_TIMEOUT, cancel.clone())
            .await
            .map_err(msg)?;
        log_command(&mut cmd_log, &out, "RustScan 端口发现");
        rs_total_duration += out.duration_ms;
        if out.cancelled {
            return Err(PortScanError::Cancelled);
        }
        let rel_name = if discrete {
            format!("raw/rustscan_{}.txt", idx + 1)
        } else {
            "raw/rustscan.txt".into()
        };
        write_text(&task_dir.join(&rel_name), &out.stdout)?;
        if !out.stderr.trim().is_empty() {
            let log_name = rel_name.replace(".txt", ".stderr.log");
            write_text(&task_dir.join(&log_name), &out.stderr)?;
        }
        rs_output_files.push(rel_name.clone());
        if rs_excerpt.is_empty() {
            rs_excerpt = snippet(&out.stdout, 2000);
        }
        let parsed = parse::parse_rustscan(&out.stdout);
        let parsed_empty = parsed.is_empty();
        for h in parsed {
            let set = discovered.entry(h.host).or_default();
            set.extend(h.ports);
        }
        if out.timed_out {
            rs_status = "warning";
            warnings.push(format!(
                "RustScan 第 {} 批端口在 {} 秒内未完成，已强制结束，结果可能不完整。",
                idx + 1,
                RUSTSCAN_TIMEOUT.as_secs()
            ));
            rs_last_error = "执行超时".into();
        } else if !out.success {
            let err_text = snippet(if out.stderr.trim().is_empty() { &out.stdout } else { &out.stderr }, 400);
            rs_last_error = format!("退出码 {:?}：{}", out.exit_code, err_text);
            if parsed_empty && discovered.is_empty() {
                rs_status = "failed";
            } else if rs_status != "failed" {
                rs_status = "warning";
            }
            warnings.push(format!("RustScan 第 {} 批返回异常：{}", idx + 1, rs_last_error));
        }
    }
    let mut discovered_hosts: Vec<parse::DiscoveredHost> = discovered
        .into_iter()
        .map(|(host, ports)| parse::DiscoveredHost {
            host,
            ports: ports.into_iter().collect(),
        })
        .collect();
    parse::sort_hosts(&mut discovered_hosts);
    let total_open: usize = discovered_hosts.iter().map(|h| h.ports.len()).sum();

    if rustscan_arg_sets.is_empty() {
        return Err(msg("端口范围为空，无法执行扫描。"));
    }
    if rs_status == "failed" && total_open == 0 {
        return Err(msg(format!(
            "RustScan 执行失败（{rs_last_error}）。原始输出见 {}。",
            rs_output_files.join("、")
        )));
    }

    let mut stages: Vec<StageRecord> = Vec::new();
    stages.push(StageRecord {
        key: "rustscan".into(),
        title: "端口发现（RustScan）".into(),
        tool: "RustScan".into(),
        command: {
            let first = &rustscan_arg_sets[0];
            let prefix = tools::display_command(&rustscan, first);
            if discrete {
                format!("{prefix} （自定义端口较多，共分 {} 批执行，详见 raw/commands.txt）", rustscan_arg_sets.len())
            } else {
                prefix
            }
        },
        status: rs_status.into(),
        duration_ms: rs_total_duration,
        summary: if total_open == 0 {
            "未发现开放端口".into()
        } else {
            format!(
                "发现 {} 台有开放端口的主机、{} 个开放端口：{}",
                discovered_hosts.len(),
                total_open,
                discovered_hosts
                    .iter()
                    .map(|h| format!("{}（{} 个）", h.host, h.ports.len()))
                    .collect::<Vec<_>>()
                    .join("、")
            )
        },
        output_file: rustscan_arg_sets
            .get(0)
            .map(|_| {
                if discrete {
                    format!("raw/rustscan_1.txt 等 {} 个文件", rustscan_arg_sets.len())
                } else {
                    "raw/rustscan.txt".into()
                }
            })
            .unwrap_or_default(),
        output_excerpt: rs_excerpt,
    });

    // ---- 阶段 2 / 3 占位，无开放端口时直接收尾
    if total_open == 0 {
        stages.push(StageRecord {
            key: "nmap".into(),
            title: "服务与版本识别（Nmap）".into(),
            tool: "Nmap".into(),
            command: String::new(),
            status: "skipped".into(),
            duration_ms: 0,
            summary: "未发现开放端口，无需执行服务识别".into(),
            output_file: String::new(),
            output_excerpt: String::new(),
        });
        stages.push(StageRecord {
            key: "fscan".into(),
            title: "插件与漏洞验证（fscan）".into(),
            tool: "fscan".into(),
            command: String::new(),
            status: "skipped".into(),
            duration_ms: 0,
            summary: "未发现开放端口，无需执行深度验证".into(),
            output_file: String::new(),
            output_excerpt: String::new(),
        });
        warnings.push("未发现开放端口：可能是目标确实未监听所扫端口、防火墙拦截了探测流量或目标不可达，建议核对目标与端口范围后复测。".into());
        return finish_scan(
            &req,
            ctx,
            started,
            started_instant,
            task_id,
            task_dir,
            target.display.clone(),
            port_spec_desc,
            custom_ports_norm,
            batch_size,
            timeout_ms,
            fscan_poc,
            tools,
            stages,
            Vec::new(),
            Vec::new(),
            warnings,
            cmd_log,
        );
    }

    // ---- 阶段 2：Nmap 服务识别
    let mut nmap_hosts: BTreeMap<String, parse::NmapHost> = BTreeMap::new();
    if req.depth == ScanDepth::Discover {
        stages.push(StageRecord {
            key: "nmap".into(),
            title: "服务与版本识别（Nmap）".into(),
            tool: "Nmap".into(),
            command: String::new(),
            status: "skipped".into(),
            duration_ms: 0,
            summary: "当前为「端口发现」深度，未执行 Nmap 服务识别；服务说明按端口号对照知识库给出".into(),
            output_file: String::new(),
            output_excerpt: String::new(),
        });
        warnings.push("当前仅执行端口发现，未做服务识别与漏洞验证，报告中的服务名称与风险说明按端口号推断，建议对关键主机改用「服务识别」或「深度验证」复核。".into());
    } else {
        on_progress(PortScanProgress {
            stage: "nmap".into(),
            message: format!("正在用 Nmap 识别服务与版本（{} 个端口）…", total_open),
        });
        let nmap = tool_path(&tools, tools::TOOL_NMAP)?;
        let hosts_file = task_dir.join("raw").join("nmap_hosts.txt");
        let hosts_text = discovered_hosts
            .iter()
            .map(|h| h.host.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        write_text(&hosts_file, &hosts_text)?;

        let union_ports: Vec<u16> = discovered_hosts
            .iter()
            .flat_map(|h| h.ports.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let chunks = chunked(&union_ports, NMAP_PORT_CHUNK);
        let mut nmap_duration = 0u64;
        let mut nmap_ok_chunks = 0usize;
        let mut nmap_status = "ok";
        let mut nmap_files: Vec<String> = Vec::new();
        let mut nmap_first_cmds: Vec<String> = Vec::new();
        let mut nmap_excerpt = String::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(PortScanError::Cancelled);
            }
            let xml_rel = format!("raw/nmap_{}.xml", idx + 1);
            let xml_path = task_dir.join(&xml_rel);
            let args: Vec<String> = vec![
                "-Pn".into(),
                "-sV".into(),
                "-sC".into(),
                "-T4".into(),
                "-n".into(),
                "-p".into(),
                ports_csv(chunk),
                "-iL".into(),
                hosts_file.to_string_lossy().to_string(),
                "-oX".into(),
                xml_path.to_string_lossy().to_string(),
            ];
            let out = tools::run_tool(&nmap, &args, NMAP_TIMEOUT, cancel.clone())
                .await
                .map_err(msg)?;
            log_command(&mut cmd_log, &out, "Nmap 服务识别");
            nmap_duration += out.duration_ms;
            if out.cancelled {
                return Err(PortScanError::Cancelled);
            }
            if nmap_first_cmds.len() < 2 {
                nmap_first_cmds.push(format!("$ {}", out.command_line));
            }
            if !out.stderr.trim().is_empty() {
                let log_rel = format!("raw/nmap_{}.log", idx + 1);
                write_text(&task_dir.join(&log_rel), &out.stderr)?;
                if nmap_excerpt.is_empty() {
                    nmap_excerpt = snippet(&out.stderr, 800);
                }
            }
            let mut chunk_ok = false;
            if xml_path.is_file() {
                let xml = std::fs::read_to_string(&xml_path).unwrap_or_default();
                let parsed = parse::parse_nmap_xml(&xml);
                if !parsed.is_empty() {
                    chunk_ok = true;
                    nmap_files.push(xml_rel.clone());
                    for h in parsed {
                        let entry = nmap_hosts.entry(h.address.clone()).or_insert_with(|| parse::NmapHost {
                            address: h.address.clone(),
                            ..Default::default()
                        });
                        if !h.hostname.is_empty() && entry.hostname.is_empty() {
                            entry.hostname = h.hostname;
                        }
                        if !h.os_guess.is_empty() && entry.os_guess.is_empty() {
                            entry.os_guess = h.os_guess;
                        }
                        entry.ports.extend(h.ports);
                    }
                }
            }
            if out.timed_out {
                nmap_status = "warning";
                warnings.push(format!(
                    "Nmap 第 {} 批端口在 {} 秒内未完成，已强制结束，部分端口缺少服务识别结果。",
                    idx + 1,
                    NMAP_TIMEOUT.as_secs()
                ));
            } else if !out.success {
                nmap_status = "warning";
                let err_text = snippet(if out.stderr.trim().is_empty() { &out.stdout } else { &out.stderr }, 400);
                warnings.push(format!(
                    "Nmap 第 {} 批端口执行异常（退出码 {:?}）：{}",
                    idx + 1,
                    out.exit_code,
                    err_text
                ));
            } else if chunk_ok {
                nmap_ok_chunks += 1;
            }
        }
        if !nmap_hosts.is_empty() {
            nmap_status = if nmap_ok_chunks > 0 && warnings.iter().any(|w| w.starts_with("Nmap")) {
                "warning"
            } else if nmap_ok_chunks > 0 {
                "ok"
            } else {
                nmap_status
            };
        }
        if nmap_hosts.is_empty() {
            let err_text = if nmap_excerpt.is_empty() {
                "Nmap 未生成可解析的 XML 输出".into()
            } else {
                nmap_excerpt.clone()
            };
            return Err(msg(format!(
                "Nmap 服务识别失败：{err_text}。原始输出见 raw/nmap_*.log。"
            )));
        }
        stages.push(StageRecord {
            key: "nmap".into(),
            title: "服务与版本识别（Nmap）".into(),
            tool: "Nmap".into(),
            command: {
                let joined = nmap_first_cmds.join("\n");
                if chunks.len() > 2 {
                    format!("{joined}\n…（共分 {} 批执行，详见 raw/commands.txt）", chunks.len())
                } else {
                    joined
                }
            },
            status: nmap_status.into(),
            duration_ms: nmap_duration,
            summary: format!(
                "对 {} 台主机、{} 个端口完成服务识别（-sV -sC），可解析端口记录 {} 个",
                discovered_hosts.len(),
                union_ports.len(),
                nmap_hosts.values().map(|h| h.ports.len()).sum::<usize>()
            ),
            output_file: if nmap_files.is_empty() {
                "raw/nmap_*.log".into()
            } else if nmap_files.len() == 1 {
                nmap_files[0].clone()
            } else {
                format!("{} 等 {} 个文件", nmap_files[0], nmap_files.len())
            },
            output_excerpt: String::new(),
        });
    }

    // ---- 阶段 3：fscan 深度验证
    let mut fscan_services: Vec<parse::FscanServiceRecord> = Vec::new();
    let mut fscan_findings: Vec<parse::FscanFindingRecord> = Vec::new();
    if req.depth != ScanDepth::Deep {
        stages.push(StageRecord {
            key: "fscan".into(),
            title: "插件与漏洞验证（fscan）".into(),
            tool: "fscan".into(),
            command: String::new(),
            status: "skipped".into(),
            duration_ms: 0,
            summary: "当前为「服务识别」深度，未执行 fscan 服务插件与 POC 验证".into(),
            output_file: String::new(),
            output_excerpt: String::new(),
        });
    } else {
        on_progress(PortScanProgress {
            stage: "fscan".into(),
            message: format!(
                "正在用 fscan 执行服务插件与{}验证（{} 个端口）…",
                if fscan_poc { " POC " } else { "（POC 已禁用）" },
                total_open
            ),
        });
        let fscan = tool_path(&tools, tools::TOOL_FSCAN)?;
        let hosts_file = task_dir.join("raw").join("fscan_hosts.txt");
        let hosts_text = discovered_hosts
            .iter()
            .map(|h| h.host.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        write_text(&hosts_file, &hosts_text)?;
        let union_ports: Vec<u16> = discovered_hosts
            .iter()
            .flat_map(|h| h.ports.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let chunks = chunked(&union_ports, FSCAN_PORT_CHUNK);
        let mut fs_duration = 0u64;
        let mut fs_failed_chunks = 0usize;
        let mut fs_files: Vec<String> = Vec::new();
        let mut fs_cmds: Vec<String> = Vec::new();
        let mut console_plus: Vec<String> = Vec::new();

        for (idx, chunk) in chunks.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(PortScanError::Cancelled);
            }
            let json_rel = format!("raw/fscan_{}.json", idx + 1);
            let log_rel = format!("raw/fscan_{}.log", idx + 1);
            let json_path = task_dir.join(&json_rel);
            let mut args: Vec<String> = vec![
                "-hf".into(),
                hosts_file.to_string_lossy().to_string(),
                "-p".into(),
                ports_csv(chunk),
                "-nobr".into(),
                "-nopg".into(),
                "-nocolor".into(),
                "-np".into(),
                "-gt".into(),
                "600".into(),
                "-f".into(),
                "json".into(),
                "-o".into(),
                json_path.to_string_lossy().to_string(),
            ];
            if !fscan_poc {
                args.push("-nopoc".into());
            }
            let out = tools::run_tool(&fscan, &args, FSCAN_TIMEOUT, cancel.clone())
                .await
                .map_err(msg)?;
            log_command(&mut cmd_log, &out, "fscan 深度验证");
            fs_duration += out.duration_ms;
            if out.cancelled {
                return Err(PortScanError::Cancelled);
            }
            if fs_cmds.len() < 2 {
                fs_cmds.push(format!("$ {}", out.command_line));
            }
            write_text(&task_dir.join(&log_rel), &out.stdout)?;
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("[+]") && console_plus.len() < 60 {
                    console_plus.push(trimmed.to_string());
                }
            }
            if json_path.is_file() {
                let text = std::fs::read_to_string(&json_path).unwrap_or_default();
                let parsed = parse::parse_fscan_json(&text);
                fscan_services.extend(parsed.services);
                fscan_findings.extend(parsed.findings);
                fs_files.push(json_rel.clone());
            }
            if out.timed_out {
                fs_failed_chunks += 1;
                warnings.push(format!(
                    "fscan 第 {} 批端口在 {} 秒内未完成，已强制结束，深度验证结果可能不完整。",
                    idx + 1,
                    FSCAN_TIMEOUT.as_secs()
                ));
            } else if !out.success {
                fs_failed_chunks += 1;
                let err_text = snippet(if out.stderr.trim().is_empty() { &out.stdout } else { &out.stderr }, 400);
                warnings.push(format!(
                    "fscan 第 {} 批端口执行异常（退出码 {:?}）：{}",
                    idx + 1,
                    out.exit_code,
                    err_text
                ));
            }
        }
        let fs_status = if fs_failed_chunks == 0 {
            "ok"
        } else if fs_failed_chunks < chunks.len() {
            "warning"
        } else {
            "failed"
        };
        if fs_status != "ok" {
            warnings.push(
                "fscan 深度验证未全部完成，报告仅包含已返回的验证结果，不能据此判断目标不存在漏洞。".into(),
            );
        }
        stages.push(StageRecord {
            key: "fscan".into(),
            title: "插件与漏洞验证（fscan）".into(),
            tool: "fscan".into(),
            command: {
                let joined = fs_cmds.join("\n");
                if chunks.len() > 2 {
                    format!("{joined}\n…（共分 {} 批执行，详见 raw/commands.txt）", chunks.len())
                } else {
                    joined
                }
            },
            status: fs_status.into(),
            duration_ms: fs_duration,
            summary: format!(
                "禁用爆破（-nobr）、{}；返回服务识别 {} 条、验证发现 {} 条",
                if fscan_poc { "启用 POC 验证" } else { "POC 已禁用（-nopoc）" },
                fscan_services.len(),
                fscan_findings.len()
            ),
            output_file: if fs_files.is_empty() {
                "raw/fscan_*.log".into()
            } else if fs_files.len() == 1 {
                fs_files[0].clone()
            } else {
                format!("{} 等 {} 个文件", fs_files[0], fs_files.len())
            },
            output_excerpt: snippet(&console_plus.join("\n"), 2500),
        });
    }

    // ---- 合并主机、端口与知识库
    on_progress(PortScanProgress {
        stage: "report".into(),
        message: "正在汇总结果并生成详细报告…".into(),
    });
    let mut host_map: BTreeMap<String, HostResult> = BTreeMap::new();
    for h in &discovered_hosts {
        let ports = h
            .ports
            .iter()
            .map(|p| PortEntry {
                port: *p,
                protocol: "tcp".into(),
                state: "open".into(),
                service: String::new(),
                product: String::new(),
                version: String::new(),
                extra_info: String::new(),
                cpe: Vec::new(),
                scripts: Vec::new(),
                fscan: None,
                service_name: String::new(),
                description: String::new(),
                risk: RiskLevel::Low,
                risk_reason: String::new(),
                advice: String::new(),
                source: "rustscan".into(),
                notes: Vec::new(),
            })
            .collect();
        host_map.insert(
            h.host.clone(),
            HostResult {
                address: h.host.clone(),
                hostname: String::new(),
                os_guess: String::new(),
                ports,
            },
        );
    }

    // Nmap 结果合并（仅保留 open / open|filtered 端口）
    for (addr, nh) in &nmap_hosts {
        let host = host_map.entry(addr.clone()).or_insert_with(|| HostResult {
            address: addr.clone(),
            hostname: String::new(),
            os_guess: String::new(),
            ports: Vec::new(),
        });
        if !nh.hostname.is_empty() {
            host.hostname = nh.hostname.clone();
        }
        if !nh.os_guess.is_empty() {
            host.os_guess = nh.os_guess.clone();
        }
        for np in &nh.ports {
            if !matches!(np.state.as_str(), "open" | "open|filtered") {
                continue;
            }
            let entry = match host.ports.iter_mut().find(|p| p.port == np.port) {
                Some(e) => e,
                None => {
                    host.ports.push(PortEntry {
                        port: np.port,
                        protocol: if np.protocol.is_empty() { "tcp".into() } else { np.protocol.clone() },
                        state: np.state.clone(),
                        service: String::new(),
                        product: String::new(),
                        version: String::new(),
                        extra_info: String::new(),
                        cpe: Vec::new(),
                        scripts: Vec::new(),
                        fscan: None,
                        service_name: String::new(),
                        description: String::new(),
                        risk: RiskLevel::Low,
                        risk_reason: String::new(),
                        advice: String::new(),
                        source: "nmap".into(),
                        notes: Vec::new(),
                    });
                    host.ports.last_mut().expect("just pushed")
                }
            };
            if !np.service.is_empty() {
                entry.service = np.service.clone();
            }
            if !np.product.is_empty() {
                entry.product = np.product.clone();
            }
            if !np.version.is_empty() {
                entry.version = np.version.clone();
            }
            if !np.extra_info.is_empty() {
                entry.extra_info = np.extra_info.clone();
            }
            if !np.cpe.is_empty() {
                entry.cpe = np.cpe.clone();
            }
            if !np.scripts.is_empty() {
                entry.scripts = np
                    .scripts
                    .iter()
                    .map(|(id, output)| ScanScriptOutput {
                        id: id.clone(),
                        output: output.clone(),
                    })
                    .collect();
            }
            entry.state = np.state.clone();
            if !entry.source.contains("nmap") {
                entry.source = format!("{} + nmap", entry.source);
            }
        }
    }

    // fscan 服务结果合并
    for rec in &fscan_services {
        let Some(host) = host_map.get_mut(&rec.target) else {
            warnings.push(format!(
                "fscan 返回了未在端口发现阶段出现的主机 {} 的服务信息，未能关联到主机列表。",
                rec.target
            ));
            continue;
        };
        let entry = match host.ports.iter_mut().find(|p| p.port == rec.port) {
            Some(e) => e,
            None => {
                host.ports.push(PortEntry {
                    port: rec.port,
                    protocol: "tcp".into(),
                    state: "open".into(),
                    service: String::new(),
                    product: String::new(),
                    version: String::new(),
                    extra_info: String::new(),
                    cpe: Vec::new(),
                    scripts: Vec::new(),
                    fscan: None,
                    service_name: String::new(),
                    description: String::new(),
                    risk: RiskLevel::Low,
                    risk_reason: String::new(),
                    advice: String::new(),
                    source: "fscan".into(),
                    notes: Vec::new(),
                });
                host.ports.last_mut().expect("just pushed")
            }
        };
        if entry.service.is_empty() && !rec.service.is_empty() {
            entry.service = rec.service.clone();
        }
        entry.fscan = Some(FscanServiceInfo {
            service: rec.service.clone(),
            product: rec.product.clone(),
            os: rec.os.clone(),
            banner: rec.banner.clone(),
            plugin: rec.plugin.clone(),
        });
        if !entry.source.contains("fscan") {
            entry.source = format!("{} + fscan", entry.source);
        }
    }

    // 知识库补全与风险分级
    for host in host_map.values_mut() {
        host.ports.sort_by_key(|p| p.port);
        for p in host.ports.iter_mut() {
            let cls = knowledge::classify(p.port, &p.service, p.fscan.as_ref());
            p.service_name = cls.service_name;
            p.description = cls.description;
            p.risk = cls.risk;
            p.risk_reason = cls.risk_reason;
            p.advice = cls.advice;
            if req.depth == ScanDepth::Discover {
                p.notes.push(
                    "本次为端口发现模式，未执行服务识别，上述服务说明按端口号对照内置知识库给出，可能与实际监听进程不一致。"
                        .into(),
                );
            } else if p.service.is_empty() && p.product.is_empty() && p.fscan.is_none() {
                p.notes.push(
                    "Nmap 未返回该端口的服务指纹（可能被过滤、超时或非标准服务），风险说明基于端口号推断。"
                        .into(),
                );
            }
        }
    }

    // fscan 验证结果 → 结构化发现；并回写对应端口的风险等级
    let mut findings: Vec<ScanFinding> = Vec::new();
    for rec in &fscan_findings {
        let finding = ScanFinding {
            level: rec.level,
            source: "fscan".into(),
            kind: rec.kind.clone(),
            title: rec.title.clone(),
            target: rec.target.clone(),
            port: rec.port,
            detail: rec.detail.clone(),
            advice: "核对该条验证结果的 fscan 原始输出与插件说明，确认是否为真实漏洞或弱口令，按厂商公告升级修复并收敛暴露面；若确认是误报，请在复核记录中注明依据。".into(),
        };
        if let (Some(host), Some(port)) = (host_map.get_mut(&rec.target), rec.port) {
            if let Some(entry) = host.ports.iter_mut().find(|p| p.port == port) {
                if rec.level > entry.risk {
                    entry.risk = rec.level;
                }
                let suffix = format!("fscan 在该端口上报了验证结果「{}」（{}）。", rec.title, rec.level.zh());
                if !entry.risk_reason.contains(&suffix) {
                    entry.risk_reason = format!("{}；{}", entry.risk_reason, suffix);
                }
                entry.notes.push("该端口的风险等级已结合 fscan 验证结果上调，详见「风险发现与验证结果」。".into());
            }
        }
        findings.push(finding);
    }

    // 规则判定：高风险及以上端口单独列项，保证风险清单不依赖 fscan 是否运行
    for host in host_map.values() {
        for p in &host.ports {
            if p.risk >= RiskLevel::High {
                let product = if p.product.is_empty() {
                    String::new()
                } else if p.version.is_empty() {
                    format!("；产品：{}", p.product)
                } else {
                    format!("；产品：{} {}", p.product, p.version)
                };
                findings.push(ScanFinding {
                    level: p.risk,
                    source: "rule".into(),
                    kind: "exposed-service".into(),
                    title: format!("{} 暴露（{}/{}）", p.service_name, p.port, p.protocol),
                    target: host.address.clone(),
                    port: Some(p.port),
                    detail: format!("服务：{}；风险说明：{}{}", p.service_name, p.risk_reason, product),
                    advice: p.advice.clone(),
                });
            }
        }
    }
    findings.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.title.cmp(&b.title))
    });

    let hosts: Vec<HostResult> = host_map.into_values().collect();
    finish_scan(
        &req,
        ctx,
        started,
        started_instant,
        task_id,
        task_dir,
        target.display.clone(),
        port_spec_desc,
        custom_ports_norm,
        batch_size,
        timeout_ms,
        fscan_poc,
        tools,
        stages,
        hosts,
        findings,
        warnings,
        cmd_log,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_scan(
    req: &PortScanRequest,
    ctx: &ScanContext,
    started: chrono::DateTime<Local>,
    started_instant: std::time::Instant,
    task_id: String,
    task_dir: PathBuf,
    target_display: String,
    port_spec_desc: String,
    custom_ports_norm: String,
    batch_size: u32,
    timeout_ms: u64,
    fscan_poc: bool,
    tools: Vec<ToolStatus>,
    stages: Vec<StageRecord>,
    hosts: Vec<HostResult>,
    findings: Vec<ScanFinding>,
    warnings: Vec<String>,
    cmd_log: Vec<String>,
) -> Result<PortScanOutcome, PortScanError> {
    // 协议同意留痕（扫描入口已校验通过，这里读取用于写入报告）
    let agreement = tools::agreement_status(&ctx.config_path);
    let duration_ms = started_instant.elapsed().as_millis() as u64;
    let all_ports: Vec<&PortEntry> = hosts.iter().flat_map(|h| h.ports.iter()).collect();
    let open_port_count = all_ports.len();
    let service_count = all_ports
        .iter()
        .filter(|p| !p.service.is_empty() || !p.product.is_empty() || p.fscan.is_some())
        .count();
    let high_risk_count = all_ports.iter().filter(|p| p.risk >= RiskLevel::High).count();
    let overall_risk = all_ports
        .iter()
        .map(|p| p.risk)
        .chain(findings.iter().map(|f| f.level))
        .max()
        .unwrap_or(RiskLevel::Info);

    let mut counts = [0usize; 5];
    for p in &all_ports {
        let idx = match p.risk {
            RiskLevel::Info => 0,
            RiskLevel::Low => 1,
            RiskLevel::Medium => 2,
            RiskLevel::High => 3,
            RiskLevel::Critical => 4,
        };
        counts[idx] += 1;
    }

    let headline = if open_port_count == 0 {
        "未发现开放端口".to_string()
    } else {
        match overall_risk {
            RiskLevel::Critical => format!("检测到严重风险，{} 个严重风险端口需立即核实处置", counts[4]),
            RiskLevel::High => format!(
                "发现 {} 个高风险及以上端口与 {} 条风险发现，建议优先处置",
                high_risk_count,
                findings.len()
            ),
            RiskLevel::Medium => format!(
                "发现 {} 台主机 {} 个开放端口，其中 {} 个中风险端口需关注",
                hosts.len(),
                open_port_count,
                counts[2]
            ),
            _ => format!(
                "发现 {} 台主机 {} 个开放端口，整体风险较低",
                hosts.len(),
                open_port_count
            ),
        }
    };

    let mut bullets: Vec<String> = Vec::new();
    bullets.push(format!(
        "扫描目标 {}，端口范围「{}」，扫描深度「{}」，耗时 {:.1} 秒。",
        target_display,
        port_spec_desc,
        req.depth.zh(),
        duration_ms as f64 / 1000.0
    ));
    if open_port_count == 0 {
        bullets.push(
            "未能发现开放端口：可能是目标未监听所扫端口、防火墙或安全设备拦截了探测流量，也可能是目标不可达，建议核对目标地址与端口范围后复测。"
                .into(),
        );
    } else {
        bullets.push(format!(
            "共发现 {} 台有开放端口的主机、{} 个开放端口，识别出 {} 个带服务指纹的端口。",
            hosts.len(),
            open_port_count,
            service_count
        ));
        bullets.push(format!(
            "开放端口风险分布：严重 {}、高 {}、中 {}、低 {}、信息 {}，高风险及以上共 {} 个。",
            counts[4], counts[3], counts[2], counts[1], counts[0], high_risk_count
        ));
        let fscan_count = findings.iter().filter(|f| f.source == "fscan").count();
        if findings.is_empty() {
            bullets.push("本次未生成结构化风险发现条目，仍建议结合端口清单与业务用途逐项核对。".into());
        } else {
            bullets.push(format!(
                "共生成 {} 条风险发现，其中 fscan 验证 {} 条、规则判定 {} 条。",
                findings.len(),
                fscan_count,
                findings.len() - fscan_count
            ));
        }
        let mut top: Vec<(&HostResult, &PortEntry)> = hosts
            .iter()
            .flat_map(|h| h.ports.iter().filter(|p| p.risk >= RiskLevel::High).map(move |p| (h, p)))
            .collect();
        if !top.is_empty() {
            top.sort_by(|a, b| {
                b.1.risk
                    .cmp(&a.1.risk)
                    .then_with(|| a.0.address.cmp(&b.0.address))
                    .then_with(|| a.1.port.cmp(&b.1.port))
            });
            let items: Vec<String> = top
                .iter()
                .take(4)
                .map(|(h, p)| format!("{} {}:{}（{}）", h.address, p.port, p.protocol, p.service_name))
                .collect();
            bullets.push(format!("需优先关注的端口：{}。", items.join("、")));
        }
        if req.depth == ScanDepth::Discover {
            bullets.push("当前仅执行端口发现，未进行服务识别与漏洞验证，服务说明与风险等级按端口号推断，建议对关键主机追加「服务识别」或「深度验证」。".into());
        } else if req.depth == ScanDepth::Deep {
            bullets.push(if fscan_poc {
                "深度验证已启用 fscan 服务插件与 POC 探测（已禁用爆破），验证结果属于主动探测，处置前请人工复核。".into()
            } else {
                "深度验证已禁用 fscan POC（-nopoc），仅执行服务插件识别，未进行漏洞利用验证。".into()
            });
        }
    }

    let summary = PortScanSummary {
        headline,
        host_count: hosts.len(),
        open_port_count,
        service_count,
        high_risk_count,
        finding_count: findings.len(),
        overall_risk,
        bullets,
    };

    let report = PortScanReport {
        task_id: task_id.clone(),
        target: req.target.trim().to_string(),
        started_at: started.format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms,
        params: PortScanParams {
            target: req.target.trim().to_string(),
            target_display,
            depth: req.depth,
            port_scope: req.port_scope,
            custom_ports: custom_ports_norm,
            port_spec_desc,
            batch_size,
            timeout_ms,
            fscan_poc,
            authorized: req.authorized,
            agreement_version: agreement.accepted_version.clone(),
            agreement_accepted_at: agreement.accepted_at.clone(),
        },
        tools,
        stages,
        hosts,
        findings,
        summary,
        warnings,
    };

    // ---- 落盘：report.md / report.json / raw/commands.txt
    let report_path = task_dir.join("report.md");
    let report_json_path = task_dir.join("report.json");
    let markdown = report::render_markdown(&report);
    write_text(&report_path, &markdown)?;
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| msg(format!("序列化扫描报告失败：{e}")))?;
    write_text(&report_json_path, &json)?;
    write_text(
        &task_dir.join("raw").join("commands.txt"),
        &cmd_log.join("\n\n"),
    )?;

    Ok(PortScanOutcome {
        report,
        report_path: report_path.to_string_lossy().to_string(),
        report_dir: task_dir.to_string_lossy().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_ports_truncates_long_lists() {
        let ports: Vec<u16> = (1..=20).collect();
        let s = compact_ports(&ports);
        assert!(s.contains("共 20 个"));
        assert!(s.starts_with("1,2,3"));
    }

    #[test]
    fn chunks_cover_all_items() {
        let items: Vec<u16> = (1..=10).collect();
        let parts = chunked(&items, 4);
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2], vec![9, 10]);
    }

    /// 授权协议门禁：未同意或版本不一致时，任何深度都必须在调用外部工具前被拒绝。
    #[tokio::test]
    async fn scan_rejects_without_accepted_agreement() {
        let base = std::env::temp_dir().join(format!("qqhu-portscan-agree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ctx = ScanContext {
            report_base: base.join("reports"),
            config_path: base.join("config").join("portscan.json"),
            hostname: "unit".into(),
            os_summary: "unit".into(),
        };
        let cancel = Arc::new(AtomicBool::new(false));

        // 1) 版本正确但本机没有同意记录 → 拒绝
        let mut req = PortScanRequest {
            target: "127.0.0.1".into(),
            depth: ScanDepth::Discover,
            agreement_version: PORTSCAN_AGREEMENT_VERSION.into(),
            ..Default::default()
        };
        let err = scan(req.clone(), &ctx, cancel.clone(), |_| {}).await.unwrap_err().to_string();
        assert!(err.contains("尚未同意《端口扫描用户授权协议》"), "未同意应被拒绝：{err}");
        assert!(!ctx.report_base.exists(), "被拒绝时不得创建任务目录");

        // 2) 已同意但请求携带旧版本 → 拒绝
        accept_agreement(&ctx.config_path, PORTSCAN_AGREEMENT_VERSION, "unit-host", "unit-user").unwrap();
        req.agreement_version = "0.9".into();
        let err = scan(req.clone(), &ctx, cancel.clone(), |_| {}).await.unwrap_err().to_string();
        assert!(err.contains("授权协议版本与当前版本不一致"), "版本不一致应被拒绝：{err}");
        assert!(!ctx.report_base.exists());

        // 3) 已同意且版本一致 → 协议门禁通过，继续命中深度验证的授权确认检查（不实际联网扫描）
        req.agreement_version = PORTSCAN_AGREEMENT_VERSION.into();
        req.depth = ScanDepth::Deep;
        req.authorized = false;
        let err = scan(req, &ctx, cancel, |_| {}).await.unwrap_err().to_string();
        assert!(err.contains("深度验证"), "协议门禁应已通过并进入深度授权校验：{err}");
        assert!(err.contains("必须确认已同意"), "深度授权校验应引用授权协议：{err}");
        assert!(!ctx.report_base.exists(), "被拒绝时不得创建任务目录");
    }

    /// 真实工具回环验证：需要本机已安装 RustScan / Nmap / fscan，默认忽略，
    /// 手动执行：`cargo test -p qqhu-portscan -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn real_tools_loopback_scan() {
        let base = std::env::temp_dir().join(format!("qqhu-portscan-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ctx = ScanContext {
            report_base: base.join("reports"),
            config_path: base.join("config").join("portscan.json"),
            hostname: "e2e".into(),
            os_summary: "e2e".into(),
        };
        accept_agreement(&ctx.config_path, PORTSCAN_AGREEMENT_VERSION, "e2e-host", "e2e-user").unwrap();
        let req = PortScanRequest {
            target: "127.0.0.1".into(),
            depth: ScanDepth::Deep,
            port_scope: PortScopeKind::Custom,
            custom_ports: "445,135".into(),
            batch_size: 600,
            timeout_ms: 800,
            fscan_poc: false,
            authorized: true,
            agreement_version: PORTSCAN_AGREEMENT_VERSION.into(),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = scan(req, &ctx, cancel, |p| eprintln!("[{}] {}", p.stage, p.message))
            .await
            .expect("真实工具回环扫描应成功");
        let md = std::fs::read_to_string(&outcome.report_path).unwrap();
        assert!(md.contains("# 端口扫描报告"), "报告应写入磁盘");
        assert!(md.contains("445"));
        assert!(md.contains("已同意《端口扫描用户授权协议》"), "报告应载明授权协议同意留痕");
        assert_eq!(outcome.report.params.agreement_version, PORTSCAN_AGREEMENT_VERSION);
        assert!(!outcome.report.params.agreement_accepted_at.is_empty());
        assert!(outcome.report.stages.iter().any(|s| s.key == "rustscan" && s.status == "ok"));
        assert!(outcome.report.stages.iter().any(|s| s.key == "nmap" && s.status == "ok"));
        assert!(outcome.report.stages.iter().any(|s| s.key == "fscan"));
        assert!(outcome.report.summary.open_port_count >= 1, "回环 445/135 应发现开放端口");
        let port445 = outcome
            .report
            .hosts
            .iter()
            .flat_map(|h| h.ports.iter())
            .find(|p| p.port == 445)
            .expect("应包含 445 端口");
        assert!(!port445.service_name.is_empty());
        assert!(outcome.report_path.ends_with("report.md"));
        eprintln!("报告路径：{}", outcome.report_path);
        eprintln!("{}", md.chars().take(600).collect::<String>());
    }

    /// 无开放端口分支：验证发现为空时仍生成报告，且 nmap/fscan 阶段标记为跳过。
    #[tokio::test]
    #[ignore]
    async fn real_tools_no_open_ports() {
        let base = std::env::temp_dir().join(format!("qqhu-portscan-e2e-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ctx = ScanContext {
            report_base: base.join("reports"),
            config_path: base.join("config").join("portscan.json"),
            hostname: "e2e".into(),
            os_summary: "e2e".into(),
        };
        accept_agreement(&ctx.config_path, PORTSCAN_AGREEMENT_VERSION, "e2e-host", "e2e-user").unwrap();
        let req = PortScanRequest {
            target: "127.0.0.1".into(),
            depth: ScanDepth::Discover,
            port_scope: PortScopeKind::Custom,
            custom_ports: "1".into(),
            batch_size: 600,
            timeout_ms: 800,
            fscan_poc: false,
            authorized: false,
            agreement_version: PORTSCAN_AGREEMENT_VERSION.into(),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = scan(req, &ctx, cancel, |_| {}).await.expect("无端口扫描也应生成报告");
        assert_eq!(outcome.report.summary.open_port_count, 0);
        assert!(outcome.report.summary.headline.contains("未发现开放端口"));
        let nmap = outcome.report.stages.iter().find(|s| s.key == "nmap").unwrap();
        assert_eq!(nmap.status, "skipped");
        let md = std::fs::read_to_string(&outcome.report_path).unwrap();
        assert!(md.contains("本次扫描未发现任何开放端口"));
    }
}
