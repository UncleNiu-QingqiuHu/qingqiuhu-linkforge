//! 详细 Markdown 报告渲染：结论摘要 → 方法与判定说明 → 主机端口详情 → 风险发现 → 加固建议 → 附录。

use qqhu_core::{
    HostResult, PortEntry, PortScanParams, PortScanReport, RiskLevel, ScanFinding, ScanMode,
    StageRecord, ToolStatus,
};
use std::collections::BTreeSet;
use std::fmt::Write as _;

fn esc(s: &str) -> String {
    s.replace('|', "\\|")
        .replace('\r', "")
        .replace('\n', " ")
        .trim()
        .to_string()
}

fn code_block(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let fence = if trimmed.contains("```") { "~~~~" } else { "```" };
    format!("{fence}\n{trimmed}\n{fence}")
}

fn status_zh(status: &str) -> &'static str {
    match status {
        "ok" => "成功",
        "skipped" => "已跳过",
        "warning" => "有告警",
        "failed" => "失败",
        _ => "未知",
    }
}

fn product_line(p: &PortEntry) -> String {
    let mut parts = Vec::new();
    if !p.service.is_empty() {
        parts.push(p.service.clone());
    }
    if !p.product.is_empty() {
        parts.push(p.product.clone());
    }
    if !p.version.is_empty() {
        parts.push(format!("v{}", p.version));
    }
    if parts.is_empty() {
        "—".into()
    } else {
        parts.join(" / ")
    }
}

fn risk_counts(ports: &[&PortEntry]) -> [usize; 5] {
    let mut counts = [0usize; 5];
    for p in ports {
        let idx = match p.risk {
            RiskLevel::Info => 0,
            RiskLevel::Low => 1,
            RiskLevel::Medium => 2,
            RiskLevel::High => 3,
            RiskLevel::Critical => 4,
        };
        counts[idx] += 1;
    }
    counts
}

pub fn render_markdown(report: &PortScanReport) -> String {
    let mut out = String::new();
    let params = &report.params;
    let summary = &report.summary;
    let is_custom = params.mode == ScanMode::Custom;

    let _ = writeln!(out, "# 端口扫描报告\n");
    let _ = writeln!(
        out,
        "> 本报告由青丘湖Linkforge 端口扫描模块生成，基于 RustScan、Nmap 与 fscan 的实际执行输出汇总服务信息、风险分级与加固建议；所有结论均可对照同目录 `raw/` 下的原始输出复核。\n"
    );

    // ---- 基本信息表
    let _ = writeln!(out, "| 项目 | 内容 |");
    let _ = writeln!(out, "| --- | --- |");
    if is_custom {
        let tools_line: Vec<String> = params
            .custom_commands
            .iter()
            .map(|c| custom_tool_name(&c.tool).to_string())
            .collect();
        let _ = writeln!(out, "| 扫描模式 | 进阶模式（自定义命令） |");
        let _ = writeln!(
            out,
            "| 执行工具 | {}（按固定顺序执行） |",
            if tools_line.is_empty() { "—".to_string() } else { esc(&tools_line.join("、")) }
        );
        let _ = writeln!(out, "| 任务编号 | `{}` |", esc(&report.task_id));
        let _ = writeln!(
            out,
            "| 扫描时间 | {}（耗时 {:.1} s） |",
            esc(&report.started_at),
            report.duration_ms as f64 / 1000.0
        );
        let _ = writeln!(
            out,
            "| 单工具超时 | {} 秒 |",
            params.custom_timeout_secs
        );
    } else {
        let _ = writeln!(out, "| 扫描目标 | `{}`（{}） |", esc(&params.target), esc(&params.target_display));
        let _ = writeln!(out, "| 任务编号 | `{}` |", esc(&report.task_id));
        let _ = writeln!(
            out,
            "| 扫描时间 | {}（耗时 {:.1} s） |",
            esc(&report.started_at),
            report.duration_ms as f64 / 1000.0
        );
        let _ = writeln!(out, "| 扫描深度 | {} |", params.depth.zh());
        let _ = writeln!(out, "| 端口范围 | {} |", esc(&params.port_spec_desc));
    }
    let _ = writeln!(
        out,
        "| 整体风险 | **{}** |",
        summary.overall_risk.zh()
    );
    let _ = writeln!(
        out,
        "| 授权协议 | {} |",
        agreement_line(params)
    );
    let _ = writeln!(out);

    // ---- 一、结论摘要
    let _ = writeln!(out, "## 一、结论摘要\n");
    let _ = writeln!(out, "**{}**\n", esc(&summary.headline));
    if !summary.bullets.is_empty() {
        let _ = writeln!(out, "### 结论要点\n");
        for b in &summary.bullets {
            let _ = writeln!(out, "- {}", esc(b));
        }
        let _ = writeln!(out);
    }

    let all_ports: Vec<&PortEntry> = report.hosts.iter().flat_map(|h| h.ports.iter()).collect();
    let counts = risk_counts(&all_ports);
    let _ = writeln!(out, "### 风险分布（按开放端口统计）\n");
    let _ = writeln!(out, "| 风险等级 | 端口数 | 含义 |");
    let _ = writeln!(out, "| --- | ---: | --- |");
    for level in [
        RiskLevel::Critical,
        RiskLevel::High,
        RiskLevel::Medium,
        RiskLevel::Low,
        RiskLevel::Info,
    ] {
        let idx = match level {
            RiskLevel::Info => 0,
            RiskLevel::Low => 1,
            RiskLevel::Medium => 2,
            RiskLevel::High => 3,
            RiskLevel::Critical => 4,
        };
        let _ = writeln!(
            out,
            "| **{}** | {} | {} |",
            level.zh(),
            counts[idx],
            esc(level.definition())
        );
    }
    let _ = writeln!(out);

    if is_custom {
        let _ = writeln!(out, "## 二、自定义命令与执行记录\n");
        let _ = writeln!(out, "### 2.1 用户填写的命令\n");
        if params.custom_commands.is_empty() {
            let _ = writeln!(out, "本次报告未记录自定义命令。\n");
        } else {
            let _ = writeln!(out, "| 工具 | 用户填写命令 |");
            let _ = writeln!(out, "| --- | --- |");
            for c in &params.custom_commands {
                let _ = writeln!(out, "| {} | `{}` |", custom_tool_name(&c.tool), esc(&c.command));
            }
            let _ = writeln!(out);
        }
        let _ = writeln!(
            out,
            "> 进阶模式下命令由用户填写，应用仅把命令作为参数传给对应的外部工具可执行文件，不经过 shell（管道、重定向与 `&&` 不会被解释）；为保证报告可解析，RustScan 缺少输出开关时自动补充 `-g --no-banner`，Nmap 自动追加 `-oX <任务目录>/raw/custom_nmap.xml`，fscan 自动追加 `-f json -o <任务目录>/raw/custom_fscan.json`，同名输出参数以最后出现的为准，实际执行命令以下方记录与 `raw/commands.txt` 为准；单工具超时为 {} 秒。\n",
            params.custom_timeout_secs
        );

        let _ = writeln!(out, "### 2.2 各工具执行记录\n");
        if report.stages.is_empty() {
            let _ = writeln!(out, "本次自定义扫描没有阶段记录。\n");
        } else {
            for (i, stage) in report.stages.iter().enumerate() {
                let _ = writeln!(out, "#### 阶段 {}：{}\n", i + 1, stage.title);
                let _ = writeln!(
                    out,
                    "- 工具：`{}` ｜ 状态：{} ｜ 耗时：{:.1} s",
                    if stage.tool.is_empty() { "—" } else { &stage.tool },
                    status_zh(&stage.status),
                    stage.duration_ms as f64 / 1000.0
                );
                if !stage.summary.is_empty() {
                    let _ = writeln!(out, "- 结果：{}", esc(&stage.summary));
                }
                if !stage.command.is_empty() {
                    let _ = writeln!(out, "- 实际执行命令：\n");
                    let _ = writeln!(out, "{}", code_block(&stage.command));
                }
                if !stage.output_file.is_empty() {
                    let _ = writeln!(out, "- 原始输出：`{}`", stage.output_file);
                }
                if !stage.output_excerpt.trim().is_empty() {
                    let _ = writeln!(out, "- 关键输出：\n");
                    let _ = writeln!(out, "{}", code_block(&stage.output_excerpt));
                }
                let _ = writeln!(out);
            }
        }

        let _ = writeln!(out, "### 2.3 结果解析与风险判定说明\n");
        let _ = writeln!(
            out,
            "- **RustScan**：从标准输出解析 `主机 -> [端口]` 记录得到开放端口；若命令未输出可解析的格式，原始输出仍保留在 `raw/` 下，但不会进入主机与端口表。"
        );
        let _ = writeln!(
            out,
            "- **Nmap**：解析应用追加生成的 `raw/custom_nmap.xml` 中的主机、开放端口、服务指纹、CPE 与脚本输出；未生成 XML 或 XML 无有效结果时，不影响日志留痕但不进入主机与端口表。"
        );
        let _ = writeln!(
            out,
            "- **fscan**：解析应用追加生成的 `raw/custom_fscan.json` 中的服务识别与验证发现；验证发现作为独立风险项写入报告并回写对应端口的风险等级。"
        );
        let _ = writeln!(
            out,
            "- **端口知识库与风险规则**：进入主机与端口表的端口会对照内置常见服务库补充中文用途说明、风险分析与加固建议，并按端口风险等级生成规则发现；进阶模式的命令参数由用户自行决定，未解析到的输出与未覆盖的目标不在本报告结论范围内。\n"
        );

        let _ = writeln!(out, "### 2.4 风险等级定义\n");
        for level in [
            RiskLevel::Critical,
            RiskLevel::High,
            RiskLevel::Medium,
            RiskLevel::Low,
            RiskLevel::Info,
        ] {
            let _ = writeln!(out, "- {}", level.definition());
        }
        let _ = writeln!(out);

        let _ = writeln!(out, "### 2.5 如何理解本报告\n");
        let _ = writeln!(
            out,
            "- 进阶模式仅如实记录用户填写的命令、应用实际执行的完整命令行、退出状态与原始输出，不对命令本身的合理性与覆盖范围做校验，端口清单与风险结论仅代表可解析输出反映的部分。"
        );
        let _ = writeln!(
            out,
            "- 命令必须是单行且不含控制字符；管道、重定向、`&&` 等 shell 语法不会被解释，如需保存输出请依赖应用自动生成的 `raw/` 文件。"
        );
        let _ = writeln!(
            out,
            "- fscan 的验证结果由工具插件给出，处置前应人工复核；未返回结果不代表目标安全，建议结合主机侧信息与授权范围判断。\n"
        );
    } else {
    // ---- 二、方法与判定说明
    let _ = writeln!(out, "## 二、扫描方法与判定说明\n");
    let _ = writeln!(out, "### 2.1 扫描深度与工具链\n");
    let _ = writeln!(out, "{}\n", params.depth.description());

    let _ = writeln!(out, "### 2.2 各阶段执行记录\n");
    if report.stages.is_empty() {
        let _ = writeln!(out, "本次扫描没有执行阶段记录。\n");
    } else {
        for (i, stage) in report.stages.iter().enumerate() {
            let _ = writeln!(out, "#### 阶段 {}：{}\n", i + 1, stage.title);
            let _ = writeln!(
                out,
                "- 工具：`{}` ｜ 状态：{} ｜ 耗时：{:.1} s",
                if stage.tool.is_empty() { "—" } else { &stage.tool },
                status_zh(&stage.status),
                stage.duration_ms as f64 / 1000.0
            );
            if !stage.summary.is_empty() {
                let _ = writeln!(out, "- 结果：{}", esc(&stage.summary));
            }
            if !stage.command.is_empty() {
                let _ = writeln!(out, "- 执行命令：\n");
                let _ = writeln!(out, "{}", code_block(&stage.command));
            }
            if !stage.output_file.is_empty() {
                let _ = writeln!(out, "- 原始输出：`{}`", stage.output_file);
            }
            if !stage.output_excerpt.trim().is_empty() {
                let _ = writeln!(out, "- 关键输出：\n");
                let _ = writeln!(out, "{}", code_block(&stage.output_excerpt));
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "### 2.3 工具作用与结果边界\n");
    let _ = writeln!(
        out,
        "- **RustScan（端口发现）**：通过高并发 TCP 连接探测目标端口是否开放，只回答「端口是否可达」，不做服务识别，也不判断服务是否存在漏洞；批量大小与超时参数会直接影响速度与漏报率，高延迟或限速链路上建议适当增大超时。"
    );
    let _ = writeln!(
        out,
        "- **Nmap（服务识别）**：使用 `-Pn -sV -sC` 跳过主机存活发现、识别端口上运行的服务与版本，并运行默认类别的安全脚本；版本信息来自服务指纹匹配，可能被伪装、代理或非标准端口影响，`-sC` 输出属于信息收集与配置检查，不等同于漏洞验证，少数脚本仍可能触发目标日志或轻微负载。"
    );
    let _ = writeln!(
        out,
        "- **fscan（深度验证）**：在已发现端口上运行服务插件与漏洞 POC 验证，命令固定附加 `-nobr` 关闭弱口令爆破、`-np` 关闭 ping 探测、`-nocolor -nopg` 关闭颜色与进度条；POC 验证属于主动探测，可能留下访问日志或对脆弱服务产生副作用，因此仅在用户阅读并同意《端口扫描用户授权协议》后允许执行。"
    );
    let _ = writeln!(
        out,
        "- **端口知识库与风险规则**：每个开放端口会对照内置常见服务库补充中文用途说明、常见风险与加固建议，并按服务性质给出通用风险等级；未命中知识库的端口按服务名特征做保守判断，最终风险仍应结合业务用途与资产重要性核实。\n"
    );

    let _ = writeln!(out, "### 2.4 风险等级定义\n");
    for level in [
        RiskLevel::Critical,
        RiskLevel::High,
        RiskLevel::Medium,
        RiskLevel::Low,
        RiskLevel::Info,
    ] {
        let _ = writeln!(out, "- {}", level.definition());
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### 2.5 如何理解本报告\n");
    let _ = writeln!(
        out,
        "- 开放端口只代表网络可达，不等于存在漏洞；风险等级是对暴露面与常见攻击面的综合判断，必须结合端口承载的真实业务、访问控制与版本补丁情况确认。"
    );
    let _ = writeln!(
        out,
        "- 「端口发现」深度未做服务识别，服务名称与风险说明按端口号对照知识库给出，可能与实际监听进程不一致；需要准确结论时请使用「服务识别」或「深度验证」。"
    );
    let _ = writeln!(
        out,
        "- 目标防火墙、IPS、限速策略或临时网络抖动都可能导致端口漏报或服务识别失败；对关键资产建议在不同时间窗口复测，并结合主机侧 `netstat` / `ss` 与资产台账交叉验证。"
    );
    let _ = writeln!(
        out,
        "- fscan 的验证结果由工具插件给出，报告保留其原始字段与证据摘要；在处置前应人工复核，避免将误报当作真实漏洞，也不要把未返回结果理解为绝对安全。\n"
    );

    }

    // ---- 三、主机与端口详情
    let _ = writeln!(out, "## 三、主机与端口详情\n");
    if report.hosts.is_empty() {
        if is_custom {
            let _ = writeln!(
                out,
                "本次自定义命令的输出中未解析到开放端口。可能原因包括：命令参数未包含目标或端口、输出格式无法解析、命令执行失败，或目标确实未开放所测端口；请结合各阶段原始输出与命令本身复核。\n"
            );
        } else {
            let _ = writeln!(
                out,
                "本次扫描未发现任何开放端口。可能原因包括：目标端口范围确实未开放监听、目标主机不可达或禁用了探测响应、防火墙/安全设备拦截了探测流量，或所选端口范围未覆盖实际服务端口；建议核对目标地址与端口范围后扩大范围复测。\n"
            );
        }
    } else {
        for (hi, host) in report.hosts.iter().enumerate() {
            render_host(&mut out, hi + 1, host);
        }
    }

    // ---- 四、风险发现
    let _ = writeln!(out, "## 四、风险发现与验证结果\n");
    if report.findings.is_empty() {
        if is_custom {
            let _ = writeln!(
                out,
                "本次自定义命令未产生结构化风险发现条目：可解析输出中未命中需要单独列出的高风险暴露，且 fscan 未返回验证结果或未执行。这并不表示目标绝对安全，仍需结合端口清单与原始输出人工核查。\n"
            );
        } else {
            let _ = writeln!(
                out,
                "本次扫描未产生结构化风险发现条目：规则未命中需要单独列出的高风险暴露，且未执行 fscan 或 fscan 未返回验证结果。这并不表示目标绝对安全，仍需结合端口清单中的中低风险项与业务实际用途核查。\n"
            );
        }
    } else {
        let _ = writeln!(out, "| # | 等级 | 来源 | 目标 | 端口 | 标题 |");
        let _ = writeln!(out, "| ---: | --- | --- | --- | --- | --- |");
        for (i, f) in report.findings.iter().enumerate() {
            let _ = writeln!(
                out,
                "| {} | {} | {} | `{}` | {} | {} |",
                i + 1,
                f.level.zh(),
                source_zh(&f.source),
                esc(&f.target),
                f.port.map(|p| p.to_string()).unwrap_or_else(|| "—".into()),
                esc(&f.title)
            );
        }
        let _ = writeln!(out);
        for (i, f) in report.findings.iter().enumerate() {
            render_finding(&mut out, i + 1, f);
        }
    }

    // ---- 五、加固建议汇总
    let _ = writeln!(out, "## 五、加固建议汇总\n");
    let mut advices: BTreeSet<String> = BTreeSet::new();
    for f in &report.findings {
        if !f.advice.trim().is_empty() {
            advices.insert(f.advice.trim().to_string());
        }
    }
    for p in &all_ports {
        if p.risk >= RiskLevel::Medium && !p.advice.trim().is_empty() {
            advices.insert(p.advice.trim().to_string());
        }
    }
    if advices.is_empty() {
        let _ = writeln!(out, "- 当前没有需要单独列出的加固项；保持最小暴露面原则，定期复扫并跟踪资产变更即可。");
    } else {
        for a in &advices {
            let _ = writeln!(out, "- {a}");
        }
    }
    let _ = writeln!(
        out,
        "- 通用建议：以最小暴露面为原则关闭非必要端口与服务，管理类端口仅对受控管理网段开放，建立定期端口基线扫描与变更对比机制，对高风险端口形成整改台账并复测验证。\n"
    );

    // ---- 六、附录
    let _ = writeln!(out, "## 六、附录\n");
    let _ = writeln!(out, "### 6.1 工具清单\n");
    let _ = writeln!(out, "| 工具 | 版本 | 路径 | 状态 | 用途 |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for t in &report.tools {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            esc(&t.name),
            esc(if t.version.is_empty() { "—" } else { &t.version }),
            esc(if t.path.is_empty() { "—" } else { &t.path }),
            if t.available { "可用" } else { "未找到" },
            esc(&t.required_for)
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### 6.2 扫描参数\n");
    if is_custom {
        let _ = writeln!(out, "- 扫描模式：进阶模式（自定义命令）");
        if params.custom_commands.is_empty() {
            let _ = writeln!(out, "- 用户填写的命令：无记录");
        } else {
            let _ = writeln!(out, "- 用户填写的命令：");
            for c in &params.custom_commands {
                let _ = writeln!(out, "  - {}：`{}`", custom_tool_name(&c.tool), esc(&c.command));
            }
        }
        let _ = writeln!(out, "- 单工具超时：{} 秒", params.custom_timeout_secs);
        let _ = writeln!(out, "- 授权协议：{}", agreement_line(params));
    } else {
        let _ = writeln!(out, "- 目标：`{}`", esc(&params.target));
        let _ = writeln!(out, "- 范围：{}", esc(&params.target_display));
        let _ = writeln!(out, "- 深度：{}", params.depth.zh());
        let _ = writeln!(out, "- 端口范围：{}", esc(&params.port_spec_desc));
        if !params.custom_ports.is_empty() {
            let _ = writeln!(out, "- 自定义端口输入：`{}`", esc(&params.custom_ports));
        }
        let _ = writeln!(out, "- RustScan 批量：{} ｜ 单端口超时：{} ms", params.batch_size, params.timeout_ms);
        let _ = writeln!(
            out,
            "- fscan POC 验证：{} ｜ 授权协议：{}",
            if params.fscan_poc { "启用" } else { "禁用（-nopoc）" },
            agreement_line(params)
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### 6.3 原始输出文件\n");
    let mut any_file = false;
    for s in &report.stages {
        if !s.output_file.is_empty() {
            any_file = true;
            let _ = writeln!(out, "- {}：`{}`", s.title, s.output_file);
        }
    }
    if !any_file {
        let _ = writeln!(out, "- 无");
    }
    let _ = writeln!(out);

    if !report.warnings.is_empty() {
        let _ = writeln!(out, "### 6.4 告警与限制说明\n");
        for w in &report.warnings {
            let _ = writeln!(out, "- {w}");
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "### 6.5 声明\n");
    let _ = writeln!(
        out,
        "本报告仅用于已获授权的资产梳理与安全评估，扫描行为可能被目标的安全设备记录或触发告警；报告内容由工具输出与自动规则生成，不构成对目标安全性的完整结论，处置前请结合人工复核与变更流程执行。"
    );
    out
}

fn custom_tool_name(key: &str) -> &str {
    match key.trim().to_ascii_lowercase().as_str() {
        "rustscan" => "RustScan",
        "nmap" => "Nmap",
        "fscan" => "fscan",
        _ => key,
    }
}

/// 授权协议留痕说明：版本与同意时间写入报告，便于审计追溯。
fn agreement_line(params: &PortScanParams) -> String {
    if params.agreement_version.is_empty() {
        "未记录（历史版本报告）".to_string()
    } else if params.agreement_accepted_at.is_empty() {
        format!("已同意《端口扫描用户授权协议》v{}", params.agreement_version)
    } else {
        format!(
            "已同意《端口扫描用户授权协议》v{}（同意时间 {}）",
            params.agreement_version, params.agreement_accepted_at
        )
    }
}

fn render_host(out: &mut String, index: usize, host: &HostResult) {
    let _ = writeln!(out, "### 3.{index} 主机 `{}`\n", host.address);
    let mut meta: Vec<String> = Vec::new();
    if !host.hostname.is_empty() {
        meta.push(format!("主机名：{}", host.hostname));
    }
    if !host.os_guess.is_empty() {
        meta.push(format!("系统猜测：{}", host.os_guess));
    }
    meta.push(format!("开放端口：{} 个", host.ports.len()));
    let _ = writeln!(out, "{}\n", meta.join(" ｜ "));

    let _ = writeln!(out, "| 端口 | 协议 | 状态 | 服务 | 产品 / 版本 | 风险 | 说明 |");
    let _ = writeln!(out, "| ---: | --- | --- | --- | --- | --- | --- |");
    for p in &host.ports {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | **{}** | {} |",
            p.port,
            esc(&p.protocol),
            esc(&p.state),
            esc(if p.service_name.is_empty() { &p.service } else { &p.service_name }),
            esc(&product_line(p)),
            p.risk.zh(),
            esc(&short_reason(p))
        );
    }
    let _ = writeln!(out);

    for p in &host.ports {
        render_port(out, p);
    }
}

fn short_reason(p: &PortEntry) -> String {
    let mut parts = Vec::new();
    if !p.service.is_empty() {
        parts.push(p.service.clone());
    }
    if !p.product.is_empty() {
        let mut prod = p.product.clone();
        if !p.version.is_empty() {
            prod.push(' ');
            prod.push_str(&p.version);
        }
        parts.push(prod);
    }
    if parts.is_empty() {
        p.risk_reason.clone()
    } else {
        format!("{}（{}）", p.risk_reason, parts.join(" "))
    }
}

fn render_port(out: &mut String, p: &PortEntry) {
    let _ = writeln!(out, "#### 端口 {}/{} · {}\n", p.port, p.protocol, p.service_name);
    let mut ident: Vec<String> = Vec::new();
    if !p.service.is_empty() {
        ident.push(format!("服务标识 `{}`", p.service));
    }
    if !p.product.is_empty() {
        let mut prod = p.product.clone();
        if !p.version.is_empty() {
            prod.push(' ');
            prod.push_str(&p.version);
        }
        ident.push(format!("产品/版本 `{}`", prod));
    }
    if !p.extra_info.is_empty() {
        ident.push(format!("补充信息 `{}`", p.extra_info));
    }
    if !p.cpe.is_empty() {
        ident.push(format!("CPE `{}`", p.cpe.join("`, `")));
    }
    if !p.source.is_empty() {
        ident.push(format!("数据来源 {}", p.source));
    }
    if ident.is_empty() {
        ident.push("仅端口发现，未执行服务识别".to_string());
    }
    let _ = writeln!(out, "- **识别结果**：{}", ident.join("；"));
    let _ = writeln!(out, "- **风险等级**：**{}**", p.risk.zh());
    let _ = writeln!(out, "- **服务说明**：{}", p.description);
    let _ = writeln!(out, "- **风险分析**：{}", p.risk_reason);
    let _ = writeln!(out, "- **加固建议**：{}", p.advice);
    if let Some(f) = &p.fscan {
        let mut bits: Vec<String> = Vec::new();
        if !f.service.is_empty() {
            bits.push(format!("服务 {}", f.service));
        }
        if !f.product.is_empty() {
            bits.push(format!("产品 {}", f.product));
        }
        if !f.os.is_empty() {
            bits.push(format!("系统 {}", f.os));
        }
        if !f.plugin.is_empty() {
            bits.push(format!("插件 {}", f.plugin));
        }
        if !f.banner.is_empty() {
            bits.push(format!("Banner {}", f.banner));
        }
        let _ = writeln!(out, "- **fscan 识别**：{}", if bits.is_empty() { "无有效字段".into() } else { bits.join("；") });
    }
    if !p.scripts.is_empty() {
        let _ = writeln!(out, "- **Nmap 脚本输出**：\n");
        for script in &p.scripts {
            let _ = writeln!(out, "  - 脚本 `{}`：\n", script.id);
            let _ = writeln!(out, "{}", indent(&code_block(&script.output), "    "));
        }
    }
    if !p.notes.is_empty() {
        let _ = writeln!(out, "- **补充说明**：{}", p.notes.join("；"));
    }
    let _ = writeln!(out);
}

fn indent(text: &str, prefix: &str) -> String {
    text.lines()
        .map(|l| format!("{prefix}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn source_zh(source: &str) -> &'static str {
    match source {
        "fscan" => "fscan 验证",
        "rule" => "规则判定",
        _ => "工具输出",
    }
}

fn render_finding(out: &mut String, index: usize, f: &ScanFinding) {
    let _ = writeln!(out, "#### 4.{} {} · {}\n", index, f.level.zh(), f.title);
    let target = match f.port {
        Some(p) => format!("{}:{}", f.target, p),
        None => f.target.clone(),
    };
    let _ = writeln!(out, "- 目标：`{}`", target);
    let _ = writeln!(out, "- 来源：{}（{}）", source_zh(&f.source), f.kind);
    if !f.detail.is_empty() {
        let _ = writeln!(out, "- 详情：\n");
        let _ = writeln!(out, "{}", indent(&code_block(&f.detail), "  "));
    }
    if !f.advice.is_empty() {
        let _ = writeln!(out, "- 建议：{}", f.advice);
    }
    let _ = writeln!(out);
}

/// 工具清单辅助（供测试断言）。
pub fn tool_labels(tools: &[ToolStatus]) -> Vec<String> {
    tools.iter().map(|t| format!("{} {}", t.name, t.version)).collect()
}

/// 阶段记录辅助（供测试断言）。
pub fn stage_statuses(stages: &[StageRecord]) -> Vec<String> {
    stages.iter().map(|s| format!("{}:{}", s.key, s.status)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use qqhu_core::{
        HostResult, PortEntry, PortScanParams, PortScanReport, PortScanSummary, PortScopeKind,
        RiskLevel, ScanDepth, ToolStatus,
    };

    fn sample_report() -> PortScanReport {
        PortScanReport {
            task_id: "20261229_100000_abcd1234".into(),
            target: "127.0.0.1".into(),
            started_at: "2026-12-29 10:00:00".into(),
            duration_ms: 1234,
            params: PortScanParams {
                target: "127.0.0.1".into(),
                target_display: "127.0.0.1".into(),
                depth: ScanDepth::Deep,
                port_scope: PortScopeKind::Custom,
                custom_ports: "445".into(),
                port_spec_desc: "自定义端口（1 个：445）".into(),
                batch_size: 1200,
                timeout_ms: 2000,
                fscan_poc: true,
                authorized: true,
                agreement_version: qqhu_core::PORTSCAN_AGREEMENT_VERSION.into(),
                agreement_accepted_at: "2026-12-29 09:55:00".into(),
                mode: ScanMode::Standard,
                custom_commands: vec![],
                custom_timeout_secs: 0,
            },
            tools: vec![ToolStatus {
                key: "nmap".into(),
                name: "Nmap".into(),
                available: true,
                path: "C:\\nmap.exe".into(),
                version: "Nmap version 7.99".into(),
                required_for: "服务识别与深度验证必需".into(),
                hint: String::new(),
                download_url: "https://nmap.org/download.html".into(),
                install_guide: String::new(),
            }],
            stages: vec![StageRecord {
                key: "rustscan".into(),
                title: "端口发现（RustScan）".into(),
                tool: "RustScan".into(),
                command: "rustscan -a 127.0.0.1 -g".into(),
                status: "ok".into(),
                duration_ms: 100,
                summary: "发现 1 台主机、1 个开放端口".into(),
                output_file: "raw/rustscan.txt".into(),
                output_excerpt: "127.0.0.1 -> [445]".into(),
            }],
            hosts: vec![HostResult {
                address: "127.0.0.1".into(),
                hostname: "localhost".into(),
                os_guess: "Windows 11".into(),
                ports: vec![PortEntry {
                    port: 445,
                    protocol: "tcp".into(),
                    state: "open".into(),
                    service: "microsoft-ds".into(),
                    product: "Microsoft Windows SMB2".into(),
                    version: String::new(),
                    extra_info: String::new(),
                    cpe: vec![],
                    scripts: vec![qqhu_core::ScanScriptOutput {
                        id: "smb-os-discovery".into(),
                        output: "OS: Windows 11".into(),
                    }],
                    fscan: None,
                    service_name: "SMB 文件共享".into(),
                    description: "SMB 用于文件共享".into(),
                    risk: RiskLevel::High,
                    risk_reason: "SMB 暴露可能被勒索病毒利用".into(),
                    advice: "阻断 445 跨网段访问".into(),
                    source: "rustscan + nmap".into(),
                    notes: vec![],
                }],
            }],
            findings: vec![ScanFinding {
                level: RiskLevel::High,
                source: "rule".into(),
                kind: "exposed-service".into(),
                title: "SMB 文件共享 暴露（445/tcp）".into(),
                target: "127.0.0.1".into(),
                port: Some(445),
                detail: "服务：microsoft-ds".into(),
                advice: "阻断 445 跨网段访问".into(),
            }],
            summary: PortScanSummary {
                headline: "发现 1 个高风险端口，需优先处置".into(),
                host_count: 1,
                open_port_count: 1,
                service_count: 1,
                high_risk_count: 1,
                finding_count: 1,
                overall_risk: RiskLevel::High,
                bullets: vec!["共发现 1 台主机、1 个开放端口".into()],
            },
            warnings: vec![],
        }
    }

    #[test]
    fn markdown_contains_required_sections_and_details() {
        let md = render_markdown(&sample_report());
        for needle in [
            "# 端口扫描报告",
            "## 一、结论摘要",
            "## 二、扫描方法与判定说明",
            "### 2.4 风险等级定义",
            "## 三、主机与端口详情",
            "端口 445/tcp · SMB 文件共享",
            "**服务说明**",
            "**加固建议**",
            "smb-os-discovery",
            "## 四、风险发现与验证结果",
            "## 五、加固建议汇总",
            "## 六、附录",
            "fscan",
            "授权协议",
            "已同意《端口扫描用户授权协议》v1.0（同意时间 2026-12-29 09:55:00）",
        ] {
            assert!(md.contains(needle), "报告缺少关键内容：{needle}");
        }
        assert!(md.contains("127.0.0.1"));
        assert!(md.contains("阻断 445 跨网段访问"));
    }

    #[test]
    fn custom_mode_markdown_contains_commands_and_execution_records() {
        let mut r = sample_report();
        r.params.mode = ScanMode::Custom;
        r.params.custom_commands = vec![
            qqhu_core::CustomToolCommand {
                tool: "rustscan".into(),
                command: "rustscan -a 127.0.0.1 -p 445".into(),
            },
            qqhu_core::CustomToolCommand {
                tool: "nmap".into(),
                command: "nmap -Pn -sV -p 445 127.0.0.1".into(),
            },
        ];
        r.params.custom_timeout_secs = 900;
        r.stages = vec![StageRecord {
            key: "nmap".into(),
            title: "Nmap（自定义命令）".into(),
            tool: "Nmap".into(),
            command: "$ nmap -Pn -sV -p 445 127.0.0.1 -oX raw/custom_nmap.xml".into(),
            status: "ok".into(),
            duration_ms: 1200,
            summary: "XML 解析到 1 台主机、1 个开放端口".into(),
            output_file: "raw/custom_nmap.xml".into(),
            output_excerpt: "445/tcp open microsoft-ds".into(),
        }];
        let md = render_markdown(&r);
        for needle in [
            "| 扫描模式 | 进阶模式（自定义命令） |",
            "| 执行工具 | RustScan、Nmap（按固定顺序执行） |",
            "## 二、自定义命令与执行记录",
            "### 2.1 用户填写的命令",
            "rustscan -a 127.0.0.1 -p 445",
            "### 2.2 各工具执行记录",
            "Nmap（自定义命令）",
            "实际执行命令",
            "-oX raw/custom_nmap.xml",
            "单工具超时为 900 秒",
            "raw/custom_nmap.xml",
            "不经过 shell",
        ] {
            assert!(md.contains(needle), "自定义报告缺少关键内容：{needle}");
        }
        assert!(!md.contains("### 2.1 扫描深度与工具链"), "自定义模式不应输出标准模式章节");
    }

    #[test]
    fn markdown_handles_no_ports_gracefully() {
        let mut r = sample_report();
        r.hosts.clear();
        r.findings.clear();
        r.summary.open_port_count = 0;
        r.summary.overall_risk = RiskLevel::Info;
        let md = render_markdown(&r);
        assert!(md.contains("本次扫描未发现任何开放端口"));
        assert!(md.contains("未产生结构化风险发现条目"));
    }

    #[test]
    fn table_cells_escape_pipes_and_newlines() {
        let mut r = sample_report();
        r.hosts[0].ports[0].service_name = "a|b\nc".into();
        let md = render_markdown(&r);
        assert!(md.contains("a\\|b c"));
    }
}
