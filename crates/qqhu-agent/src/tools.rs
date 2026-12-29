//! 工具定义与命令白名单。
//!
//! 工具分两类：
//! 1. **内置诊断**：直接调用本应用已有能力（子网计算 / ping / 路由追踪 / 证书 / DNS /
//!    MTU / 本机配置 / IP 与 MAC 扫描 / Web 暴露面 / 基线清单），结果是结构化数据。
//! 2. **系统命令**：仅当用户显式开启后才出现在工具列表里，且只允许一组只读命令。
//!
//! 三种执业身份的工具面按职责分配：网络工程师拿到规划与探测类工具，运维工程师拿到
//! 本机与基线类工具，白帽子拿到 Web 暴露面与基线清单，端口扫描仍由左侧带授权协议的
//! 模块承担，不放进 Agent 工具面 —— 安全边界靠工具面不给，不靠提示词劝阻。

use crate::persona::Persona;
use serde_json::{json, Value};

/// 允许执行的程序及其参数约束。
pub const ALLOWED_PROGRAMS: [&str; 7] = [
    "ping", "tracert", "nslookup", "arp", "ipconfig", "route", "netstat",
];

/// 明显不属于「只读诊断」的参数，直接拒绝。
///
/// `-l` 是指定 ICMP 载荷大小：既能做 MTU 探测（本应用有专门工具），
/// 也能被用来构造放大流量，所以在命令通道里一律不放。
const FORBIDDEN_FLAGS: [&str; 7] = ["-f", "/?", "-?", "-j", "-k", "-R", "-l"];

/// `ping -n` 允许的最大次数。只读诊断不需要长时间压测。
const MAX_PING_COUNT: u32 = 10;

/// 身份可见工具清单（单一真值：`definitions` 与运行时白名单共用）。
pub fn allowed_tool_names(persona: Persona, allow_commands: bool) -> Vec<&'static str> {
    let mut out = vec![
        "subnet_calc",
        "ping_host",
        "trace_route",
        "check_ssl",
        "dns_lookup",
        "local_connections",
    ];
    match persona {
        Persona::Network => {
            out.extend(["mtu_probe", "host_network_info", "ip_scan", "mac_scan"]);
        }
        Persona::Ops => {
            out.extend([
                "mtu_probe",
                "host_network_info",
                "host_system_info",
                "baseline_checklist",
            ]);
        }
        Persona::WhiteHat => {
            out.extend(["web_exposure", "subdomain_enum", "baseline_checklist"]);
        }
    }
    if allow_commands {
        out.push("run_command");
    }
    out
}

fn tool_schema(name: &str) -> Option<Value> {
    let v = match name {
        "subnet_calc" => json!({
            "type": "function",
            "function": {
                "name": "subnet_calc",
                "description": "计算 IPv4 子网：网络地址、广播地址、可用地址范围、容量、掩码。用户问网段划分、掩码换算、能放多少台设备时用。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ip": { "type": "string", "description": "IPv4 地址，例如 192.168.60.58" },
                        "prefix_len": { "type": "integer", "description": "前缀长度 0-32，例如 24" }
                    },
                    "required": ["ip", "prefix_len"]
                }
            }
        }),
        "ping_host" => json!({
            "type": "function",
            "function": {
                "name": "ping_host",
                "description": "对目标发 ICMP 探测，返回丢包率、最小/平均/最大延迟与每次结果。判断「通不通、稳不稳」时用。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string", "description": "IP 或域名" },
                        "count": { "type": "integer", "description": "探测次数，默认 5，最大 10" }
                    },
                    "required": ["host"]
                }
            }
        }),
        "trace_route" => json!({
            "type": "function",
            "function": {
                "name": "trace_route",
                "description": "逐跳追踪到目标的路由路径，定位在哪一跳开始不通。需要 IPv4。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string", "description": "IP 或域名" },
                        "max_hops": { "type": "integer", "description": "最大跳数，默认 20，最大 30" }
                    },
                    "required": ["host"]
                }
            }
        }),
        "check_ssl" => json!({
            "type": "function",
            "function": {
                "name": "check_ssl",
                "description": "检查目标的 TLS 证书：是否受信任、有效期剩余天数、域名是否匹配、证书链与算法。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string", "description": "域名，可带端口，例如 example.com:443" },
                        "port": { "type": "integer", "description": "端口，默认 443" }
                    },
                    "required": ["host"]
                }
            }
        }),
        "dns_lookup" => json!({
            "type": "function",
            "function": {
                "name": "dns_lookup",
                "description": "查询指定域名的 DNS 记录（A/AAAA/CNAME/MX/TXT/NS/SOA），返回记录值与 TTL、解析器响应码与耗时。检查 SPF/DMARC 时用 TXT 查询域名与 _dmarc 子域。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string", "description": "要查询的域名，例如 example.com" },
                        "record_type": { "type": "string", "description": "记录类型：A / AAAA / CNAME / MX / TXT / NS / SOA，默认 A" }
                    },
                    "required": ["host"]
                }
            }
        }),
        "local_connections" => json!({
            "type": "function",
            "function": {
                "name": "local_connections",
                "description": "读取本机监听端口与活动连接，返回协议、本地/远端地址、状态、服务名、PID、进程名、路径与用户。排查本机端口占用或异常外联时用。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "scope": { "type": "string", "description": "listening（仅监听端口）/ active（仅活动连接）/ all，默认 all" },
                        "limit": { "type": "integer", "description": "最多返回条数，默认 50，最大 200" }
                    }
                }
            }
        }),
        "mtu_probe" => json!({
            "type": "function",
            "function": {
                "name": "mtu_probe",
                "description": "探测到目标的路径 MTU，定位 PPPoE / VPN / 隧道封装导致的 MSS 与分片问题。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string", "description": "IP 或域名" }
                    },
                    "required": ["host"]
                }
            }
        }),
        "host_network_info" => json!({
            "type": "function",
            "function": {
                "name": "host_network_info",
                "description": "读取本机网络配置：主机名、接口 IP/掩码/网关/DNS、默认网关与代理摘要。排查本机地址与 DNS 配置时用。",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        "host_system_info" => json!({
            "type": "function",
            "function": {
                "name": "host_system_info",
                "description": "读取本机系统状态：CPU 核数与使用率、内存与交换区、磁盘容量、运行时间与进程数。",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        "ip_scan" => json!({
            "type": "function",
            "function": {
                "name": "ip_scan",
                "description": "对单个 IPv4 / CIDR（上限 256 个地址）做 ICMP 并发探活，可指定 TCP 兜底端口；返回存活主机、判定方式与延迟。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cidr": { "type": "string", "description": "目标范围，例如 192.168.1.0/24 或 192.168.1.10-192.168.1.50" },
                        "tcp_port": { "type": "integer", "description": "可选的 TCP 兜底端口，例如 80 或 443" }
                    },
                    "required": ["cidr"]
                }
            }
        }),
        "mac_scan" => json!({
            "type": "function",
            "function": {
                "name": "mac_scan",
                "description": "读取本机 ARP 邻居表并补充 OUI 厂商信息，返回 IP-MAC-厂商对照。",
                "parameters": { "type": "object", "properties": {} }
            }
        }),
        "web_exposure" => json!({
            "type": "function",
            "function": {
                "name": "web_exposure",
                "description": "对已授权目标做只读 Web 暴露面检查：安全响应头、Cookie 属性、技术栈指纹、常见敏感路径与 TLS 摘要。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "目标域名或 URL，例如 https://example.com" }
                    },
                    "required": ["target"]
                }
            }
        }),
        "subdomain_enum" => json!({
            "type": "function",
            "function": {
                "name": "subdomain_enum",
                "description": "枚举已授权主域的疑似子域名：查询证书透明日志（crt.sh）并对常见前缀做 DNS 解析探测，返回子域、来源与解析地址。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "domain": { "type": "string", "description": "主域名，例如 example.com" }
                    },
                    "required": ["domain"]
                }
            }
        }),
        "baseline_checklist" => json!({
            "type": "function",
            "function": {
                "name": "baseline_checklist",
                "description": "返回结构化基线核查清单：等保 2.0 三级（framework=djbh）或 ISO 27001:2022 附录 A（framework=iso27001），用于逐项对照与给出核查方法。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "framework": { "type": "string", "description": "djbh 或 iso27001，默认 djbh" }
                    }
                }
            }
        }),
        "run_command" => json!({
            "type": "function",
            "function": {
                "name": "run_command",
                "description": "在本机执行**只读**网络诊断命令（ping / tracert / nslookup / arp / ipconfig / route print / netstat）。每次执行都需要用户确认。只在内置工具不够用时使用，例如需要查看本机网卡配置或 ARP 表。",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "program": {
                            "type": "string",
                            "description": "命令名，只能是 ping、tracert、nslookup、arp、ipconfig、route、netstat 之一"
                        },
                        "args": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "参数数组，不要包含管道、重定向或分号"
                        }
                    },
                    "required": ["program", "args"]
                }
            }
        }),
        _ => return None,
    };
    Some(v)
}

/// 构造当前身份可见的工具列表。
pub fn definitions(persona: Persona, allow_commands: bool) -> Vec<Value> {
    allowed_tool_names(persona, allow_commands)
        .into_iter()
        .filter_map(tool_schema)
        .collect()
}

/// 校验待执行的命令，返回归一化后的 (程序名, 参数)。
///
/// 拒绝的情况都要给出人话原因，因为这条错误会直接回到模型、再显示给用户。
pub fn validate_command(program: &str, args: &[String]) -> Result<(String, Vec<String>), String> {
    let program = program.trim().to_ascii_lowercase();
    if program.is_empty() {
        return Err("命令名为空。".into());
    }
    if program.contains(['/', '\\', ' ']) {
        return Err(format!("命令名不能包含路径或空格：{program}"));
    }
    if !ALLOWED_PROGRAMS.contains(&program.as_str()) {
        return Err(format!(
            "命令 `{program}` 不在允许列表内。只允许：{}。",
            ALLOWED_PROGRAMS.join(" / ")
        ));
    }
    if args.len() > 10 {
        return Err("参数过多（上限 10 个）。".into());
    }

    let mut clean: Vec<String> = Vec::with_capacity(args.len());
    for arg in args {
        let a = arg.trim();
        if a.is_empty() {
            return Err("参数不能为空字符串。".into());
        }
        if a.chars().count() > 64 {
            return Err(format!("单个参数过长：{}", a.chars().take(20).collect::<String>()));
        }
        // 直接 spawn 不经 shell，这里再拦一次是防御纵深
        if a.chars()
            .any(|c| matches!(c, '&' | '|' | ';' | '>' | '<' | '`' | '$' | '\n' | '\r' | '"' | '\''))
        {
            return Err(format!("参数包含不允许的字符：{a}"));
        }
        if a.chars().any(|c| c.is_whitespace()) {
            return Err(format!("参数不能包含空格（请拆成多个参数）：{a}"));
        }
        let lower = a.to_ascii_lowercase();
        if FORBIDDEN_FLAGS.contains(&lower.as_str()) {
            return Err(format!("参数 `{a}` 不属于只读诊断，已拒绝。"));
        }
        clean.push(a.to_string());
    }

    // 各命令的额外约束
    match program.as_str() {
        "ping" => {
            if clean.iter().any(|a| a.eq_ignore_ascii_case("-t")) {
                return Err("`ping -t` 会无限执行，请改用 -n 指定次数。".into());
            }
            if clean.is_empty() {
                return Err("ping 需要目标地址。".into());
            }
            // 次数上限：批量长跑等于压测，不属于只读诊断
            if let Some(pos) = clean.iter().position(|a| a.eq_ignore_ascii_case("-n")) {
                if let Some(n) = clean.get(pos + 1).and_then(|v| v.parse::<u32>().ok()) {
                    if n == 0 || n > MAX_PING_COUNT {
                        return Err(format!("ping -n 只允许 1–{MAX_PING_COUNT} 次。"));
                    }
                }
            }
        }
        "tracert" => {
            if clean.is_empty() {
                return Err("tracert 需要目标地址。".into());
            }
        }
        "route" => {
            // 只允许 route print：增删路由会改系统状态
            if clean.first().map(|s| s.as_str()) != Some("print") {
                return Err("route 只允许 `print` 子命令。".into());
            }
        }
        "netstat" => {
            if !clean.iter().any(|a| matches!(a.as_str(), "-an" | "-rn" | "-ano")) {
                return Err("netstat 只允许 -an / -rn / -ano。".into());
            }
        }
        "ipconfig" => {
            if !clean.is_empty() && !clean.iter().all(|a| a.eq_ignore_ascii_case("/all")) {
                return Err("ipconfig 只允许不带参数或 /all。".into());
            }
        }
        _ => {}
    }
    Ok((program, clean))
}

/// 结果输出截断：模型不需要几万行，留头留尾更利于判断。
pub fn truncate_output(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let head: String = text.chars().take(max_chars / 2).collect();
    let tail: String = text
        .chars()
        .rev()
        .take(max_chars / 4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}\n…（输出过长已截断，共 {} 字符）…\n{tail}", text.chars().count())
}

/// 命令输出的一句话摘要。
///
/// 完整输出可能几十行，工具标签和报告表格里只放得下一行。优先取统计行
/// （「丢失 = 0」这类），它比开头的命令行更有信息量。
pub fn summarize_command(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return "（无输出）".to_string();
    }
    if let Some(stat) = lines
        .iter()
        .find(|l| l.contains("丢失") || l.to_ascii_lowercase().contains("loss"))
    {
        return truncate_output(stat, 120);
    }
    let head: Vec<&str> = lines.iter().take(2).copied().collect();
    truncate_output(&head.join(" · "), 120)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(persona: Persona, allow: bool) -> Vec<String> {
        definitions(persona, allow)
            .into_iter()
            .filter_map(|t| {
                t.pointer("/function/name")
                    .and_then(|n| n.as_str())
                    .map(str::to_string)
            })
            .collect()
    }

    #[test]
    fn tool_list_hides_commands_by_default() {
        let off = names(Persona::Network, false);
        assert!(off.contains(&"ping_host".to_string()));
        assert!(!off.contains(&"run_command".to_string()));

        let on = names(Persona::Network, true);
        assert!(on.contains(&"run_command".to_string()));
    }

    #[test]
    fn every_tool_has_description_and_schema() {
        for persona in Persona::ALL {
            for tool in definitions(persona, true) {
                let f = tool.pointer("/function").unwrap();
                assert_eq!(tool["type"], "function");
                assert!(!f["name"].as_str().unwrap().is_empty());
                assert!(f["description"].as_str().unwrap().chars().count() > 10);
                assert_eq!(f["parameters"]["type"], "object");
            }
        }
    }

    /// 身份差异化：三种身份共享基础只读工具，但专属工具互不越界；
    /// 端口扫描不进入任何身份的工具面，由左侧带授权协议的模块承担。
    #[test]
    fn persona_tool_sets_are_differentiated() {
        let net = names(Persona::Network, false);
        let ops = names(Persona::Ops, false);
        let wh = names(Persona::WhiteHat, false);

        for base in [
            "subnet_calc",
            "ping_host",
            "trace_route",
            "check_ssl",
            "dns_lookup",
            "local_connections",
        ] {
            assert!(net.contains(&base.to_string()), "网络工程师缺少 {base}");
            assert!(ops.contains(&base.to_string()), "运维工程师缺少 {base}");
            assert!(wh.contains(&base.to_string()), "白帽子缺少 {base}");
        }

        assert!(net.contains(&"ip_scan".to_string()));
        assert!(net.contains(&"mac_scan".to_string()));
        assert!(net.contains(&"mtu_probe".to_string()));
        assert!(net.contains(&"host_network_info".to_string()));

        assert!(ops.contains(&"host_network_info".to_string()));
        assert!(ops.contains(&"baseline_checklist".to_string()));
        assert!(!ops.contains(&"ip_scan".to_string()));

        assert!(wh.contains(&"web_exposure".to_string()));
        assert!(wh.contains(&"baseline_checklist".to_string()));
        assert!(!wh.contains(&"ip_scan".to_string()));
        assert!(!wh.contains(&"port_scan".to_string()));

        for list in [&net, &ops, &wh] {
            assert!(!list.contains(&"port_scan".to_string()));
        }
    }

    #[test]
    fn accepts_typical_readonly_commands() {
        assert!(validate_command("ping", &["-n".into(), "4".into(), "192.168.1.1".into()]).is_ok());
        assert!(validate_command("tracert", &["-h".into(), "10".into(), "1.1.1.1".into()]).is_ok());
        assert!(validate_command("route", &["print".into()]).is_ok());
        assert!(validate_command("netstat", &["-an".into()]).is_ok());
        assert!(validate_command("ipconfig", &["/all".into()]).is_ok());
        assert!(validate_command("nslookup", &["example.com".into()]).is_ok());
    }

    #[test]
    fn rejects_program_outside_allowlist() {
        assert!(validate_command("cmd", &["/c".into(), "dir".into()]).is_err());
        assert!(validate_command("powershell", &[]).is_err());
        assert!(validate_command("", &[]).is_err());
        // 路径拼接也不能绕过
        assert!(validate_command("C:/Windows/System32/ping", &[]).is_err());
    }

    #[test]
    fn rejects_state_changing_subcommands() {
        assert!(validate_command("route", &["add".into()]).is_err());
        assert!(validate_command("netstat", &["-s".into()]).is_err());
        assert!(validate_command("ipconfig", &["/release".into()]).is_err());
        assert!(validate_command("ping", &["-t".into(), "1.1.1.1".into()]).is_err());
    }

    #[test]
    fn rejects_amplification_flags() {
        // 大包与长跑都属于压测手法，不是只读诊断
        assert!(validate_command(
            "ping",
            &["-l".into(), "65500".into(), "10.0.0.1".into()]
        )
        .is_err());
        assert!(validate_command(
            "ping",
            &["-n".into(), "1000".into(), "10.0.0.1".into()]
        )
        .is_err());
        assert!(validate_command("ping", &["-n".into(), "0".into(), "10.0.0.1".into()]).is_err());
        // 正常次数仍然放行
        assert!(validate_command("ping", &["-n".into(), "4".into(), "10.0.0.1".into()]).is_ok());
    }

    #[test]
    fn rejects_shell_metacharacters() {
        for bad in ["1.1.1.1;dir", "a&b", "x|y", ">out.txt", "`id`", "$HOME", "a b"] {
            assert!(
                validate_command("ping", &[bad.into()]).is_err(),
                "应当拒绝：{bad}"
            );
        }
    }

    #[test]
    fn rejects_empty_and_huge_args() {
        assert!(validate_command("ping", &["".into()]).is_err());
        assert!(validate_command("ping", &["x".repeat(80)]).is_err());
        let many: Vec<String> = (0..12).map(|i| i.to_string()).collect();
        assert!(validate_command("ping", &many).is_err());
    }

    #[test]
    fn truncation_keeps_head_and_tail() {
        let text = "A".repeat(5000);
        let out = truncate_output(&text, 1000);
        assert!(out.contains("已截断"));
        assert!(out.chars().count() < 1200);
        assert!(out.starts_with('A'));
        assert!(out.ends_with('A'));
    }

    #[test]
    fn short_output_is_untouched() {
        assert_eq!(truncate_output("ok", 100), "ok");
    }
}
