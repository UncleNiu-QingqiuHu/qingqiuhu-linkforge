//! MCP 服务（stdio 传输）：作为外部 Agent 的子进程运行，经标准输入输出收发逐行 JSON-RPC。
//!
//! 外部 Agent（Claude Code、Cursor、Cline 等）在配置里用 `command + args` 拉起本程序的
//! `--mcp-stdio` 子模式，本工具即可把内置只读诊断能力作为 MCP tools 提供。不监听任何
//! 端口、不需要令牌：进程随客户端启动与退出，通信只走父子进程之间的管道。
//!
//! 约定（MCP stdio transport）：
//! - stdin 每行一条 JSON-RPC 消息；stdout 每行一条响应，此外不输出任何内容；
//! - 日志一律写 stderr，避免污染协议通道；
//! - 每次请求实时读取配置，桌面端改了执业身份或权限，下一次调用立即生效。

use crate::agent::{self, AgentConfigView, AgentState};
use qqhu_agent::chat::{FunctionCall, ToolCall};
use qqhu_agent::config::AgentConfig;
use qqhu_agent::mcp as proto;
use serde::Serialize;
use serde_json::Value;
use std::io::{self, BufRead, Write};

/// 启动参数：main 识别到它就不启动窗口，直接进入 stdio 子模式。
pub const STDIO_FLAG: &str = "--mcp-stdio";
/// JSON-RPC 服务端自定义错误码：MCP 服务未开启。
const ERR_DISABLED: i64 = -32000;

/// 返回给设置页的 MCP 接入信息。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpView {
    /// 用户是否开启了 MCP 服务（默认关闭）
    pub enabled: bool,
    /// 本程序可执行文件路径（客户端配置里的 command）
    pub command: String,
    /// 启动参数（客户端配置里的 args）
    pub args: Vec<String>,
    /// 当前对外暴露的工具名（随执业身份与命令权限实时变化）
    pub tools: Vec<String>,
}

/// 是否对外暴露本机命令：仅「自动」档。
/// 「询问」档要求每条命令在桌面界面逐条确认，stdio 子进程没有界面可弹确认框，
/// 因此直接不开放该工具，而不是放行后静默执行。
pub fn expose_commands(cfg: &AgentConfig) -> bool {
    cfg.allow_commands && !cfg.confirm_commands
}

/// 组装设置页展示的接入信息：开关状态、程序路径、启动参数与当前工具清单。
pub fn view(cfg: &AgentConfig) -> McpView {
    let command = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "qingqiuhu-linkforge.exe".to_string());
    McpView {
        enabled: cfg.mcp.enabled,
        command,
        args: vec![STDIO_FLAG.to_string()],
        tools: proto::tool_names(cfg.persona, expose_commands(cfg)),
    }
}

/// 设置页切换 MCP 服务开关：落盘后生效，stdio 子进程每次请求实时读取该配置。
#[tauri::command]
pub fn agent_mcp_set_enabled(enabled: bool) -> Result<AgentConfigView, String> {
    let store = agent::store();
    let mut cfg = store.load();
    cfg.mcp.enabled = enabled;
    store.save(&cfg)?;
    Ok(agent::config_view(&cfg))
}

/// 未开启 MCP 服务时返回给客户端的错误文本。
pub const DISABLED_MESSAGE: &str =
    "MCP 服务未开启：请在青丘湖 Linkforge 的「设置 → MCP 服务」中开启后重试。";

/// 逐行处理输入：一行一条 JSON-RPC 消息，响应同样一行一条写回。
///
/// `enabled`、`ctx` 与 `execute` 做成闭包是为了单测能脱离配置文件与真实工具执行；
/// 生产路径里分别实时读开关、实时读身份权限、调用 [`execute_tool`]。
pub fn serve<R: BufRead, W: Write>(
    mut reader: R,
    writer: &mut W,
    enabled: &mut dyn FnMut() -> bool,
    ctx: &mut dyn FnMut() -> proto::ServerCtx,
    execute: &mut dyn FnMut(&str, Value) -> Result<String, String>,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let resp = proto::error_response(
                    Value::Null,
                    proto::ERR_PARSE,
                    &format!("JSON 解析失败：{e}"),
                );
                write_line(writer, &resp)?;
                continue;
            }
        };
        let is_batch = parsed.is_array();
        let messages: Vec<Value> = match parsed {
            Value::Array(items) => items,
            other => vec![other],
        };
        if messages.is_empty() {
            let resp =
                proto::error_response(Value::Null, proto::ERR_INVALID_REQUEST, "空批量请求");
            write_line(writer, &resp)?;
            continue;
        }

        // 开关默认关闭：未开启时不派发任何工具，带 id 的请求统一回错误，通知静默丢弃
        if !enabled() {
            let mut replies: Vec<Value> = Vec::new();
            for msg in &messages {
                let Some(id) = msg.get("id").cloned() else {
                    continue;
                };
                replies.push(proto::error_response(id, ERR_DISABLED, DISABLED_MESSAGE));
            }
            if replies.is_empty() {
                continue;
            }
            let payload = if is_batch {
                Value::Array(replies)
            } else {
                replies.remove(0)
            };
            write_line(writer, &payload)?;
            continue;
        }

        let context = ctx();
        let mut replies: Vec<Value> = Vec::with_capacity(messages.len());
        for msg in &messages {
            match proto::dispatch(msg, &context) {
                proto::Outcome::Accepted => {}
                proto::Outcome::Reply(v) => replies.push(v),
                proto::Outcome::CallTool {
                    id,
                    name,
                    arguments,
                } => {
                    // 工具执行失败也作为结果回给模型（isError=true），不让整个请求报错
                    let reply = match execute(&name, arguments) {
                        Ok(text) => proto::tool_success(id, &text),
                        Err(e) => proto::tool_failure(id, &e),
                    };
                    replies.push(reply);
                }
            }
        }
        if replies.is_empty() {
            // 全部是通知（例如 notifications/initialized）：不写任何响应
            continue;
        }
        let payload = if is_batch {
            Value::Array(replies)
        } else {
            replies.remove(0)
        };
        write_line(writer, &payload)?;
    }
    Ok(())
}

/// 写一行紧凑 JSON；serde_json 的输出不含裸换行，一条消息恰好一行。
fn write_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let text = serde_json::to_string(value).map_err(io::Error::other)?;
    writer.write_all(text.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// 运行 stdio 子模式，返回进程退出码。
pub fn run() -> i32 {
    if let Err(e) = crate::paths::init() {
        eprintln!("[mcp] 初始化数据目录失败：{e}");
        return 1;
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("[mcp] 创建异步运行时失败：{e}");
            return 1;
        }
    };
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut enabled = || agent::store().load().mcp.enabled;
    let mut ctx = || -> proto::ServerCtx {
        let cfg = agent::store().load();
        proto::ServerCtx {
            persona: cfg.persona,
            expose_commands: expose_commands(&cfg),
        }
    };
    let mut execute =
        |name: &str, arguments: Value| -> Result<String, String> { execute_tool(&rt, name, arguments) };
    match serve(
        stdin.lock(),
        &mut out,
        &mut enabled,
        &mut ctx,
        &mut execute,
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("[mcp] stdio 通道读写失败：{e}");
            1
        }
    }
}

/// 执行外部 Agent 请求的工具：复用对话里的 [`agent::run_tool`]，
/// 白名单、参数校验与执行逻辑只有一处真值。
fn execute_tool(
    rt: &tokio::runtime::Runtime,
    name: &str,
    arguments: Value,
) -> Result<String, String> {
    let cfg = agent::store().load();
    // 二次防线：开关关闭时即使有请求绕过协议层，也不执行任何工具
    if !cfg.mcp.enabled {
        return Err(DISABLED_MESSAGE.into());
    }
    // 二次防线：即使外部在权限切换间隙拿到旧工具清单，询问档也不允许无界面执行本机命令
    if name == "run_command" && !expose_commands(&cfg) {
        return Err(
            "本机命令权限为「询问」，MCP 调用不开放本机命令；请在桌面端把权限切换为「自动」。"
                .into(),
        );
    }
    let call = ToolCall {
        id: format!("mcp-{}", uuid::Uuid::new_v4().simple()),
        kind: "function".into(),
        function: FunctionCall {
            name: name.to_string(),
            arguments: arguments.to_string(),
        },
    };
    // 子进程里没有 Tauri 应用与前端确认框，state 只需满足签名，不承载任何界面交互
    let state = AgentState::default();
    rt.block_on(async { agent::run_tool(None, &state, &cfg, &call).await })
        .map(|outcome| outcome.text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qqhu_agent::persona::Persona;
    use std::io::Cursor;

    fn fixed_ctx(persona: Persona, expose: bool) -> impl FnMut() -> proto::ServerCtx {
        move || proto::ServerCtx {
            persona,
            expose_commands: expose,
        }
    }

    fn fake_execute(name: &str, arguments: Value) -> Result<String, String> {
        match name {
            "ping_host" => Ok(format!("echo:{arguments}")),
            "host_network_info" => Ok("{\"hostname\":\"test-host\"}".to_string()),
            other => Err(format!("runner-failed:{other}")),
        }
    }

    fn run_lines(input: &str, expose: bool, enabled: bool) -> Vec<String> {
        let mut out: Vec<u8> = Vec::new();
        let mut flag = || enabled;
        let mut ctx = fixed_ctx(Persona::Network, expose);
        let mut execute = fake_execute;
        serve(Cursor::new(input.as_bytes()), &mut out, &mut flag, &mut ctx, &mut execute).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn serves_line_delimited_jsonrpc_round_trip() {
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
            // 通知不产生响应行
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ping_host","arguments":{"host":"1.1.1.1"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dns_lookup","arguments":{"host":"example.com"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_command","arguments":{}}}"#,
        ]
        .join("\n")
            + "\n";

        let lines = run_lines(&input, false, true);
        // 6 条输入里只有「通知」不回复 → 5 行输出，每一行都是独立合法 JSON
        assert_eq!(lines.len(), 5, "输出：{lines:#?}");
        let msgs: Vec<Value> = lines
            .iter()
            .map(|l| serde_json::from_str(l).expect("每一行都应是合法 JSON"))
            .collect();

        // initialize
        assert_eq!(msgs[0]["id"], 1);
        assert_eq!(msgs[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(msgs[0]["result"]["serverInfo"]["name"], proto::SERVER_NAME);
        assert!(msgs[0]["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("网络工程师"));

        // tools/list：按上下文返回，询问档不含 run_command
        let tools = msgs[1]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"ping_host"));
        assert!(names.contains(&"host_network_info"));
        assert!(!names.contains(&"run_command"));

        // tools/call 成功
        assert_eq!(msgs[2]["id"], 3);
        assert_eq!(msgs[2]["result"]["isError"], false);
        assert_eq!(
            msgs[2]["result"]["content"][0]["text"],
            r#"echo:{"host":"1.1.1.1"}"#
        );

        // tools/call 执行失败：isError=true，错误原因交给模型
        assert_eq!(msgs[3]["id"], 4);
        assert_eq!(msgs[3]["result"]["isError"], true);
        assert_eq!(
            msgs[3]["result"]["content"][0]["text"],
            "runner-failed:dns_lookup"
        );

        // 未开放的工具：JSON-RPC Invalid params，不进入执行器
        assert_eq!(msgs[4]["id"], 5);
        assert_eq!(msgs[4]["error"]["code"], proto::ERR_INVALID_PARAMS);
        assert!(msgs[4].get("result").is_none());
    }

    #[test]
    fn expose_flag_controls_run_command() {
        let input = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let lines = run_lines(&format!("{input}\n"), true, true);
        let body: Value = serde_json::from_str(&lines[0]).unwrap();
        let names: Vec<&str> = body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"run_command"));

        // 自动档下 run_command 会进入执行器（这里由假执行器返回失败，证明没有在协议层被拦）
        let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run_command","arguments":{"program":"ping","args":["1.1.1.1"]}}}"#;
        let lines = run_lines(&format!("{call}\n"), true, true);
        let body: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(body["result"]["isError"], true);
        assert_eq!(
            body["result"]["content"][0]["text"],
            "runner-failed:run_command"
        );
    }

    #[test]
    fn malformed_lines_and_batches_are_handled() {
        let input = [
            "{ not json",
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]"#,
            // 空行忽略，不产生输出
            "",
            r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#,
        ]
        .join("\n")
            + "\n";
        let lines = run_lines(&input, false, true);
        assert_eq!(lines.len(), 3, "输出：{lines:#?}");

        // 非法 JSON：parse error，id 为 null，且不中断后续消息处理
        let first: Value = serde_json::from_str(&lines[0]).unwrap();
        assert!(first["id"].is_null());
        assert_eq!(first["error"]["code"], proto::ERR_PARSE);

        // 批量：响应为数组，顺序对应
        let batch: Value = serde_json::from_str(&lines[1]).unwrap();
        let arr = batch.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 1);
        assert!(arr[1]["result"]["tools"].is_array());

        // 后续正常请求仍得到响应
        let last: Value = serde_json::from_str(&lines[2]).unwrap();
        assert_eq!(last["id"], 9);
        assert_eq!(last["result"], serde_json::json!({}));
    }

    #[test]
    fn blank_input_produces_no_output() {
        let lines = run_lines("\n\n", false, true);
        assert!(lines.is_empty());
    }

    #[test]
    fn disabled_service_rejects_requests_without_executing_tools() {
        let mut executed = 0usize;
        let mut out: Vec<u8> = Vec::new();
        let mut flag = || false;
        let mut ctx = fixed_ctx(Persona::Network, true);
        let mut execute = |name: &str, arguments: Value| -> Result<String, String> {
            executed += 1;
            fake_execute(name, arguments)
        };
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            // 通知在关闭状态下同样不回复
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ping_host\",\"arguments\":{}}}\n",
            "[{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"},{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}]\n"
        );
        serve(
            Cursor::new(input.as_bytes()),
            &mut out,
            &mut flag,
            &mut ctx,
            &mut execute,
        )
        .unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // 3 条带 id 的普通请求 + 批量里 2 条带 id 的请求（批量合为一行），通知不产生响应
        assert_eq!(lines.len(), 3, "输出：{lines:#?}");
        for line in &lines[..2] {
            assert_eq!(line["error"]["code"], -32000);
            assert!(line["error"]["message"]
                .as_str()
                .unwrap()
                .contains("MCP 服务未开启"));
        }
        let batch = lines[2].as_array().unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0]["id"], 3);
        assert_eq!(batch[0]["error"]["code"], -32000);
        assert_eq!(batch[1]["id"], 4);
        assert_eq!(batch[1]["error"]["code"], -32000);
        // 关闭状态下任何工具都不会被执行
        assert_eq!(executed, 0);
    }

    #[test]
    fn switch_is_read_per_message() {
        // 模拟用户在服务运行期间打开开关：下一条消息立即按开启处理
        let mut checks = 0;
        let mut flag = move || {
            checks += 1;
            checks > 1
        };
        let mut out: Vec<u8> = Vec::new();
        let mut ctx = fixed_ctx(Persona::Network, false);
        let mut execute = fake_execute;
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n"
        );
        serve(
            Cursor::new(input.as_bytes()),
            &mut out,
            &mut flag,
            &mut ctx,
            &mut execute,
        )
        .unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], -32000);
        assert_eq!(lines[1]["result"], serde_json::json!({}));
    }

    #[test]
    fn context_is_read_per_message() {
        // 每处理一条消息取一次上下文：模拟桌面端切身份后旧进程立即感知
        let mut calls = 0;
        let mut ctx = move || {
            calls += 1;
            let persona = if calls == 1 {
                Persona::Network
            } else {
                Persona::WhiteHat
            };
            proto::ServerCtx {
                persona,
                expose_commands: false,
            }
        };
        let mut out: Vec<u8> = Vec::new();
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"
        );
        let mut execute = fake_execute;
        let mut flag = || true;
        serve(
            Cursor::new(input.as_bytes()),
            &mut out,
            &mut flag,
            &mut ctx,
            &mut execute,
        )
        .unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let first: Vec<&str> = lines[0]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        let second: Vec<&str> = lines[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(first.contains(&"ip_scan"));
        assert!(!second.contains(&"ip_scan"));
        assert!(second.contains(&"web_exposure"));
    }

    #[test]
    fn view_matches_identity_and_permission() {
        let cfg = AgentConfig::default();
        let v = view(&cfg);
        // 默认关闭，由用户自行在设置页开启
        assert!(!v.enabled);
        assert_eq!(v.args, vec![STDIO_FLAG.to_string()]);
        assert!(!v.command.is_empty());
        assert!(v.tools.contains(&"ping_host".to_string()));
        // 默认「询问」档：stdio 模式不开放本机命令
        assert!(!v.tools.contains(&"run_command".to_string()));

        let mut cfg = AgentConfig::default();
        cfg.set_permission_mode(qqhu_agent::config::PermissionMode::Auto);
        let v = view(&cfg);
        assert!(v.tools.contains(&"run_command".to_string()));

        cfg.mcp.enabled = true;
        assert!(view(&cfg).enabled);
    }
}
