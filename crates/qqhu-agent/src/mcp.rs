//! MCP（Model Context Protocol）服务端协议层。
//!
//! 本工具把内置诊断能力以 MCP 的 tools 形式开放给外部 Agent：其它 Agent 作为 MCP
//! 客户端连接到本机回环地址上的 HTTP 端点，即可调用本工具的只读诊断工具。
//! 这一层只做「JSON-RPC 2.0 报文 → 响应 / 待执行工具调用」的纯函数映射，不做任何
//! IO —— 传输在应用层（`src-tauri/src/mcp_stdio.rs` 通过 stdio 的逐行 JSON 收发），
//! 单测直接覆盖协议分支。

use crate::persona::Persona;
use crate::tools;
use serde_json::{json, Value};

/// 服务端标识（客户端配置里展示用，稳定不变）。
pub const SERVER_NAME: &str = "qingqiuhu-linkforge";
/// 服务端展示名。
pub const SERVER_TITLE: &str = "青丘湖 Linkforge 网络诊断";
/// 支持的 MCP 协议版本，按新到旧排列；客户端请求其中一个就原样回显，否则回落到最新版。
pub const PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

/// JSON-RPC 错误码（MCP 沿用 JSON-RPC 2.0 语义）。
pub const ERR_PARSE: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;

/// 协商协议版本：客户端请求了受支持的版本就原样回显，否则给最新版。
pub fn negotiate_version(requested: Option<&str>) -> &'static str {
    let Some(v) = requested else {
        return PROTOCOL_VERSIONS[0];
    };
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|p| *p == v.trim())
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

/// 把 OpenAI function 形式的工具定义转换成 MCP 的 Tool 结构：
/// `{type:"function", function:{name, description, parameters}}` → `{name, description, inputSchema}`。
fn tool_schema_to_mcp(def: &Value) -> Option<Value> {
    let f = def.get("function")?;
    let name = f.get("name")?.as_str()?;
    let description = f
        .get("description")
        .and_then(|d| d.as_str())
        .unwrap_or_default();
    let input_schema = f
        .get("parameters")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
    Some(json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    }))
}

/// 当前对外 Agent 暴露的工具清单（MCP Tool 结构）。
///
/// `expose_commands` 为真时才包含 `run_command`；调用方按权限档位决定该值，
/// 工具定义与 schema 直接复用对话那一套（[`tools::definitions`]），只有一处真值。
pub fn tools_for(persona: Persona, expose_commands: bool) -> Vec<Value> {
    tools::definitions(persona, expose_commands)
        .iter()
        .filter_map(tool_schema_to_mcp)
        .collect()
}

/// 工具名清单：与 [`tools_for`] 同源，供界面展示。
pub fn tool_names(persona: Persona, expose_commands: bool) -> Vec<String> {
    tools_for(persona, expose_commands)
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_string))
        .collect()
}

/// `initialize` 返回的 instructions：告诉外部 Agent 本工具是什么、边界在哪。
pub fn instructions(ctx: &ServerCtx) -> String {
    let mut text = format!(
        "本服务来自本机正在运行的「青丘湖 Linkforge」网络诊断工具，当前执业身份为「{}」（{}）。\n\
         可用工具均为只读诊断（子网计算、ping、路由追踪、DNS 查询、TLS 证书检查、MTU 探测、本机网络与系统信息、IP/MAC 扫描、Web 暴露面、子域枚举、基线核查清单等），以 tools/list 返回为准。\n\
         工具结果多为结构化 JSON，可直接引用字段作答；超长输出会被截断并标注。\n\
         本服务不提供写操作、不做爆破或压测；需要授权协议的端口扫描请在桌面端对应模块操作。",
        ctx.persona.label(),
        ctx.persona.summary()
    );
    if ctx.expose_commands {
        text.push_str(
            "\n本机命令权限为「自动」：`run_command` 可在白名单内（ping / tracert / nslookup / arp / ipconfig / route print / netstat）直接执行只读命令。",
        );
    } else {
        text.push_str(
            "\n本机命令权限为「询问」：不对外开放本机命令执行，仅可使用内置诊断工具；需要本机命令时请提示用户在桌面端把权限切换为「自动」。",
        );
    }
    text
}

/// 单次工具调用的执行上下文：由应用层按当前配置实时构造。
#[derive(Debug, Clone, Copy)]
pub struct ServerCtx {
    pub persona: Persona,
    /// 是否对外暴露本机命令工具（`run_command`）：仅「自动」档为真。
    pub expose_commands: bool,
}

/// `initialize` 结果。
pub fn initialize_result(requested: Option<&str>, ctx: &ServerCtx) -> Value {
    json!({
        "protocolVersion": negotiate_version(requested),
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": {
            "name": SERVER_NAME,
            "title": SERVER_TITLE,
            "version": env!("CARGO_PKG_VERSION"),
        },
        "instructions": instructions(ctx),
    })
}

pub fn success_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

/// 工具执行成功的响应：文本结果放在 content 数组里。
pub fn tool_success(id: Value, text: &str) -> Value {
    success_response(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false,
        }),
    )
}

/// 工具执行失败的响应：按 MCP 约定用 `isError: true` 把错误文本交回模型，
/// 让它自行决定重试或换工具，而不是让整个 JSON-RPC 请求失败。
pub fn tool_failure(id: Value, message: &str) -> Value {
    success_response(
        id,
        json!({
            "content": [{ "type": "text", "text": message }],
            "isError": true,
        }),
    )
}

/// 单条 JSON-RPC 消息的分发结果。
pub enum Outcome {
    /// 通知消息（无 id，例如 notifications/initialized），不需要响应体。
    Accepted,
    /// 直接回给客户端的 JSON-RPC 响应。
    Reply(Value),
    /// 需要应用层执行工具后回填响应。
    CallTool {
        id: Value,
        name: String,
        arguments: Value,
    },
}

/// 处理一条已解析的 JSON-RPC 消息。
pub fn dispatch(msg: &Value, ctx: &ServerCtx) -> Outcome {
    let Some(obj) = msg.as_object() else {
        return Outcome::Reply(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "请求必须是 JSON 对象",
        ));
    };

    // JSON-RPC 2.0：没有 id 的是通知，服务端不得回响应（notifications/initialized 等）
    let Some(id) = obj.get("id").cloned() else {
        return Outcome::Accepted;
    };

    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Outcome::Reply(error_response(
            id,
            ERR_INVALID_REQUEST,
            "jsonrpc 必须为 \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return Outcome::Reply(error_response(id, ERR_INVALID_REQUEST, "缺少 method"));
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(|v| v.as_str());
            Outcome::Reply(success_response(id, initialize_result(requested, ctx)))
        }
        "ping" => Outcome::Reply(success_response(id, json!({}))),
        "tools/list" => Outcome::Reply(success_response(
            id,
            json!({ "tools": tools_for(ctx.persona, ctx.expose_commands) }),
        )),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default();
            if name.is_empty() {
                return Outcome::Reply(error_response(
                    id,
                    ERR_INVALID_PARAMS,
                    "tools/call 缺少工具名 name",
                ));
            }
            // 不在当前对外清单里的工具一律按未知工具拒绝：白名单只认 tools_for，
            // 不信任客户端传来的任意名字。
            let known = tools_for(ctx.persona, ctx.expose_commands)
                .iter()
                .any(|t| t.get("name").and_then(|n| n.as_str()) == Some(name));
            if !known {
                return Outcome::Reply(error_response(
                    id,
                    ERR_INVALID_PARAMS,
                    &format!("未知工具或当前身份/权限未开放：{name}"),
                ));
            }
            let arguments = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(_) => {
                    return Outcome::Reply(error_response(
                        id,
                        ERR_INVALID_PARAMS,
                        "arguments 必须是 JSON 对象",
                    ));
                }
            };
            Outcome::CallTool {
                id,
                name: name.to_string(),
                arguments,
            }
        }
        other => Outcome::Reply(error_response(
            id,
            ERR_METHOD_NOT_FOUND,
            &format!("不支持的方法：{other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(persona: Persona, expose_commands: bool) -> ServerCtx {
        ServerCtx {
            persona,
            expose_commands,
        }
    }

    fn names(persona: Persona, expose_commands: bool) -> Vec<String> {
        tool_names(persona, expose_commands)
    }

    #[test]
    fn tools_convert_to_mcp_schema() {
        let tools = tools_for(Persona::Network, false);
        assert!(!tools.is_empty());
        for t in &tools {
            let name = t["name"].as_str().unwrap();
            assert!(!name.is_empty());
            assert!(t["description"].as_str().unwrap().chars().count() > 10);
            assert_eq!(t["inputSchema"]["type"], "object");
            // OpenAI 包装层必须剥掉，MCP 只认扁平的 name/description/inputSchema
            assert!(t.get("function").is_none());
            assert!(t.get("type").is_none());
        }
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"ping_host"));
        assert!(!names.contains(&"run_command"));
    }

    #[test]
    fn run_command_requires_expose_flag_and_is_persona_independent() {
        // 三种身份在「自动」档都拿到 run_command
        for p in Persona::ALL {
            assert!(names(p, true).contains(&"run_command".to_string()));
            assert!(!names(p, false).contains(&"run_command".to_string()));
        }
        // 身份专属工具不越界
        assert!(names(Persona::Network, false).contains(&"ip_scan".to_string()));
        assert!(!names(Persona::WhiteHat, false).contains(&"ip_scan".to_string()));
        assert!(names(Persona::WhiteHat, false).contains(&"web_exposure".to_string()));
        assert!(!names(Persona::Ops, false).contains(&"web_exposure".to_string()));
    }

    #[test]
    fn tool_names_match_tool_list() {
        for p in Persona::ALL {
            for expose in [false, true] {
                assert_eq!(names(p, expose), tool_names(p, expose));
            }
        }
    }

    #[test]
    fn initialize_negotiates_protocol_version() {
        let c = ctx(Persona::Network, false);
        let req = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } }
        });
        let Outcome::Reply(resp) = dispatch(&req, &c) else {
            panic!("initialize 应直接回复");
        };
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(resp["result"]["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(resp["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert!(resp["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("网络工程师"));

        // 客户端要一个没见过的版本：给最新版，不报错
        let future = json!({
            "jsonrpc": "2.0", "id": "abc", "method": "initialize",
            "params": { "protocolVersion": "2099-01-01" }
        });
        let Outcome::Reply(resp) = dispatch(&future, &c) else {
            panic!()
        };
        assert_eq!(resp["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
        assert_eq!(resp["id"], "abc");
        // 不带 params 也能兜住
        let bare = json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize" });
        let Outcome::Reply(resp) = dispatch(&bare, &c) else {
            panic!()
        };
        assert_eq!(resp["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
    }

    #[test]
    fn notifications_get_no_response() {
        let c = ctx(Persona::Network, false);
        for msg in [
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 1 } }),
            // 未知通知也不回响应
            json!({ "jsonrpc": "2.0", "method": "notifications/whatever" }),
        ] {
            assert!(matches!(dispatch(&msg, &c), Outcome::Accepted));
        }
    }

    #[test]
    fn ping_returns_empty_object() {
        let c = ctx(Persona::Network, false);
        let Outcome::Reply(resp) = dispatch(&json!({"jsonrpc":"2.0","id":7,"method":"ping"}), &c)
        else {
            panic!()
        };
        assert_eq!(resp["result"], json!({}));
        assert_eq!(resp["id"], 7);
    }

    #[test]
    fn tools_list_reflects_persona_and_expose_flag() {
        let msg = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" });
        let Outcome::Reply(resp) = dispatch(&msg, &ctx(Persona::Ops, false)) else {
            panic!()
        };
        let tools = resp["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "host_system_info"));
        assert!(!tools.iter().any(|t| t["name"] == "run_command"));

        let Outcome::Reply(resp) = dispatch(&msg, &ctx(Persona::Ops, true)) else {
            panic!()
        };
        let tools = resp["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "run_command"));
    }

    #[test]
    fn tools_call_dispatches_known_tool_and_rejects_unknown() {
        let c = ctx(Persona::Network, false);
        let ok = json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "ping_host", "arguments": { "host": "1.1.1.1" } }
        });
        match dispatch(&ok, &c) {
            Outcome::CallTool { id, name, arguments } => {
                assert_eq!(id, 4);
                assert_eq!(name, "ping_host");
                assert_eq!(arguments["host"], "1.1.1.1");
            }
            _ => panic!("已知工具应进入待执行状态"),
        }

        // 省略 arguments 按空对象处理
        let no_args = json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "host_network_info" }
        });
        match dispatch(&no_args, &c) {
            Outcome::CallTool { arguments, .. } => assert_eq!(arguments, json!({})),
            _ => panic!(),
        }

        // 未开放的 run_command 不能被调用（即便它在对话里可用）
        let blocked = json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": { "name": "run_command", "arguments": { "program": "ping", "args": ["1.1.1.1"] } }
        });
        match dispatch(&blocked, &c) {
            Outcome::Reply(resp) => {
                assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS);
                assert!(resp["error"]["message"].as_str().unwrap().contains("run_command"));
            }
            _ => panic!("未开放的工具必须被拒绝"),
        }

        // 未知工具与缺少工具名都是 Invalid params
        let unknown = json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "shell_exec" }
        });
        match dispatch(&unknown, &c) {
            Outcome::Reply(resp) => assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS),
            _ => panic!(),
        }
        let missing = json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {} });
        match dispatch(&missing, &c) {
            Outcome::Reply(resp) => assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS),
            _ => panic!(),
        }
        // arguments 不是对象也拒绝
        let bad_args = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": { "name": "ping_host", "arguments": ["1.1.1.1"] }
        });
        match dispatch(&bad_args, &c) {
            Outcome::Reply(resp) => assert_eq!(resp["error"]["code"], ERR_INVALID_PARAMS),
            _ => panic!(),
        }
    }

    #[test]
    fn invalid_envelopes_return_jsonrpc_errors() {
        let c = ctx(Persona::Network, false);
        // 非对象
        match dispatch(&json!("hello"), &c) {
            Outcome::Reply(resp) => {
                assert!(resp["id"].is_null());
                assert_eq!(resp["error"]["code"], ERR_INVALID_REQUEST);
            }
            _ => panic!(),
        }
        // jsonrpc 版本不对
        match dispatch(&json!({"jsonrpc":"1.0","id":1,"method":"ping"}), &c) {
            Outcome::Reply(resp) => assert_eq!(resp["error"]["code"], ERR_INVALID_REQUEST),
            _ => panic!(),
        }
        // 缺 method
        match dispatch(&json!({"jsonrpc":"2.0","id":1}), &c) {
            Outcome::Reply(resp) => assert_eq!(resp["error"]["code"], ERR_INVALID_REQUEST),
            _ => panic!(),
        }
        // 未知方法
        match dispatch(&json!({"jsonrpc":"2.0","id":1,"method":"resources/list"}), &c) {
            Outcome::Reply(resp) => assert_eq!(resp["error"]["code"], ERR_METHOD_NOT_FOUND),
            _ => panic!(),
        }
    }

    #[test]
    fn tool_result_helpers_wrap_text() {
        let ok = tool_success(json!(1), "结果");
        assert_eq!(ok["result"]["content"][0]["type"], "text");
        assert_eq!(ok["result"]["content"][0]["text"], "结果");
        assert_eq!(ok["result"]["isError"], false);
        let bad = tool_failure(json!(2), "失败原因");
        assert_eq!(bad["result"]["isError"], true);
        assert_eq!(bad["result"]["content"][0]["text"], "失败原因");
        assert!(bad.get("error").is_none());
    }

}
