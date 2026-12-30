//! AI Agent：模型配置、技能、工具调用与对话循环。
//!
//! 边界设计（这是本模块最重要的部分）：
//! 1. **角色与禁止事项写在系统提示词里**（[`qqhu_agent::prompt`]），模型知道自己该拒绝什么；
//! 2. **能力由工具白名单兜底**，即使提示词被绕过，也只能调到只读诊断；
//! 3. **命令执行默认关闭**，开启后每条命令仍需用户点确认；
//! 4. API Key 只进系统凭据管理器，配置文件里永远不出现。

use crate::paths;
use chrono::Utc;
use qqhu_agent::chat::{fetch_models, ChatMessage, ToolCall};
use qqhu_agent::config::{
    normalize_base_url, AgentConfig, AgentStore, ModelConfig, PermissionMode,
};
use qqhu_agent::persona::Persona;
use qqhu_agent::prompt::{self, PromptCtx};
use qqhu_agent::session::{self, Session, SessionStore, SessionSummary, StoredMessage};
use qqhu_agent::skills::{self, Skill, SkillCandidate};
use qqhu_agent::{secrets, tools, AgentError};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};

/// 一轮对话里最多允许几次「模型 → 工具 → 模型」的往返。
const MAX_ROUNDS: usize = 6;
/// 工具输出回填给模型前先截断。
const TOOL_OUTPUT_LIMIT: usize = 4000;
/// 等用户点确认的最长时间。
const CONFIRM_TIMEOUT_SECS: u64 = 120;
/// 单条命令的执行超时。
const COMMAND_TIMEOUT_SECS: u64 = 20;

pub const DELTA_EVENT: &str = "agent-delta";
pub const TOOL_EVENT: &str = "agent-tool";
pub const CONFIRM_EVENT: &str = "agent-confirm";

/// 运行期状态：取消开关、待确认请求、并发保护。
#[derive(Default)]
pub struct AgentState {
    cancel: Arc<AtomicBool>,
    pending: Mutex<HashMap<String, tokio::sync::oneshot::Sender<bool>>>,
    busy: AtomicBool,
}

impl AgentState {
    fn reset(&self) {
        self.cancel.store(false, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------- 视图

/// 返回给界面的模型视图：配置 + 是否已存 Key（不返回 Key 本身）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelView {
    #[serde(flatten)]
    pub config: ModelConfig,
    pub has_key: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonaView {
    pub id: String,
    pub label: String,
    pub summary: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentConfigView {
    pub models: Vec<ModelView>,
    pub active_model: Option<String>,
    pub allow_commands: bool,
    pub confirm_commands: bool,
    /// 本机命令权限档位：auto（自动）/ ask（询问）
    pub permission: String,
    /// 当前执业身份 id
    pub persona: String,
    /// 可选身份及说明，界面直接渲染，不在前端硬编码
    pub personas: Vec<PersonaView>,
    /// 凭据存放后端（系统凭据管理器 / 本地文件）
    pub vault_backend: String,
    pub skills: Vec<Skill>,
    /// 扫描根（存在才有），让用户知道技能是从哪来的
    pub scan_roots: Vec<String>,
    /// MCP 接入信息（stdio 模式）：程序路径、启动参数与当前对外工具清单
    pub mcp: crate::mcp_stdio::McpView,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatReply {
    pub content: String,
    pub rounds: usize,
    /// 是否被用户中断
    pub cancelled: bool,
}

pub(crate) fn store() -> AgentStore {
    AgentStore::new(paths::agent_dir())
}

fn secret_store() -> secrets::SecretStore {
    secrets::store(paths::agent_dir().join("secrets"))
}

pub(crate) fn config_view(cfg: &AgentConfig) -> AgentConfigView {
    let vault = secret_store();
    let models = cfg
        .models
        .iter()
        .map(|m| ModelView {
            config: m.clone(),
            has_key: vault.get(&secrets::model_key(&m.id)).ok().flatten().is_some(),
        })
        .collect();
    AgentConfigView {
        models,
        active_model: cfg.active_model.clone(),
        allow_commands: cfg.allow_commands,
        confirm_commands: cfg.confirm_commands,
        permission: cfg.permission_mode().as_str().to_string(),
        persona: cfg.persona.id().to_string(),
        personas: Persona::ALL
            .iter()
            .map(|p| PersonaView {
                id: p.id().to_string(),
                label: p.label().to_string(),
                summary: p.summary().to_string(),
            })
            .collect(),
        vault_backend: vault.backend().to_string(),
        skills: skills::list(&store()),
        scan_roots: skills::existing_roots(Some(store().root()))
            .into_iter()
            .map(|(p, label)| format!("{label}：{}", p.display()))
            .collect(),
        mcp: crate::mcp_stdio::view(cfg),
    }
}

// ---------------------------------------------------------------- 配置命令

#[tauri::command]
pub fn agent_config() -> AgentConfigView {
    config_view(&store().load())
}

/// 新增或修改模型。`key` 非空时一并写入凭据管理器 ——
/// 新增模型的 id 由后端生成，前端拿不到，所以必须一次调用完成。
#[tauri::command]
pub fn agent_save_model(
    model: ModelConfig,
    key: Option<String>,
) -> Result<AgentConfigView, String> {
    let model = model.normalized()?;
    if let Some(k) = key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        secret_store()
            .set(&secrets::model_key(&model.id), k)
            .map_err(|e| e.to_string())?;
    }
    let st = store();
    let mut cfg = st.load();
    match cfg.models.iter_mut().find(|m| m.id == model.id) {
        Some(slot) => *slot = model,
        None => cfg.models.push(model),
    }
    cfg.normalize_active();
    st.save(&cfg)?;
    Ok(config_view(&cfg))
}

#[tauri::command]
pub fn agent_delete_model(id: String) -> Result<AgentConfigView, String> {
    let st = store();
    let mut cfg = st.load();
    cfg.models.retain(|m| m.id != id);
    cfg.normalize_active();
    st.save(&cfg)?;
    // 一并清掉凭据，别把不用的 Key 留在系统里
    let _ = secret_store().delete(&secrets::model_key(&id));
    Ok(config_view(&cfg))
}

/// 拉取服务商可用模型列表。
///
/// 编辑已有模型时 `model_id` 用来取回已保存的 Key 与 BaseURL；
/// 新增模型还没保存时由前端直接传 `base_url` 与 `api_key`。
#[tauri::command]
pub async fn agent_fetch_models(
    base_url: Option<String>,
    model_id: Option<String>,
    api_key: Option<String>,
) -> Result<Vec<String>, String> {
    let saved = model_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .and_then(|id| store().load().models.into_iter().find(|m| m.id == id));
    let base = base_url
        .filter(|s| !s.trim().is_empty())
        .or_else(|| saved.as_ref().map(|m| m.base_url.clone()))
        .ok_or_else(|| "请先填写接口地址（BaseURL）。".to_string())?;
    let base = normalize_base_url(&base)?;
    let key = api_key
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .or_else(|| {
            saved
                .as_ref()
                .and_then(|m| secret_store().get(&secrets::model_key(&m.id)).ok().flatten())
        })
        .unwrap_or_default();
    fetch_models(&secrets::http_client(), &base, &key)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agent_set_key(id: String, key: String) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() {
        return Err("API Key 不能为空。".into());
    }
    secret_store()
        .set(&secrets::model_key(&id), key)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agent_set_active_model(id: String) -> Result<AgentConfigView, String> {
    let st = store();
    let mut cfg = st.load();
    if !cfg.models.iter().any(|m| m.id == id) {
        return Err(format!("找不到模型 {id}"));
    }
    cfg.active_model = Some(id);
    st.save(&cfg)?;
    Ok(config_view(&cfg))
}

/// 切换本机命令权限档位：auto = 允许执行且不逐条询问；ask = 允许执行但每条命令执行前询问。
#[tauri::command]
pub fn agent_set_permission(mode: String) -> Result<AgentConfigView, String> {
    let mode = PermissionMode::parse(&mode)
        .ok_or_else(|| "权限档位仅支持 auto（自动）或 ask（询问）。".to_string())?;
    let st = store();
    let mut cfg = st.load();
    cfg.set_permission_mode(mode);
    st.save(&cfg)?;
    Ok(config_view(&cfg))
}

/// 开关命令执行能力。这是「边界」的总闸，默认关闭。
#[tauri::command]
pub fn agent_set_options(
    allow_commands: bool,
    confirm_commands: bool,
) -> Result<AgentConfigView, String> {
    let st = store();
    let mut cfg = st.load();
    cfg.allow_commands = allow_commands;
    cfg.confirm_commands = confirm_commands;
    st.save(&cfg)?;
    Ok(config_view(&cfg))
}

/// 切换执业身份。
///
/// 只换视角与边界，不换能力：三种身份共用同一批只读诊断工具。
/// 切换后立即对下一次请求生效（system prompt 每轮重建），已在进行的会话不受影响。
#[tauri::command]
pub fn agent_set_persona(persona: String) -> Result<AgentConfigView, String> {
    let st = store();
    let mut cfg = st.load();
    cfg.persona = Persona::parse(&persona);
    st.save(&cfg)?;
    Ok(config_view(&cfg))
}

// ---------------------------------------------------------------- 技能命令

#[tauri::command]
pub fn agent_skills() -> Vec<Skill> {
    skills::list(&store())
}

#[tauri::command]
pub fn agent_scan_skills() -> Vec<SkillCandidate> {
    let st = store();
    let imported: Vec<String> = skills::list(&st).into_iter().map(|s| s.source).collect();
    // 项目目录按当前工作目录算，开发态是仓库根，发布态是安装目录
    let project = std::env::current_dir().ok();
    skills::scan_all(project.as_deref(), &imported)
}

#[tauri::command]
pub fn agent_import_skill(path: String) -> Result<Skill, String> {
    skills::import(&store(), std::path::Path::new(&path)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agent_set_skill_enabled(slug: String, enabled: bool) -> Result<Skill, String> {
    skills::set_enabled(&store(), &slug, enabled).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn agent_delete_skill(slug: String) -> Result<(), String> {
    skills::delete(&store(), &slug).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- 会话

fn session_store() -> SessionStore {
    SessionStore::new(paths::agent_dir().join("sessions"))
}

#[tauri::command]
pub fn agent_sessions() -> Vec<SessionSummary> {
    let store = session_store();
    let list = store.list();
    // 首次进入或全部删光时给一个空会话，前端不必处理「零会话」这个状态
    if list.is_empty() {
        let s = Session::empty(SessionStore::new_id());
        if store.save(&s).is_ok() {
            return vec![s.summary()];
        }
    }
    list
}

#[tauri::command]
pub fn agent_session_get(id: String) -> Result<Session, String> {
    session_store()
        .get(&id)
        .ok_or_else(|| format!("找不到会话 {id}"))
}

/// 新建会话并立即落盘：否则用户新建后没说话就切走，这个会话会凭空消失。
///
/// 已有空会话时直接复用：连点几次「新建」不该堆出一排「新对话」。
#[tauri::command]
pub fn agent_session_new() -> Result<Session, String> {
    let store = session_store();
    let empties: Vec<_> = store
        .list()
        .into_iter()
        .filter(|s| s.message_count == 0)
        .collect();
    if let Some(first) = empties.first() {
        // 只留一个空会话，其余删掉：列表里堆一排「新对话」没有意义
        for extra in empties.iter().skip(1) {
            let _ = store.delete(&extra.id);
        }
        if let Some(s) = store.get(&first.id) {
            return Ok(s);
        }
    }
    let s = Session::empty(SessionStore::new_id());
    store.save(&s).map_err(|e| e.to_string())?;
    Ok(s)
}

/// 整体覆盖保存一个会话（对话结束后调用一次）。
#[tauri::command]
pub fn agent_session_save(session: Session) -> Result<SessionSummary, String> {
    session_store()
        .save(&session)
        .map_err(|e| e.to_string())?;
    Ok(session.summary())
}

#[tauri::command]
pub fn agent_session_rename(id: String, title: String) -> Result<SessionSummary, String> {
    let s = session_store()
        .rename(&id, &title)
        .map_err(|e| e.to_string())?;
    Ok(s.summary())
}

#[tauri::command]
pub fn agent_session_delete(id: String) -> Result<Vec<SessionSummary>, String> {
    let store = session_store();
    store.delete(&id).map_err(|e| e.to_string())?;
    let list = store.list();
    if list.is_empty() {
        let s = Session::empty(SessionStore::new_id());
        store.save(&s).map_err(|e| e.to_string())?;
        return Ok(vec![s.summary()]);
    }
    Ok(list)
}

/// 把消息追加进会话并保存。与 `agent_session_save` 分开，
/// 是因为前端不必为了「记一条消息」而把整个会话回传一遍。
#[tauri::command]
pub fn agent_session_append(
    id: String,
    role: String,
    text: String,
    tools: Option<Vec<session::StoredTool>>,
) -> Result<SessionSummary, String> {
    let session_store = session_store();
    let mut s = session_store
        .get(&id)
        .unwrap_or_else(|| Session::empty(&id));
    // 记下首次对话用的模型：报告里要写清结论出自哪个模型
    if s.model.is_none() {
        s.model = store().load().active().map(model_label);
    }
    s.push(StoredMessage {
        role,
        text,
        tools: tools.unwrap_or_default(),
        at: Utc::now(),
    });
    session_store.save(&s).map_err(|e| e.to_string())?;
    Ok(s.summary())
}

// ---------------------------------------------------------------- 对话

#[tauri::command]
pub fn agent_cancel(state: tauri::State<'_, AgentState>) {
    state.cancel.store(true, Ordering::Relaxed);
}

#[tauri::command]
pub fn agent_confirm(state: tauri::State<'_, AgentState>, request_id: String, approved: bool) {
    if let Ok(mut pending) = state.pending.lock() {
        if let Some(tx) = pending.remove(&request_id) {
            let _ = tx.send(approved);
        }
    }
}

/// 发一轮对话。历史由前端持有并整体传上来，后端只在本次请求内追加工具消息。
#[tauri::command]
pub async fn agent_chat(
    app: AppHandle,
    state: tauri::State<'_, AgentState>,
    messages: Vec<ChatMessage>,
    module: Option<String>,
    reasoning_effort: Option<String>,
) -> Result<ChatReply, String> {
    if state.busy.swap(true, Ordering::SeqCst) {
        return Err("上一条消息还在处理中。".into());
    }
    state.reset();
    let result = run_chat(&app, &state, messages, module, reasoning_effort).await;
    state.busy.store(false, Ordering::SeqCst);
    result.map_err(|e| e.to_string())
}

async fn run_chat(
    app: &AppHandle,
    state: &AgentState,
    history: Vec<ChatMessage>,
    module: Option<String>,
    reasoning_effort: Option<String>,
) -> Result<ChatReply, AgentError> {
    let st = store();
    let cfg = st.load();
    let model = cfg
        .active()
        .cloned()
        .ok_or_else(|| AgentError::Config("还没有选择模型，请先在设置里添加并启用一个模型。".into()))?;
    let key = secret_store()
        .get(&secrets::model_key(&model.id))
        .map_err(|e| AgentError::Config(e.to_string()))?
        .ok_or_else(|| {
            AgentError::Config(format!("模型「{}」还没有配置 API Key。", model.name))
        })?;

    // 身份 + 该身份的内置技能 + 用户导入技能，一起进系统提示词
    let injection = skills::injection(&st, cfg.persona, skills::MAX_SKILL_CHARS);
    let mut system = prompt::system_prompt(&PromptCtx {
        persona: cfg.persona,
        module: module.as_deref(),
        allow_commands: cfg.allow_commands,
        builtin_skills: &injection.builtin,
        imported_skills: &injection.imported,
    });

    // 历史全量发出会在几十轮后撞上下文上限：按预算裁剪，并把「有省略」告诉模型，
    // 否则它会把缺失的上下文当成自己记得的内容继续编。
    let filtered: Vec<ChatMessage> = history
        .into_iter()
        .filter(|m| m.role != "system")
        .collect();
    let trimmed = qqhu_agent::trim_history(
        &filtered,
        qqhu_agent::budget_chars(model.context_window, model.max_tokens),
    );
    if trimmed.dropped > 0 {
        system.push_str(&format!(
            "\n\n【上下文提示】本次请求只携带了最近的部分对话，\
             较早的 {} 条消息因长度限制未发送。\
             如果用户提到你无法确认的此前细节，直接说明并请其补充，不要猜测或编造。",
            trimmed.dropped
        ));
    }

    let mut msgs = Vec::with_capacity(trimmed.messages.len() + 2);
    msgs.push(ChatMessage::system(system));
    msgs.extend(trimmed.messages);

    let tool_defs = tools::definitions(cfg.persona, cfg.allow_commands);
    let client = secrets::http_client();
    let mut spoken = String::new();

    for round in 0..MAX_ROUNDS {
        let turn = {
            let handle = app.clone();
            let cb = move |delta: &str| {
                let _ = handle.emit(DELTA_EVENT, delta);
            };
            qqhu_agent::stream_completion(
                &client,
                &model,
                &key,
                &msgs,
                &tool_defs,
                reasoning_effort.as_deref(),
                &state.cancel,
                &cb,
            )
            .await?
        };

        spoken.push_str(&turn.content);
        if turn.tool_calls.is_empty() {
            return Ok(ChatReply {
                content: spoken,
                rounds: round + 1,
                cancelled: false,
            });
        }

        // 模型要调工具：先把这条 assistant 消息原样回传，再逐个执行
        msgs.push(ChatMessage::assistant_with_tools(
            Some(turn.content).filter(|c| !c.is_empty()),
            turn.tool_calls.clone(),
        ));

        for call in &turn.tool_calls {
            if state.cancel.load(Ordering::Relaxed) {
                return Ok(ChatReply {
                    content: spoken,
                    rounds: round + 1,
                    cancelled: true,
                });
            }
            let outcome = run_tool(Some(app), state, &cfg, call).await;
            match &outcome {
                Ok(done) => {
                    let _ = app.emit(
                        TOOL_EVENT,
                        json!({
                            "id": call.id,
                            "name": call.function.name,
                            "status": "ok",
                            // 摘要用于标签与报告；完整输出只回给模型
                            "preview": done.summary,
                        }),
                    );
                    msgs.push(ChatMessage::tool_result(
                        call.id.clone(),
                        tools::truncate_output(&done.text, TOOL_OUTPUT_LIMIT),
                    ));
                }
                Err(e) => {
                    let _ = app.emit(
                        TOOL_EVENT,
                        json!({
                            "id": call.id,
                            "name": call.function.name,
                            "status": "error",
                            "preview": e,
                        }),
                    );
                    // 失败也要回填，让模型据此调整策略而不是重复同样的调用
                    msgs.push(ChatMessage::tool_result(
                        call.id.clone(),
                        format!("工具执行失败：{e}"),
                    ));
                }
            }
        }
    }

    Ok(ChatReply {
        content: format!(
            "{spoken}\n\n（已达到单轮工具调用上限 {MAX_ROUNDS} 次，先停在这里。可以让我继续。）"
        ),
        rounds: MAX_ROUNDS,
        cancelled: false,
    })
}

// ---------------------------------------------------------------- 工具执行

/// 一次工具执行的结果。
///
/// `text` 是回填给模型的完整输出，`summary` 是给人看的一句话 ——
/// 工具返回的 JSON 塞进对话标签和报告表格里没法读，摘要必须在这里生成。
///
/// MCP 服务端复用同一套执行逻辑：既走白名单校验，也能拿到结构化文本结果。
pub(crate) struct ToolOutcome {
    pub(crate) text: String,
    pub(crate) summary: String,
}

/// 执行一个工具调用。
///
/// `app` 为 `None` 表示无界面模式（MCP stdio 子进程）：此时没有确认弹窗可发，
/// 命令确认逻辑会在 [`run_command`] 内直接拒绝「询问」档的命令。
pub(crate) async fn run_tool(
    app: Option<&AppHandle>,
    state: &AgentState,
    cfg: &AgentConfig,
    call: &ToolCall,
) -> Result<ToolOutcome, String> {
    let args: Value = serde_json::from_str(&call.function.arguments)
        .map_err(|e| format!("参数不是合法 JSON：{e}"))?;

    // 白名单二次校验：运行时不依赖提示词，只认当前身份允许的工具
    let allowed = tools::allowed_tool_names(cfg.persona, cfg.allow_commands);
    if !allowed.contains(&call.function.name.as_str()) {
        return Err(format!(
            "工具 `{}` 在「{}」身份下未启用。",
            call.function.name,
            cfg.persona.label()
        ));
    }

    match call.function.name.as_str() {
        "subnet_calc" => {
            let ip = args
                .get("ip")
                .and_then(|v| v.as_str())
                .ok_or("缺少 ip 参数")?;
            let prefix = args
                .get("prefix_len")
                .and_then(|v| v.as_u64())
                .ok_or("缺少 prefix_len 参数")? as u8;
            let r = qqhu_core::calc_subnet(ip, Some(prefix), None).map_err(|e| e.to_string())?;
            let summary = format!(
                "{}，可用主机 {} 个（{} – {}）",
                r.network_cidr, r.usable_hosts, r.first_host, r.last_host
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&r).unwrap_or_default(),
                summary,
            })
        }
        "ping_host" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or("缺少 host 参数")?;
            let count = args
                .get("count")
                .and_then(|v| v.as_u64())
                .unwrap_or(5)
                .clamp(1, 10) as u32;
            let opts = qqhu_probe::PingOptions {
                count,
                ..Default::default()
            };
            let stats = qqhu_probe::ping_host(host, &opts)
                .await
                .map_err(|e| e.to_string())?;
            let summary = match stats.avg_ms {
                Some(avg) => format!(
                    "收到 {}/{}，丢包 {}，平均 {:.1} ms",
                    stats.received,
                    stats.attempted,
                    stats.lost,
                    avg
                ),
                None => format!(
                    "收到 {}/{}，全部超时（目标可能屏蔽 ICMP）",
                    stats.received, stats.attempted
                ),
            };
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&stats).unwrap_or_default(),
                summary,
            })
        }
        "trace_route" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or("缺少 host 参数")?;
            let hops = args
                .get("max_hops")
                .and_then(|v| v.as_u64())
                .unwrap_or(20)
                .clamp(1, 30) as u8;
            let opts = qqhu_probe::TraceOptions {
                max_hops: hops,
                ..Default::default()
            };
            let report = qqhu_probe::trace_route(host, &opts, |_| {})
                .await
                .map_err(|e| e.to_string())?;
            let answered = report.hops.iter().filter(|h| h.addr.is_some()).count();
            let summary = format!(
                "{} 跳，其中 {} 跳有响应，{}",
                report.hops.len(),
                answered,
                if report.completed {
                    "已到达目标"
                } else {
                    "未到达目标（被跳数限制或上游屏蔽 ICMP）"
                }
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                summary,
            })
        }
        "check_ssl" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or("缺少 host 参数")?;
            let port = args.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
            let target = if host.contains(':') || port == 443 {
                host.to_string()
            } else {
                format!("{host}:{port}")
            };
            let report = qqhu_probe::check_certificate(&target, Default::default())
                .await
                .map_err(|e| e)?;
            let summary = match report.chain.first() {
                Some(leaf) => format!(
                    "{}，{}，剩余 {} 天，主机名{}",
                    leaf.subject,
                    if report.trusted { "已信任" } else { "不受信任" },
                    leaf.days_remaining,
                    if report.hostname_matched { "匹配" } else { "不匹配" }
                ),
                None => format!("{} 未取到证书链", report.host),
            };
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                summary,
            })
        }
        "run_command" => {
            let text = run_command(app, state, cfg, &args).await?;
            let summary = tools::summarize_command(&text);
            Ok(ToolOutcome { text, summary })
        }
        "dns_lookup" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or("缺少 host 参数")?;
            let rtype = args
                .get("record_type")
                .and_then(|v| v.as_str())
                .unwrap_or("A");
            let qtype = qqhu_probe::dns_tool::qtype_of(rtype)
                .ok_or_else(|| format!("不支持的记录类型：{rtype}"))?;
            let resolvers = qqhu_probe::dns_tool::default_resolvers();
            let (label, _, ip) = resolvers.first().ok_or("没有可用的 DNS 解析器")?;
            let res = qqhu_probe::dns_tool::query_one(
                label,
                *ip,
                host.trim(),
                qtype,
                std::time::Duration::from_millis(3000),
            )
            .await;
            let summary = format!(
                "{} {}：{} 条记录，{}，{:.1} ms",
                host,
                rtype.to_ascii_uppercase(),
                res.answers.len(),
                res.rcode,
                res.elapsed_ms
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&res).unwrap_or_default(),
                summary,
            })
        }
        "local_connections" => {
            let scope = args
                .get("scope")
                .and_then(|v| v.as_str())
                .unwrap_or("all");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 200) as usize;
            let view = tokio::task::spawn_blocking(crate::connections::collect_view)
                .await
                .map_err(|e| format!("采集本机连接失败：{e}"))?;
            let filtered: Vec<_> = view
                .connections
                .iter()
                .filter(|c| match scope {
                    "listening" => crate::connections::is_listening_like(c),
                    "active" => !crate::connections::is_listening_like(c),
                    _ => true,
                })
                .cloned()
                .collect();
            let listening = filtered
                .iter()
                .filter(|c| crate::connections::is_listening_like(c))
                .count();
            let active = filtered.len() - listening;
            let shown: Vec<_> = filtered.into_iter().take(limit).collect();
            let summary = format!(
                "共 {} 条（监听 {}，活动 {}），返回前 {} 条",
                listening + active,
                listening,
                active,
                shown.len()
            );
            let text = serde_json::to_string_pretty(&json!({
                "collectedAt": view.collected_at,
                "warnings": view.warnings,
                "connections": shown,
            }))
            .unwrap_or_default();
            Ok(ToolOutcome { text, summary })
        }
        "mtu_probe" => {
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .ok_or("缺少 host 参数")?;
            let opts = qqhu_probe::MtuOptions {
                timeout: std::time::Duration::from_millis(1200),
                ..Default::default()
            };
            let report = qqhu_probe::probe_path_mtu(host, &opts)
                .await
                .map_err(|e| e.to_string())?;
            let summary = format!(
                "路径 MTU 约 {}（目标 {}）{}",
                report.path_mtu,
                report.resolved_ip,
                if report.uncertain { "，结果存在丢包不确定" } else { "" }
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                summary,
            })
        }
        "host_network_info" => {
            let info = crate::netinfo::host_network_info();
            let summary = format!(
                "主机 {}，{} 个接口，默认网关 {}",
                info.hostname,
                info.interfaces.len(),
                info.default_gateway.as_deref().unwrap_or("无")
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&info).unwrap_or_default(),
                summary,
            })
        }
        "host_system_info" => {
            let status = tokio::task::spawn_blocking(qqhu_sys::system_status)
                .await
                .map_err(|e| format!("采集系统状态失败：{e}"))?;
            let summary = format!(
                "{} 核，CPU {:.1}%，内存 {:.1}/{:.1} GiB，运行 {} 小时，进程 {} 个",
                status.cpu_count,
                status.cpu_usage_percent,
                status.used_memory as f64 / 1024.0 / 1024.0 / 1024.0,
                status.total_memory as f64 / 1024.0 / 1024.0 / 1024.0,
                status.uptime_secs / 3600,
                status.process_count
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&status).unwrap_or_default(),
                summary,
            })
        }
        "ip_scan" => {
            let cidr = args
                .get("cidr")
                .and_then(|v| v.as_str())
                .ok_or("缺少 cidr 参数")?;
            let scope = qqhu_core::parse_scan_scope(cidr, 256).map_err(|e| e.to_string())?;
            if scope.len() > 256 {
                return Err(format!(
                    "通过 Agent 执行的 IP 扫描上限为 256 个地址（本次 {} 个），更大范围请使用左侧「IP 扫描」模块。",
                    scope.len()
                ));
            }
            let mut opts = qqhu_probe::IpScanOptions::default();
            opts.count = 1;
            if let Some(p) = args.get("tcp_port").and_then(|v| v.as_u64()) {
                if (1..=65535).contains(&p) {
                    opts.tcp_fallback_ports = vec![p as u16];
                }
            }
            let cancel = Arc::new(AtomicBool::new(false));
            let report = qqhu_probe::scan_scope(cidr, &scope, &opts, cancel, |_| {})
                .await
                .map_err(|e| e.to_string())?;
            let alive: Vec<Value> = report
                .hosts
                .iter()
                .filter(|h| h.alive)
                .map(|h| {
                    json!({
                        "ip": h.ip,
                        "method": h.method,
                        "rttMs": h.rtt_ms,
                        "openPort": h.open_port,
                    })
                })
                .collect();
            let summary = format!(
                "{} 个地址，存活 {} 台{}",
                report.total,
                report.alive_count,
                if report.cancelled { "（已取消）" } else { "" }
            );
            let text = serde_json::to_string_pretty(&json!({
                "input": report.input,
                "total": report.total,
                "aliveCount": report.alive_count,
                "hosts": alive,
            }))
            .unwrap_or_default();
            Ok(ToolOutcome { text, summary })
        }
        "mac_scan" => {
            let oui = qqhu_core::OuiDb::builtin();
            let opts = qqhu_probe::MacScanOptions::default();
            let cancel = Arc::new(AtomicBool::new(false));
            let report = qqhu_probe::run_mac_scan(&opts, &oui, cancel, |_| {})
                .await
                .map_err(|e| e)?;
            let summary = format!(
                "ARP 条目 {} 条，其中在线 {} 条",
                report.entries.len(),
                report.entries.iter().filter(|e| e.alive == Some(true)).count()
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                summary,
            })
        }
        "web_exposure" => {
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .ok_or("缺少 target 参数")?;
            let rep = qqhu_probe::webcheck::check_exposure(target, 8000)
                .await
                .map_err(|e| e)?;
            let high = rep.findings.iter().filter(|f| f.severity == "high").count();
            let summary = format!(
                "HTTP {}，发现 {} 项（高危 {}），技术指纹 {} 个，敏感路径命中 {} 个",
                rep.status,
                rep.findings.len(),
                high,
                rep.tech.len(),
                rep.paths.iter().filter(|p| p.interesting).count()
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&rep).unwrap_or_default(),
                summary,
            })
        }
        "subdomain_enum" => {
            let domain = args
                .get("domain")
                .and_then(|v| v.as_str())
                .ok_or("缺少 domain 参数")?;
            let rep = qqhu_probe::subdomain::enumerate(domain, 8000)
                .await
                .map_err(|e| e)?;
            let summary = format!(
                "{}：发现 {} 个子域（DNS 探测 {} 个前缀）{}",
                rep.domain,
                rep.entries.len(),
                rep.dns_probed,
                rep.crt_error
                    .as_ref()
                    .map(|e| format!("；crt.sh 查询失败：{e}"))
                    .unwrap_or_default()
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&rep).unwrap_or_default(),
                summary,
            })
        }
        "baseline_checklist" => {
            let fw = args
                .get("framework")
                .and_then(|v| v.as_str())
                .unwrap_or("djbh");
            let items = qqhu_core::items_for(fw);
            let summary = format!(
                "{} 共 {} 项核查条目",
                if fw == "iso27001" { "ISO 27001:2022 附录 A" } else { "等保 2.0 三级" },
                items.len()
            );
            Ok(ToolOutcome {
                text: serde_json::to_string_pretty(&items).unwrap_or_default(),
                summary,
            })
        }
        other => Err(format!("未知工具：{other}")),
    }
}

/// 执行白名单内的只读命令。先过白名单，再要用户确认，最后才 spawn。
///
/// `app` 为 `None`（MCP stdio 子进程）时没有界面可弹确认框：
/// 「询问」档直接拒绝，「自动」档照常执行。
async fn run_command(
    app: Option<&AppHandle>,
    state: &AgentState,
    cfg: &AgentConfig,
    args: &Value,
) -> Result<String, String> {
    if !cfg.allow_commands {
        return Err("命令执行未开启，无法执行系统命令。".into());
    }
    let program = args
        .get("program")
        .and_then(|v| v.as_str())
        .ok_or("缺少 program 参数")?;
    let raw_args: Vec<String> = args
        .get("args")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let (program, cmd_args) = tools::validate_command(program, &raw_args)?;

    if cfg.confirm_commands {
        let Some(app) = app else {
            return Err(
                "本机命令权限为「询问」，无界面模式下无法逐条确认，已拒绝执行；请在桌面端把权限切换为「自动」。"
                    .into(),
            );
        };
        let request_id = format!("cmd-{}", uuid::Uuid::new_v4().simple());
        let (tx, mut rx) = tokio::sync::oneshot::channel::<bool>();
        if let Ok(mut pending) = state.pending.lock() {
            pending.insert(request_id.clone(), tx);
        }
        let _ = app.emit(
            CONFIRM_EVENT,
            json!({ "id": request_id, "program": program, "args": cmd_args }),
        );

        // 等待期间必须同时盯住取消信号：只等超时的话，用户点「停止」
        // 或刷新页面后，这次对话会一直占着 busy 到 120 秒。
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(CONFIRM_TIMEOUT_SECS);
        let approved = loop {
            tokio::select! {
                r = &mut rx => break matches!(r, Ok(true)),
                _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => {
                    if state.cancel.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline {
                        break false;
                    }
                }
            }
        };
        if !approved {
            if let Ok(mut pending) = state.pending.lock() {
                pending.remove(&request_id);
            }
            return Err("用户拒绝执行该命令。".into());
        }
    }

    run_process(&program, &cmd_args).await
}

async fn run_process(program: &str, args: &[String]) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    // Windows 下不要弹控制台窗口
    #[cfg(windows)]
    {
        #[allow(unused_imports)]
        use std::os::windows::process::CommandExt;
        #[allow(unused_unsafe)]
        unsafe {
            cmd.creation_flags(0x0800_0000);
        }
    }

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(COMMAND_TIMEOUT_SECS),
        cmd.output(),
    )
    .await
    .map_err(|_| format!("命令执行超时（{COMMAND_TIMEOUT_SECS} 秒）。"))?
    .map_err(|e| format!("启动命令失败：{e}"))?;

    // Windows 控制台程序默认是 ANSI 代码页，这里按本地编码解码更接近用户看到的
    let stdout = decode_output(&output.stdout);
    let stderr = decode_output(&output.stderr);
    let mut text = String::new();
    if !stdout.trim().is_empty() {
        text.push_str(&stdout);
    }
    if !stderr.trim().is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str("[stderr]\n");
        text.push_str(&stderr);
    }
    if text.trim().is_empty() {
        text = format!("（命令无输出，退出码 {}）", output.status.code().unwrap_or(-1));
    }
    Ok(text)
}

/// 优先按 UTF-8 解码，失败再按 GBK 解（中文 Windows 的控制台输出是 CP936）。
///
/// 早先用 `from_utf8_lossy` 兜底，结果中文全变成 `?` —— 工具输出会原样进
/// 对话与导出的报告，乱码等于把这条记录作废，所以按真正的编码解一次。
fn decode_output(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (text, _, _) = encoding_rs::GBK.decode(bytes);
            text.into_owned()
        }
    }
}

/// 供「关于」页或调试用的简单状态。
#[tauri::command]
pub fn agent_status() -> Value {
    let cfg = store().load();
    json!({
        "models": cfg.models.len(),
        "active": cfg.active_model,
        "allowCommands": cfg.allow_commands,
        "skills": skills::list(&store()).len(),
        "checkedAt": Utc::now().to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_prefers_utf8() {
        assert_eq!(decode_output("中文".as_bytes()), "中文");
    }

    #[test]
    fn decode_never_panics_on_invalid_bytes() {
        let raw = [0xff, 0xfe, 0x41];
        assert!(!decode_output(&raw).is_empty());
    }

    #[test]
    fn decodes_gbk_console_output() {
        // Windows 中文控制台输出的「字节=32 时间<1ms」片段（GBK 编码）
        let gbk = [
            0xd7, 0xd6, 0xbd, 0xda, 0x3d, 0x33, 0x32, 0x20, 0xca, 0xb1, 0xbc, 0xe4, 0x3c, 0x31,
            0x6d, 0x73,
        ];
        let text = decode_output(&gbk);
        assert!(text.contains("字节=32"), "GBK 应解成中文，实际：{text}");
        assert!(text.contains("时间<1ms"), "实际：{text}");
        assert!(!text.contains('?'), "不应出现替换字符");
    }

    #[test]
    fn keeps_utf8_when_valid() {
        assert_eq!(decode_output("中文输出".as_bytes()), "中文输出");
    }
}

/// 模型在报告/日志里的显示名：`DeepSeek V3（deepseek-chat）`。
fn model_label(m: &ModelConfig) -> String {
    if m.name.trim().is_empty() {
        m.model.clone()
    } else {
        format!("{}（{}）", m.name, m.model)
    }
}

/// 导出会话报告，返回 Markdown 路径。
///
/// 空会话直接拒绝：导出一份没有内容的报告，只会让人以为程序出了问题。
#[tauri::command]
pub fn agent_session_export(id: String) -> Result<String, String> {
    let session = session_store()
        .get(&id)
        .ok_or_else(|| format!("找不到会话 {id}"))?;
    if session.messages.is_empty() {
        return Err("这个会话还没有对话内容，先问一句再导出。".into());
    }

    let info = crate::commands::build_app_info();
    let ctx = qqhu_agent::ReportContext {
        model: session
            .model
            .clone()
            .or_else(|| store().load().active().map(model_label))
            .unwrap_or_else(|| "（未记录）".to_string()),
        version: info.version,
        hostname: info.hostname,
        os: info.os_summary,
        report_dir: Default::default(),
    };
    let path = qqhu_agent::export_report(&session, &ctx, &paths::agent_report_dir())
        .map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().to_string())
}
