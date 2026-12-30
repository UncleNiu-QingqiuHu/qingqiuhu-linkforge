//! 模型接入配置与持久化。
//!
//! 只支持 OpenAI 兼容协议（`POST {base}/chat/completions`），这一套覆盖了
//! DeepSeek、Kimi、通义千问、智谱、硅基流动、vLLM、Ollama 等绝大多数服务，
//! 也包含 OpenAI 本身。少一层协议适配，换来的是一处配置即可对接。

use crate::persona::Persona;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 自定义 max_tokens 的上限保护：部分服务按 max_tokens 直接拒绝超大值，填错会整轮失败。
pub const MAX_TOKENS_LIMIT: u32 = 32768;
/// 上下文窗口的校验范围：下限覆盖小模型，上限防止误填天文数字导致请求体过大。
pub const CONTEXT_WINDOW_MIN: u32 = 8_000;
pub const CONTEXT_WINDOW_MAX: u32 = 4_000_000;
/// 新模型与旧配置缺省时的上下文窗口：默认 600k。
pub const DEFAULT_CONTEXT_WINDOW: u32 = 600_000;
/// 思考强度四档，取值与 OpenAI 兼容接口的 `reasoning_effort` 对齐。
pub const REASONING_EFFORTS: [&str; 4] = ["low", "medium", "high", "xhigh"];
/// 模型默认思考强度：中。
pub const DEFAULT_REASONING_EFFORT: &str = "medium";

fn default_context_window() -> Option<u32> {
    Some(DEFAULT_CONTEXT_WINDOW)
}

fn default_reasoning_effort() -> String {
    DEFAULT_REASONING_EFFORT.to_string()
}

fn default_true() -> bool {
    true
}

/// 本机命令权限档位：自动 = 允许执行且不逐条询问；询问 = 允许执行但每条命令都要确认。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionMode {
    Auto,
    Ask,
}

impl PermissionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PermissionMode::Auto => "auto",
            PermissionMode::Ask => "ask",
        }
    }

    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(PermissionMode::Auto),
            "ask" => Some(PermissionMode::Ask),
            _ => None,
        }
    }
}

/// 一条模型配置。**不含 API Key** —— Key 存在系统凭据管理器里，按 `id` 关联。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ModelConfig {
    pub id: String,
    /// 展示名，用户自己起，如「DeepSeek 生产」
    pub name: String,
    /// 形如 `https://api.deepseek.com/v1`
    pub base_url: String,
    /// 形如 `deepseek-chat`
    pub model: String,
    /// 输出上限。`None` 表示跟随模型（请求里不带 max_tokens，由服务端按模型能力决定）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// 上下文窗口（token）。`None` 表示跟随模型；缺省按 600k 处理。
    /// 不跳过空值序列化：显式选「跟随模型」时写 null，避免下次加载又回到默认 600k。
    #[serde(default = "default_context_window")]
    pub context_window: Option<u32>,
    /// 思考强度：low / medium / high / xhigh，默认 medium（中）。
    #[serde(default = "default_reasoning_effort")]
    pub reasoning_effort: String,
}

impl ModelConfig {
    /// 校验并归一化。返回的副本里 base_url 已去掉尾部斜杠。
    pub fn normalized(&self) -> Result<Self, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("请填写模型名称（展示用）。".into());
        }
        let model = self.model.trim();
        if model.is_empty() {
            return Err("请填写模型 ID，例如 deepseek-chat。".into());
        }
        let base_url = normalize_base_url(&self.base_url)?;
        if let Some(max) = self.max_tokens {
            if !(1..=MAX_TOKENS_LIMIT).contains(&max) {
                return Err(format!("max_tokens 需在 1–{MAX_TOKENS_LIMIT} 之间，或选择跟随模型。"));
            }
        }
        if let Some(ctx) = self.context_window {
            if !(CONTEXT_WINDOW_MIN..=CONTEXT_WINDOW_MAX).contains(&ctx) {
                return Err(format!(
                    "上下文窗口需在 {CONTEXT_WINDOW_MIN}–{CONTEXT_WINDOW_MAX} token 之间，或选择跟随模型。"
                ));
            }
        }
        let effort = self.reasoning_effort.trim().to_ascii_lowercase();
        let effort = if effort.is_empty() {
            DEFAULT_REASONING_EFFORT.to_string()
        } else if REASONING_EFFORTS.contains(&effort.as_str()) {
            effort
        } else {
            return Err("思考强度仅支持 low / medium / high / xhigh（低 / 中 / 高 / 极致）。".into());
        };
        Ok(Self {
            id: if self.id.trim().is_empty() {
                new_id()
            } else {
                self.id.clone()
            },
            name: name.to_string(),
            base_url,
            model: model.to_string(),
            max_tokens: self.max_tokens,
            context_window: self.context_window,
            reasoning_effort: effort,
        })
    }

    /// 补全后的对话接口地址。
    pub fn chat_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{base}/chat/completions")
        }
    }
}

/// 由 BaseURL 推导模型列表接口：`{base}/models`。
/// 用户可能直接填了完整的 `/chat/completions` 地址，这里先把它退回到根路径。
pub fn models_url(base_url: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    match base.strip_suffix("/chat/completions") {
        Some(root) => format!("{root}/models"),
        None => format!("{base}/models"),
    }
}

/// 校验 BaseURL：必须 https（本地回环允许 http，便于接 Ollama / vLLM）。
pub fn normalize_base_url(input: &str) -> Result<String, String> {
    let raw = input.trim().trim_end_matches('/');
    if raw.is_empty() {
        return Err("请填写接口地址（BaseURL）。".into());
    }
    let lower = raw.to_ascii_lowercase();
    let is_https = lower.starts_with("https://");
    let is_loopback_http = lower.starts_with("http://localhost")
        || lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://[::1]");
    if !is_https && !is_loopback_http {
        return Err("接口地址必须是 https://（本机 localhost 可用 http://）。".into());
    }
    if lower.contains(' ') {
        return Err("接口地址不能包含空格。".into());
    }
    Ok(raw.to_string())
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// MCP 服务配置：是否允许外部 Agent 通过 MCP（stdio 子进程）调用本工具的只读诊断能力。
/// 默认关闭，由用户在设置页自行开启。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct McpConfig {
    /// 是否开启 MCP 服务（默认关闭；关闭时 `--mcp-stdio` 只返回未开启错误）
    #[serde(default)]
    pub enabled: bool,
}

/// 全局配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentConfig {
    #[serde(default)]
    pub models: Vec<ModelConfig>,
    /// 当前使用的模型 id
    #[serde(default)]
    pub active_model: Option<String>,
    /// 是否允许 Agent 调用本机命令（自动 / 询问两档都允许，默认开启）
    #[serde(default)]
    pub allow_commands: bool,
    /// 每条命令执行前是否要用户确认（默认开启，对应「询问」档）
    #[serde(default = "default_true")]
    pub confirm_commands: bool,
    /// 当前执业身份（默认网络管理）
    #[serde(default)]
    pub persona: Persona,
    /// 被停用的内置技能 slug。内置技能编译在二进制里，
    /// 启停状态只能落在配置里 —— 不另建状态文件，避免两处真值。
    #[serde(default)]
    pub disabled_builtin: Vec<String>,
    /// MCP 服务开关（默认关闭）
    #[serde(default)]
    pub mcp: McpConfig,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            models: Vec::new(),
            active_model: None,
            // 默认「询问」档：允许调用白名单命令，但每条执行前都要确认
            allow_commands: true,
            confirm_commands: true,
            persona: Persona::default(),
            disabled_builtin: Vec::new(),
            mcp: McpConfig::default(),
        }
    }
}

impl AgentConfig {
    /// 当前权限档位：由两个布尔量推导，不另存字段，避免两处真值。
    pub fn permission_mode(&self) -> PermissionMode {
        if self.confirm_commands {
            PermissionMode::Ask
        } else {
            PermissionMode::Auto
        }
    }

    /// 切换权限档位：两档都允许执行本机命令，区别只在执行前是否逐条确认。
    pub fn set_permission_mode(&mut self, mode: PermissionMode) {
        self.allow_commands = true;
        self.confirm_commands = matches!(mode, PermissionMode::Ask);
    }

    /// 该内置技能是否被用户停用。
    pub fn builtin_disabled(&self, slug: &str) -> bool {
        self.disabled_builtin.iter().any(|s| s == slug)
    }

    /// 设置内置技能启停，幂等。
    pub fn set_builtin_enabled(&mut self, slug: &str, enabled: bool) {
        self.disabled_builtin.retain(|s| s != slug);
        if !enabled {
            self.disabled_builtin.push(slug.to_string());
        }
    }

    pub fn active(&self) -> Option<&ModelConfig> {
        let id = self.active_model.as_ref()?;
        self.models.iter().find(|m| &m.id == id)
    }

    /// 删除模型后把 active 指向第一个可用项，避免界面停在已删模型上。
    pub fn normalize_active(&mut self) {
        let ok = self
            .active_model
            .as_ref()
            .map(|id| self.models.iter().any(|m| &m.id == id))
            .unwrap_or(false);
        if !ok {
            self.active_model = self.models.first().map(|m| m.id.clone());
        }
    }
}

/// 配置文件读写。目录布局：`<安装目录>/agent/config.json`。
pub struct AgentStore {
    root: PathBuf,
}

impl AgentStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    pub fn skills_dir(&self) -> PathBuf {
        self.root.join("skills")
    }

    /// 读配置。文件不存在或损坏时返回默认值 —— 配置坏了不该让整个模块打不开。
    pub fn load(&self) -> AgentConfig {
        let Ok(text) = std::fs::read_to_string(self.config_path()) else {
            return AgentConfig::default();
        };
        let mut cfg: AgentConfig = serde_json::from_str(&text).unwrap_or_default();
        cfg.normalize_active();
        // 旧版只有「允许执行 / 逐条询问」两个勾选，没有权限档位；
        // 新版只有自动与询问两档，未开启命令的旧配置统一迁移到「询问」。
        if !cfg.allow_commands {
            cfg.set_permission_mode(PermissionMode::Ask);
        }
        cfg
    }

    pub fn save(&self, cfg: &AgentConfig) -> Result<(), String> {
        std::fs::create_dir_all(&self.root).map_err(|e| format!("创建配置目录失败：{e}"))?;
        let text = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败：{e}"))?;
        std::fs::write(self.config_path(), text).map_err(|e| format!("写入配置失败：{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> ModelConfig {
        ModelConfig {
            id: "m1".into(),
            name: "DeepSeek".into(),
            base_url: "https://api.deepseek.com/v1/".into(),
            model: "deepseek-chat".into(),
            max_tokens: Some(2048),
            context_window: Some(DEFAULT_CONTEXT_WINDOW),
            reasoning_effort: "medium".into(),
        }
    }

    #[test]
    fn normalizes_trailing_slash() {
        let m = model().normalized().unwrap();
        assert_eq!(m.base_url, "https://api.deepseek.com/v1");
        assert_eq!(m.chat_url(), "https://api.deepseek.com/v1/chat/completions");
    }

    #[test]
    fn accepts_full_endpoint_without_duplicating() {
        let mut m = model();
        m.base_url = "https://api.example.com/v1/chat/completions".into();
        assert_eq!(
            m.normalized().unwrap().chat_url(),
            "https://api.example.com/v1/chat/completions"
        );
    }

    #[test]
    fn rejects_plain_http_except_loopback() {
        let mut m = model();
        m.base_url = "http://api.deepseek.com/v1".into();
        assert!(m.normalized().is_err());
        m.base_url = "http://localhost:11434/v1".into();
        assert!(m.normalized().is_ok());
        m.base_url = "http://127.0.0.1:8000/v1".into();
        assert!(m.normalized().is_ok());
    }

    #[test]
    fn rejects_empty_name_and_model() {
        let mut m = model();
        m.name = "  ".into();
        assert!(m.normalized().is_err());
        let mut m = model();
        m.model = "".into();
        assert!(m.normalized().is_err());
    }

    #[test]
    fn validates_token_context_and_effort_bounds() {
        let mut m = model();
        m.max_tokens = Some(0);
        assert!(m.normalized().is_err());
        m.max_tokens = Some(MAX_TOKENS_LIMIT + 1);
        assert!(m.normalized().is_err());
        // None = 跟随模型，始终合法
        m.max_tokens = None;
        assert!(m.normalized().is_ok());
        // 上下文窗口：None 合法，超出范围拒绝
        let mut m = model();
        m.context_window = Some(300_000);
        assert!(m.normalized().is_ok());
        m.context_window = Some(CONTEXT_WINDOW_MIN - 1);
        assert!(m.normalized().is_err());
        m.context_window = Some(CONTEXT_WINDOW_MAX + 1);
        assert!(m.normalized().is_err());
        // 思考强度：大小写归一化，空值回落中档，未知值拒绝
        let mut m = model();
        m.reasoning_effort = " HIGH ".into();
        assert_eq!(m.normalized().unwrap().reasoning_effort, "high");
        m.reasoning_effort = "".into();
        assert_eq!(m.normalized().unwrap().reasoning_effort, "medium");
        m.reasoning_effort = "ultra".into();
        assert!(m.normalized().is_err());
    }

    #[test]
    fn context_window_defaults_to_600k_and_null_round_trips() {
        // 旧配置没有 contextWindow：按 600k 默认；没有 reasoningEffort：默认中
        let legacy: ModelConfig = serde_json::from_value(serde_json::json!({
            "id": "m1",
            "name": "DeepSeek",
            "baseUrl": "https://api.deepseek.com/v1",
            "model": "deepseek-chat",
            "maxTokens": 4096,
            "temperature": 0.3
        }))
        .unwrap();
        assert_eq!(legacy.max_tokens, Some(4096));
        assert_eq!(legacy.context_window, Some(600_000));
        assert_eq!(legacy.reasoning_effort, "medium");

        // 显式跟随模型（None）序列化为 null，重新加载后不能又变回 600k
        let mut follow = model();
        follow.context_window = None;
        let json = serde_json::to_value(&follow).unwrap();
        assert!(json.get("contextWindow").is_some_and(|v| v.is_null()));
        let back: ModelConfig = serde_json::from_value(json).unwrap();
        assert_eq!(back.context_window, None);
    }

    #[test]
    fn max_tokens_none_omits_field_and_follows_model() {
        let mut m = model();
        m.max_tokens = None;
        let json = serde_json::to_value(&m.normalized().unwrap()).unwrap();
        assert!(json.get("maxTokens").is_none());
        // 没有 maxTokens 字段的配置按跟随模型处理
        let follow: ModelConfig = serde_json::from_value(serde_json::json!({
            "id": "m2",
            "name": "Kimi",
            "baseUrl": "https://api.moonshot.cn/v1",
            "model": "moonshot-v1-8k"
        }))
        .unwrap();
        assert_eq!(follow.max_tokens, None);
    }

    #[test]
    fn models_url_derives_from_base_or_full_endpoint() {
        assert_eq!(
            models_url("https://api.deepseek.com/v1/"),
            "https://api.deepseek.com/v1/models"
        );
        assert_eq!(
            models_url("https://api.deepseek.com/v1/chat/completions"),
            "https://api.deepseek.com/v1/models"
        );
    }

    #[test]
    fn config_round_trip_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path());
        let mut cfg = store.load();
        assert!(cfg.models.is_empty());
        // 默认「询问」档：允许执行白名单命令，但每条执行前确认
        assert!(cfg.allow_commands);
        assert!(cfg.confirm_commands);
        assert_eq!(cfg.permission_mode(), PermissionMode::Ask);

        // 切到自动档：允许执行且不再逐条确认
        cfg.set_permission_mode(PermissionMode::Auto);
        assert!(cfg.allow_commands);
        assert!(!cfg.confirm_commands);
        assert_eq!(cfg.permission_mode(), PermissionMode::Auto);

        cfg.models.push(model());
        cfg.active_model = None;
        store.save(&cfg).unwrap();

        let loaded = store.load();
        assert_eq!(loaded.models.len(), 1);
        // 未指定 active 时自动指向唯一的模型
        assert_eq!(loaded.active_model.as_deref(), Some("m1"));
        assert_eq!(loaded.permission_mode(), PermissionMode::Auto);
    }

    #[test]
    fn legacy_disabled_commands_migrate_to_ask_mode() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path());
        std::fs::create_dir_all(store.root()).unwrap();
        let legacy = serde_json::json!({
            "models": [],
            "allowCommands": false,
            "confirmCommands": true
        });
        std::fs::write(store.config_path(), legacy.to_string()).unwrap();
        let cfg = store.load();
        assert!(cfg.allow_commands);
        assert!(cfg.confirm_commands);
        assert_eq!(cfg.permission_mode(), PermissionMode::Ask);
        assert_eq!(PermissionMode::parse(" AUTO "), Some(PermissionMode::Auto));
        assert_eq!(PermissionMode::parse("ask"), Some(PermissionMode::Ask));
        assert_eq!(PermissionMode::parse("other"), None);
    }

    #[test]
    fn corrupt_config_falls_back_to_default() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path());
        std::fs::create_dir_all(store.root()).unwrap();
        std::fs::write(store.config_path(), "{ not json").unwrap();
        assert!(store.load().models.is_empty());
    }

    #[test]
    fn normalize_active_drops_missing_model() {
        let mut cfg = AgentConfig {
            models: vec![model()],
            active_model: Some("gone".into()),
            ..Default::default()
        };
        cfg.normalize_active();
        assert_eq!(cfg.active_model.as_deref(), Some("m1"));
    }

    #[test]
    fn mcp_defaults_to_disabled_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path());

        // 旧配置没有 mcp 字段：默认关闭
        std::fs::create_dir_all(store.root()).unwrap();
        std::fs::write(store.config_path(), "{}").unwrap();
        assert!(!store.load().mcp.enabled);
        assert!(!AgentConfig::default().mcp.enabled);

        // 用户开启后落盘，重新加载保持开启
        let mut cfg = store.load();
        cfg.mcp.enabled = true;
        store.save(&cfg).unwrap();
        assert!(store.load().mcp.enabled);
    }
}
