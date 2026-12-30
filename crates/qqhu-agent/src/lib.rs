//! 青丘湖Linkforge —— AI Agent 支撑层。
//!
//! 分层：
//! - [`config`]：模型接入配置（OpenAI 兼容），不存 API Key
//! - [`persona`]：执业身份（网络管理 / 运维 / 白帽子），决定视角与边界
//! - [`secrets`]：API Key 走系统凭据管理器
//! - [`skills`]：内置身份技能 + 扫描/导入/启停外部技能
//! - [`prompt`]：角色与边界，系统提示词的唯一来源
//! - [`chat`]：流式对话与工具调用协议
//! - [`tools`]：工具定义与命令白名单（执行在应用层）
//! - [`mcp`]：MCP 服务端协议层，把只读诊断工具开放给外部 Agent
//! - [`context`]：按预算裁剪历史（长会话不撞上下文上限）
//! - [`session`]：对话历史落盘（一个会话一个文件，不维护全局索引）
//! - [`report`]：把会话导成可交付的 Markdown 报告
//!
//! 这一层刻意不依赖 Tauri：所有逻辑都能直接跑单测，界面只是它的调用方。

pub mod chat;
pub mod config;
pub mod context;
pub mod mcp;
pub mod persona;
pub mod prompt;
pub mod report;
pub mod secrets;
pub mod session;
pub mod skills;
pub mod tools;

pub use chat::{stream_completion, ChatMessage, ToolCall, TurnResult};
pub use config::{AgentConfig, AgentStore, ModelConfig};
pub use context::{budget_chars, trim_history, Trimmed, DEFAULT_BUDGET_CHARS};
pub use persona::Persona;
pub use secrets::SecretStore;
pub use report::{export as export_report, render as render_report, ReportContext};
pub use session::{Session, SessionStore, SessionSummary, StoredMessage, StoredTool};

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("{0}")]
    Config(String),

    #[error("{0}")]
    Skill(String),

    #[error("{0}")]
    Http(String),

    #[error("模型返回错误：{0}")]
    Api(String),

    #[error("已取消")]
    Cancelled,
}
