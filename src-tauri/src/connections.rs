//! 本机端口与活动连接 IPC：采集连接表并用端口知识库补齐服务名称与说明。
//!
//! 采集逻辑在 `qqhu-sys::conn`，这里只负责服务名补全、时间戳与 Tauri 命令包装；
//! 全程只读，不提供结束进程或关闭连接的写操作。

use qqhu_sys::{ConnectionSnapshot, LocalConnection};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalConnectionsView {
    pub collected_at: String,
    pub supported: bool,
    pub warnings: Vec<String>,
    pub connections: Vec<LocalConnection>,
}

/// 判断一条连接是否属于「监听 / 绑定」类：TCP LISTEN 或未指定远端的 UDP。
pub fn is_listening_like(c: &LocalConnection) -> bool {
    c.state == "LISTEN" || (c.protocol.starts_with("udp") && c.remote_port.is_none())
}

/// 采集并补齐服务名称：监听类按本地端口查知识库，活动连接按远端端口查知识库。
pub fn collect_view() -> LocalConnectionsView {
    let snap: ConnectionSnapshot = qqhu_sys::collect_connections();
    let mut connections = snap.connections;
    for c in &mut connections {
        let lookup_port = if is_listening_like(c) {
            c.local_port
        } else {
            c.remote_port.unwrap_or(c.local_port)
        };
        if let Some(k) = qqhu_portscan::knowledge::lookup(lookup_port, "") {
            c.service_name = k.name.to_string();
            c.service_desc = k.description.to_string();
        }
    }
    LocalConnectionsView {
        collected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        supported: snap.supported,
        warnings: snap.warnings,
        connections,
    }
}

#[tauri::command]
pub async fn local_connections() -> LocalConnectionsView {
    tokio::task::spawn_blocking(collect_view)
        .await
        .unwrap_or_else(|e| LocalConnectionsView {
            collected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            supported: true,
            warnings: vec![format!("采集本机连接失败：{e}")],
            connections: Vec::new(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(protocol: &str, state: &str, local: u16, remote: Option<u16>) -> LocalConnection {
        LocalConnection {
            protocol: protocol.into(),
            local_port: local,
            remote_port: remote,
            state: state.into(),
            ..Default::default()
        }
    }

    #[test]
    fn listening_classification() {
        assert!(is_listening_like(&conn("tcp", "LISTEN", 445, Some(0))));
        assert!(is_listening_like(&conn("udp", "UDP", 53, None)));
        assert!(!is_listening_like(&conn("tcp", "ESTABLISHED", 50000, Some(443))));
        assert!(!is_listening_like(&conn("udp", "UDP", 50000, Some(53))));
    }

    #[test]
    fn collect_view_returns_supported_snapshot() {
        let v = collect_view();
        assert!(v.supported);
        assert!(!v.collected_at.is_empty());
        assert!(!v.connections.is_empty(), "本机应至少有一条连接");
        // 至少存在一条监听类连接，并且能被知识库识别出服务名（例如 135 / 445 / 53 等）
        assert!(v.connections.iter().any(|c| is_listening_like(c)));
        assert!(
            v.connections
                .iter()
                .any(|c| is_listening_like(c) && !c.service_name.is_empty()),
            "至少应有一条监听端口命中内置端口知识库，warnings={:?}",
            v.warnings
        );
    }
}
