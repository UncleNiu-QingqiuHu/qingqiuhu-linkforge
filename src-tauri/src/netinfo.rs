//! 本机网络配置与公网出口查询命令。
//!
//! - [`host_network_info`]：本地采集，速度快，返回主机名、接口（IP/掩码/网关/DNS）、默认网关与代理摘要；
//! - [`public_ip_probe`]：并发 HTTP 多源查询公网 IPv4，较慢，前端单独异步拉取并展示各源状态。

use qqhu_sys::{NetInterface, ProxySummary};
use serde::Serialize;

/// 本机网络配置快照。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostNetworkInfo {
    pub hostname: String,
    /// 采集时间（本地时间，`YYYY-MM-DD HH:MM:SS`）
    pub generated_at: String,
    /// 默认网关（IPv4），无默认路由时为 null
    pub default_gateway: Option<String>,
    pub interfaces: Vec<NetInterface>,
    pub proxy: ProxySummary,
    /// 报告/页面说明文字，统一下发避免前后端各写一份
    pub notes: Vec<String>,
}

/// 采集本机网络配置（不发起任何网络请求）。
#[tauri::command]
pub fn host_network_info() -> HostNetworkInfo {
    let h = qqhu_sys::host();
    let interfaces = h.interfaces();
    let default_gateway = h.default_gateway().map(|g| g.to_string());
    HostNetworkInfo {
        hostname: h.hostname(),
        generated_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        default_gateway,
        interfaces,
        proxy: qqhu_sys::proxy_summary(),
        notes: vec![
            "本机接口、默认网关与 DNS 服务器取自系统适配器配置（Windows 为 GetAdaptersAddresses，Unix 为 getifaddrs 与 /etc/resolv.conf）；同一网卡存在多块 IPv4 时，默认网关与 DNS 会在每条记录中重复列出。".into(),
            "公网 IPv4 来自第三方查询服务，会因多出口、代理与缓存而出现不同结果，仅供参考。".into(),
            "代理摘要包含当前进程环境变量与 Windows 用户级系统代理配置（WinHTTP / IE），TUN 或浏览器插件代理不在此体现。".into(),
        ],
    }
}

/// 本机系统状态：CPU、内存、交换区、磁盘、运行时间与进程数（跨平台，只读）。
#[tauri::command]
pub async fn host_system_status() -> qqhu_sys::HostSystemStatus {
    tokio::task::spawn_blocking(qqhu_sys::system_status)
        .await
        .unwrap_or_else(|e| qqhu_sys::HostSystemStatus {
            hostname: String::new(),
            os: String::new(),
            cpu_count: 0,
            cpu_usage_percent: 0.0,
            total_memory: 0,
            used_memory: 0,
            total_swap: 0,
            used_swap: 0,
            uptime_secs: 0,
            process_count: 0,
            disks: Vec::new(),
            warnings: vec![format!("采集系统状态失败：{e}")],
        })
}

/// 并发查询公网 IPv4 多源结果；单个源超时由 `timeout_ms` 控制（默认 4500，后端夹取 1000–15000）。
#[tauri::command]
pub async fn public_ip_probe(timeout_ms: Option<u64>) -> Vec<qqhu_probe::netinfo::PublicIpSource> {
    let timeout = timeout_ms.unwrap_or(qqhu_probe::netinfo::DEFAULT_PUBLIC_IP_TIMEOUT_MS);
    qqhu_probe::netinfo::public_ip_probe(timeout).await
}
