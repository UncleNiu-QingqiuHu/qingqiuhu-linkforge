//! 本机系统状态快照：CPU、内存、交换区、磁盘、运行时间与进程数。
//!
//! 基于 `sysinfo` 跨平台采集，只读本机，不要求管理员权限；
//! 任何一项采集失败只记录告警并填默认值，不让整个命令失败。

use serde::{Deserialize, Serialize};
use sysinfo::{Disks, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskStatus {
    pub name: String,
    pub mount: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostSystemStatus {
    pub hostname: String,
    pub os: String,
    pub cpu_count: usize,
    pub cpu_usage_percent: f32,
    pub total_memory: u64,
    pub used_memory: u64,
    pub total_swap: u64,
    pub used_swap: u64,
    pub uptime_secs: u64,
    pub process_count: usize,
    pub disks: Vec<DiskStatus>,
    pub warnings: Vec<String>,
}

/// 采集本机系统状态。
pub fn system_status() -> HostSystemStatus {
    let mut warnings: Vec<String> = Vec::new();
    let mut out = HostSystemStatus {
        hostname: System::host_name().unwrap_or_else(|_| {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_default()
        }),
        os: System::long_os_version().unwrap_or_default(),
        cpu_count: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        cpu_usage_percent: 0.0,
        total_memory: 0,
        used_memory: 0,
        total_swap: 0,
        used_swap: 0,
        uptime_secs: System::uptime().unwrap_or(0),
        process_count: 0,
        disks: Vec::new(),
        warnings: Vec::new(),
    };

    match System::new_all() {
        Ok(mut sys) => {
            // CPU 使用率需要两次采样才有意义
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            sys.refresh_cpu_usage();
            let cpus = sys.cpus();
            if !cpus.is_empty() {
                out.cpu_count = cpus.len();
                let sum: f32 = cpus.iter().map(|c| c.usage()).sum();
                out.cpu_usage_percent = ((sum / cpus.len() as f32) * 10.0).round() / 10.0;
            }
            out.total_memory = sys.total_memory();
            out.used_memory = sys.used_memory();
            out.total_swap = sys.total_swap();
            out.used_swap = sys.used_swap();
            out.process_count = sys.processes().len();
        }
        Err(e) => {
            warnings.push(format!("读取 CPU / 内存信息失败：{e}"));
        }
    }

    match Disks::new_with_refreshed_list() {
        Ok(disks) => {
            for d in &disks {
                let total = d.total_space();
                if total == 0 {
                    continue;
                }
                out.disks.push(DiskStatus {
                    name: d.name().to_string_lossy().to_string(),
                    mount: d.mount_point().to_string_lossy().to_string(),
                    total_bytes: total,
                    available_bytes: d.available_space(),
                });
            }
        }
        Err(e) => warnings.push(format!("读取磁盘信息失败：{e}")),
    }

    if out.os.is_empty() {
        out.os = std::env::consts::OS.to_string();
    }
    out.warnings = warnings;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_basic_host_status() {
        let s = system_status();
        assert!(s.cpu_count >= 1, "CPU 核数应大于 0");
        assert!(s.total_memory > 0, "总内存应大于 0");
        assert!(s.used_memory <= s.total_memory);
        assert!(!s.hostname.is_empty());
        assert!(s.cpu_usage_percent >= 0.0);
    }
}
