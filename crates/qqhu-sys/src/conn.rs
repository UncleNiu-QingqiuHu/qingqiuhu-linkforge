//! 本机端口与活动连接采集：监听端口、已建立连接及对应进程详情。
//!
//! 数据来源全部为本机只读接口：
//! - Windows：`GetExtendedTcpTable` / `GetExtendedUdpTable`（带 PID 归属），不解析 netstat 文本；
//! - Linux：`/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` 的 socket inode 映射；
//! - macOS：`netstat -anv` 文本解析（进程归属尽力而为，解析不到时 PID 为空）。
//!
//! 进程名称、路径、用户、启动时间与内存占用由 `sysinfo` 补齐；任何一项采集失败只记告警，
//! 不中断整个快照。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use sysinfo::{Pid, System, Users};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LocalConnection {
    /// tcp / tcp6 / udp / udp6
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    /// LISTEN / ESTABLISHED / TIME_WAIT …；UDP 无连接状态时记为 UDP
    pub state: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub process_path: String,
    pub user: String,
    /// 进程启动时间（Unix 秒）
    pub process_start_time: Option<u64>,
    /// 进程内存占用（字节）
    pub process_memory: Option<u64>,
    /// 由上层按端口知识库补齐的服务名称与说明
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub service_desc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub supported: bool,
    pub warnings: Vec<String>,
    pub connections: Vec<LocalConnection>,
}

/// 采集本机全部 TCP / UDP 连接与监听端口，并补齐进程详情。
pub fn collect_connections() -> ConnectionSnapshot {
    let (mut connections, warnings) = collect_platform();
    let mut warnings = warnings;
    enrich_processes(&mut connections, &mut warnings);
    connections.sort_by(|a, b| {
        a.protocol
            .cmp(&b.protocol)
            .then(a.local_port.cmp(&b.local_port))
            .then(a.local_addr.cmp(&b.local_addr))
            .then(a.remote_addr.cmp(&b.remote_addr))
    });
    ConnectionSnapshot {
        supported: platform_supported(),
        warnings,
        connections,
    }
}

fn platform_supported() -> bool {
    cfg!(any(windows, target_os = "linux", target_os = "macos"))
}

// ---------------------------------------------------------------- 进程详情

fn enrich_processes(connections: &mut [LocalConnection], warnings: &mut Vec<String>) {
    if connections.iter().all(|c| c.pid.is_none()) {
        return;
    }
    let sys = match System::new_all() {
        Ok(s) => s,
        Err(e) => {
            warnings.push(format!("读取进程列表失败：{e}"));
            return;
        }
    };
    let users = Users::new_with_refreshed_list().ok();
    let mut cache: HashMap<u32, (String, String, String, Option<u64>, Option<u64>)> = HashMap::new();

    for c in connections.iter_mut() {
        let Some(pid) = c.pid else { continue };
        let info = cache.entry(pid).or_insert_with(|| {
            match sys.process(Pid::from_u32(pid)) {
                Some(p) => {
                    let name = p.name().to_string_lossy().to_string();
                    let path = p
                        .exe()
                        .map(|x| x.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let user = match (&users, p.user_id()) {
                        (Some(us), Some(uid)) => us
                            .get_user_by_id(uid)
                            .map(|u| u.name().to_string())
                            .unwrap_or_default(),
                        _ => String::new(),
                    };
                    let start = Some(p.start_time()).filter(|v| *v > 0);
                    let mem = Some(p.memory());
                    (name, path, user, start, mem)
                }
                None => (String::new(), String::new(), String::new(), None, None),
            }
        });
        c.process_name = info.0.clone();
        c.process_path = info.1.clone();
        c.user = info.2.clone();
        c.process_start_time = info.3;
        c.process_memory = info.4;
    }
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
fn port_of(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

#[cfg(windows)]
fn pid_opt(pid: u32) -> Option<u32> {
    if pid == 0 {
        None
    } else {
        Some(pid)
    }
}

#[cfg(windows)]
fn ipv4_from_u32(raw: u32) -> String {
    std::net::Ipv4Addr::from(raw.to_ne_bytes()).to_string()
}

#[cfg(windows)]
fn ipv6_from_bytes(bytes: [u8; 16]) -> String {
    std::net::Ipv6Addr::from(bytes).to_string()
}

/// Windows MIB_TCP_STATE 枚举值映射为可读状态名。
#[cfg(windows)]
pub fn tcp_state_name_windows(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[cfg(windows)]
mod win {
    use super::LocalConnection;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    unsafe fn tcp_buffer(af: u32) -> Result<Vec<u64>, u32> {
        let mut size: u32 = 0;
        let r = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if r != ERROR_INSUFFICIENT_BUFFER && r != NO_ERROR {
            return Err(r);
        }
        let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
        let r = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if r != NO_ERROR {
            return Err(r);
        }
        Ok(buf)
    }

    unsafe fn udp_buffer(af: u32) -> Result<Vec<u64>, u32> {
        let mut size: u32 = 0;
        let r = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if r != ERROR_INSUFFICIENT_BUFFER && r != NO_ERROR {
            return Err(r);
        }
        let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
        let r = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if r != NO_ERROR {
            return Err(r);
        }
        Ok(buf)
    }

    pub fn collect() -> (Vec<LocalConnection>, Vec<String>) {
        let mut out = Vec::new();
        let mut warnings = Vec::new();

        // TCP IPv4
        match unsafe { tcp_buffer(AF_INET as u32) } {
            Ok(buf) => unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for r in rows {
                    out.push(LocalConnection {
                        protocol: "tcp".into(),
                        local_addr: super::ipv4_from_u32(r.dwLocalAddr),
                        local_port: super::port_of(r.dwLocalPort),
                        remote_addr: Some(super::ipv4_from_u32(r.dwRemoteAddr)),
                        remote_port: Some(super::port_of(r.dwRemotePort)),
                        state: super::tcp_state_name_windows(r.dwState).into(),
                        pid: super::pid_opt(r.dwOwningPid),
                        ..Default::default()
                    });
                }
            },
            Err(e) => warnings.push(format!("读取 IPv4 TCP 连接表失败（错误码 {e}）")),
        }

        // TCP IPv6
        match unsafe { tcp_buffer(AF_INET6 as u32) } {
            Ok(buf) => unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for r in rows {
                    out.push(LocalConnection {
                        protocol: "tcp6".into(),
                        local_addr: super::ipv6_from_bytes(r.ucLocalAddr),
                        local_port: super::port_of(r.dwLocalPort),
                        remote_addr: Some(super::ipv6_from_bytes(r.ucRemoteAddr)),
                        remote_port: Some(super::port_of(r.dwRemotePort)),
                        state: super::tcp_state_name_windows(r.dwState).into(),
                        pid: super::pid_opt(r.dwOwningPid),
                        ..Default::default()
                    });
                }
            },
            Err(e) => warnings.push(format!("读取 IPv6 TCP 连接表失败（错误码 {e}）")),
        }

        // UDP IPv4
        match unsafe { udp_buffer(AF_INET as u32) } {
            Ok(buf) => unsafe {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for r in rows {
                    out.push(LocalConnection {
                        protocol: "udp".into(),
                        local_addr: super::ipv4_from_u32(r.dwLocalAddr),
                        local_port: super::port_of(r.dwLocalPort),
                        remote_addr: None,
                        remote_port: None,
                        state: "UDP".into(),
                        pid: super::pid_opt(r.dwOwningPid),
                        ..Default::default()
                    });
                }
            },
            Err(e) => warnings.push(format!("读取 IPv4 UDP 连接表失败（错误码 {e}）")),
        }

        // UDP IPv6
        match unsafe { udp_buffer(AF_INET6 as u32) } {
            Ok(buf) => unsafe {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for r in rows {
                    out.push(LocalConnection {
                        protocol: "udp6".into(),
                        local_addr: super::ipv6_from_bytes(r.ucLocalAddr),
                        local_port: super::port_of(r.dwLocalPort),
                        remote_addr: None,
                        remote_port: None,
                        state: "UDP".into(),
                        pid: super::pid_opt(r.dwOwningPid),
                        ..Default::default()
                    });
                }
            },
            Err(e) => warnings.push(format!("读取 IPv6 UDP 连接表失败（错误码 {e}）")),
        }

        (out, warnings)
    }
}

#[cfg(windows)]
fn collect_platform() -> (Vec<LocalConnection>, Vec<String>) {
    win::collect()
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
pub fn tcp_state_name_linux(state: u8) -> &'static str {
    match state {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        0x0C => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_addr(hex: &str, v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = hex.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if v6 {
        if addr_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        std::net::Ipv6Addr::from(bytes).to_string()
    } else {
        if addr_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        std::net::Ipv4Addr::from(word.to_le_bytes()).to_string()
    };
    Some((addr, port))
}

#[cfg(target_os = "linux")]
fn parse_proc_line(
    line: &str,
    protocol: &str,
    v6: bool,
    inodes: &HashMap<u64, u32>,
) -> Option<LocalConnection> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 10 {
        return None;
    }
    let (local_addr, local_port) = parse_proc_addr(tokens[1], v6)?;
    let (remote_addr, remote_port) = parse_proc_addr(tokens[2], v6)?;
    let is_udp = protocol.starts_with("udp");
    let state = if is_udp {
        "UDP".to_string()
    } else {
        let code = u8::from_str_radix(tokens[3], 16).ok()?;
        tcp_state_name_linux(code).to_string()
    };
    let inode = tokens[9].parse::<u64>().unwrap_or(0);
    let pid = if inode > 0 {
        inodes.get(&inode).copied()
    } else {
        None
    };
    let no_remote = remote_port == 0
        && (remote_addr == "0.0.0.0" || remote_addr == "::" || remote_addr == "::ffff:0.0.0.0");
    Some(LocalConnection {
        protocol: protocol.to_string(),
        local_addr,
        local_port,
        remote_addr: if no_remote {
            None
        } else {
            Some(remote_addr)
        },
        remote_port: if no_remote { None } else { Some(remote_port) },
        state,
        pid,
        ..Default::default()
    })
}

#[cfg(target_os = "linux")]
fn linux_socket_inodes() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let s = link.to_string_lossy();
            if let Some(rest) = s.strip_prefix("socket:[") {
                if let Some(num) = rest.strip_suffix(']') {
                    if let Ok(inode) = num.parse::<u64>() {
                        map.entry(inode).or_insert(pid);
                    }
                }
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn collect_platform() -> (Vec<LocalConnection>, Vec<String>) {
    let mut warnings = Vec::new();
    let inodes = linux_socket_inodes();
    let mut out = Vec::new();
    for (file, protocol, v6) in [
        ("/proc/net/tcp", "tcp", false),
        ("/proc/net/tcp6", "tcp6", true),
        ("/proc/net/udp", "udp", false),
        ("/proc/net/udp6", "udp6", true),
    ] {
        match std::fs::read_to_string(file) {
            Ok(text) => {
                for line in text.lines().skip(1) {
                    if let Some(c) = parse_proc_line(line, protocol, v6, &inodes) {
                        out.push(c);
                    }
                }
            }
            Err(e) => {
                if file.ends_with("tcp") || file.ends_with("udp") {
                    warnings.push(format!("读取 {file} 失败：{e}"));
                }
            }
        }
    }
    (out, warnings)
}

// ---------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
fn split_host_port(text: &str) -> Option<(String, u16)> {
    let (host, port) = text.rsplit_once('.')?;
    let port = if port == "*" {
        0
    } else {
        port.parse().ok()?
    };
    let host = host.trim_matches(['[', ']']);
    let host = if host == "*" { "0.0.0.0" } else { host };
    Some((host.to_string(), port))
}

/// 判断 netstat 输出是否带 rxbytes / txbytes 字节计数列。
///
/// macOS `netstat -anv` 在表头之前还会打印一行 `Active Internet connections (including servers)`，
/// 因此不能在首行判断，需要在前若干行中查找真正的表头。
#[cfg(target_os = "macos")]
fn netstat_has_byte_counters(text: &str) -> bool {
    text.lines()
        .take(10)
        .any(|line| line.contains("rxbytes") && line.contains("txbytes"))
}

#[cfg(target_os = "macos")]
fn parse_netstat_line(line: &str, with_byte_counters: bool) -> Option<LocalConnection> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 6 {
        return None;
    }
    let proto = tokens[0];
    if !(proto.starts_with("tcp") || proto.starts_with("udp")) {
        return None;
    }
    let (local_addr, local_port) = split_host_port(tokens[3])?;
    let (remote_addr, remote_port) = split_host_port(tokens[4])?;
    let is_udp = proto.starts_with("udp");
    let state = if is_udp {
        "UDP".to_string()
    } else {
        tokens[5].to_string()
    };
    // macOS 新版本 netstat -anv 在状态列之后多了 rxbytes txbytes 两列：
    // - 带计数列：TCP 为收/发字节、rhiwat、shiwat、pid（下标 10）；UDP 为收/发字节、rhiwat、shiwat、pid（下标 9）
    // - 旧版无计数列：TCP 的 pid 下标为 8，UDP 为 5
    let pid_idx = if is_udp {
        if with_byte_counters { 9 } else { 5 }
    } else if with_byte_counters {
        10
    } else {
        8
    };
    let pid = tokens
        .get(pid_idx)
        .and_then(|t| t.parse::<u32>().ok())
        .filter(|p| *p > 0);
    let no_remote = remote_port == 0 && (remote_addr == "0.0.0.0" || remote_addr == "::");
    Some(LocalConnection {
        protocol: proto.to_string(),
        local_addr,
        local_port,
        remote_addr: if no_remote {
            None
        } else {
            Some(remote_addr)
        },
        remote_port: if no_remote { None } else { Some(remote_port) },
        state,
        pid,
        ..Default::default()
    })
}

#[cfg(target_os = "macos")]
fn collect_platform() -> (Vec<LocalConnection>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    for proto in ["tcp", "udp"] {
        match std::process::Command::new("netstat")
            .args(["-anv", "-p", proto])
            .output()
        {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                let with_byte_counters = netstat_has_byte_counters(&text);
                for line in text.lines() {
                    if let Some(c) = parse_netstat_line(line, with_byte_counters) {
                        out.push(c);
                    }
                }
            }
            Err(e) => warnings.push(format!("执行 netstat 失败：{e}")),
        }
    }
    if out.iter().all(|c| c.pid.is_none()) {
        warnings.push("当前平台未能从 netstat 解析出进程归属，进程信息可能为空。".into());
    }
    (out, warnings)
}

// ---------------------------------------------------------------- 其它平台

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn collect_platform() -> (Vec<LocalConnection>, Vec<String>) {
    (
        Vec::new(),
        vec!["当前平台暂不支持本机端口与连接采集。".to_string()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_local_connections() {
        let snap = collect_connections();
        assert!(snap.supported);
        if cfg!(any(windows, target_os = "linux", target_os = "macos")) {
            assert!(
                !snap.connections.is_empty(),
                "本机至少应有监听或活动连接，warnings={:?}",
                snap.warnings
            );
            // 每条连接都应有协议与本地端口
            assert!(snap.connections.iter().all(|c| !c.protocol.is_empty()));
            assert!(
                snap.connections.iter().any(|c| !c.process_name.is_empty()),
                "应至少解析出一条连接的进程名"
            );
        }
    }

    #[test]
    fn snapshot_serializes_camel_case() {
        let snap = collect_connections();
        let json = serde_json::to_string(&snap).unwrap();
        assert!(json.contains("\"connections\""));
        assert!(json.contains("\"supported\""));
    }

    #[cfg(windows)]
    #[test]
    fn windows_tcp_state_mapping() {
        assert_eq!(tcp_state_name_windows(2), "LISTEN");
        assert_eq!(tcp_state_name_windows(5), "ESTABLISHED");
        assert_eq!(tcp_state_name_windows(11), "TIME_WAIT");
        assert_eq!(tcp_state_name_windows(999), "UNKNOWN");
        assert_eq!(port_of(0x5000), 80);
        assert_eq!(pid_opt(0), None);
        assert_eq!(pid_opt(4), Some(4));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_netstat_wildcard_listener_is_parsed() {
        let line = "tcp4       0      0  127.0.0.1.631          *.*                LISTEN     131072 131072   123      0 0x0100 0x00000006 0 0 0 131072 131072 0";
        let conn = parse_netstat_line(line, false).expect("通配远端地址的监听行应能解析");
        assert_eq!(conn.protocol, "tcp4");
        assert_eq!(conn.local_addr, "127.0.0.1");
        assert_eq!(conn.local_port, 631);
        assert_eq!(conn.remote_addr, None);
        assert_eq!(conn.remote_port, None);
        assert_eq!(conn.state, "LISTEN");
        assert_eq!(conn.pid, Some(123));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_netstat_detects_byte_counters_after_title_line() {
        let sample = "Active Internet connections (including servers)\n\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat    pid   epid state  options           gencnt    flags   flags1 usecnt rtncnt fltrs\n\
tcp4       0      0  192.168.64.4.49158     140.82.114.22.443      ESTABLISHED        11000         4312  131072  131072    969      0 00102 00000000 00000000000009ef 00000080 04000800      2      0 000000\n";
        assert!(netstat_has_byte_counters(sample), "标题行之后的表头应被识别");
        // 取该输出中的真实行解析，PID 应落在 pid 列而不是 rhiwat 列
        let conn = parse_netstat_line(sample.lines().nth(2).unwrap(), true).expect("带计数列的行应能解析");
        assert_eq!(conn.pid, Some(969));
        assert_ne!(conn.pid, Some(131072));

        let legacy = "Active Internet connections (including servers)\n\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat   shiwat    pid\n\
tcp4       0      0  127.0.0.1.631          *.*                LISTEN     131072   131072   123\n";
        assert!(!netstat_has_byte_counters(legacy), "旧版无字节计数列时不应误判");
        let conn = parse_netstat_line(legacy.lines().nth(2).unwrap(), false).expect("旧版行应能解析");
        assert_eq!(conn.pid, Some(123));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_netstat_modern_byte_counter_columns_parse_pid() {
        let line = "tcp4       0      0  192.168.64.4.49158     140.82.114.22.443      ESTABLISHED        11000         4312  131072  131072    969      0 00102 00000000 00000000000009ef 00000080 04000800      2      0 000000";
        let conn = parse_netstat_line(line, true).expect("带 rxbytes/txbytes 的现代 netstat 行应能解析");
        assert_eq!(conn.local_port, 49158);
        assert_eq!(conn.remote_port, Some(443));
        assert_eq!(conn.state, "ESTABLISHED");
        assert_eq!(conn.pid, Some(969));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_state_mapping_and_addr_parsing() {
        assert_eq!(tcp_state_name_linux(0x0A), "LISTEN");
        assert_eq!(tcp_state_name_linux(0x01), "ESTABLISHED");
        assert_eq!(
            parse_proc_addr("0100007F:0035", false),
            Some(("127.0.0.1".to_string(), 53))
        );
        assert_eq!(
            parse_proc_addr("00000000000000000000000001000000:0050", true),
            Some(("::1".to_string(), 80))
        );
    }
}
