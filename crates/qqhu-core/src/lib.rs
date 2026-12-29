//! 青丘湖Linkforge —— 核心领域层。
//!
//! 本 crate **不依赖任何平台 API、不依赖 Tauri、不做 IO**，
//! 只承载数据模型与纯计算，因此可以单元测试、可以在任何目标上编译。

pub mod baseline;
pub mod error;
pub mod ipscan;
pub mod macscan;
pub mod model;
pub mod mtu;
pub mod portscan;
pub mod portscan_diff;
pub mod quality;
pub mod subnet;
pub mod subnet_v6;
pub mod summary;
pub mod traceroute;
pub mod sslcert;

pub use baseline::{
    items_for, merge_saved, normalize_status, render_baseline_report, status_label, summarize,
    BaselineItem, BaselineSummary, FRAMEWORKS,
};
pub use error::{CoreError, CoreResult};
pub use ipscan::{
    parse_scan_scope, IpScanHost, IpScanParams, IpScanReport, ProbeMethod, ScanScope,
    ScanScopeKind, MAX_SCAN_HOSTS,
};
pub use macscan::{
    is_arp_displayable, is_broadcast, is_locally_administered, is_zero, normalize_mac, ArpEntry,
    ArpState, MacScanReport, OuiDb,
};
pub use model::*;
pub use mtu::{MtuProbe, MtuReport, DEFAULT_MTU, IPV4_ICMP_OVERHEAD, MAX_MTU, MIN_MTU};
pub use portscan::{
    parse_port_spec, parse_target, CustomScanRequest, CustomToolCommand, FscanServiceInfo,
    HostResult, PortEntry, PortScanParams, PortScanProgress, PortScanReport, PortScanRequest,
    PortScanSummary, PortScopeKind, RiskLevel, ScanDepth, ScanFinding, ScanMode, ScanScriptOutput,
    StageRecord, TargetInput, TargetKind, ToolStatus, MAX_PORTSCAN_HOSTS,
    PORTSCAN_AGREEMENT_VERSION,
};
pub use portscan_diff::{compare_reports as compare_portscan_reports, PortDiff, PortScanDiff};
pub use quality::compute_network_quality;
pub use subnet::{calc_from_cidr_combo, calc_subnet, subdivide_ipv4_equal_children, SubnetCalcResult};
pub use subnet_v6::{calc_subnet_v6, SubnetV6Result};
pub use sslcert::{
    build_warnings, hostname_matches, CertInfo, CertStatus, SslCheckReport, EXPIRING_SOON_DAYS,
};
pub use summary::build_summary;
pub use traceroute::{TraceHop, TraceReport};

/// 应用版本（唯一来源；Tauri 侧通过 build script 注入）。
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
