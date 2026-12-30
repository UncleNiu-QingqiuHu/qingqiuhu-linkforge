#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // MCP stdio 子模式：由外部 Agent 作为子进程拉起，只走标准输入输出，
    // 不创建窗口、不启动 WebView、不占托盘，也不与桌面端实例冲突。
    if std::env::args()
        .skip(1)
        .any(|a| a == qqhu_app_lib::mcp_stdio::STDIO_FLAG)
    {
        std::process::exit(qqhu_app_lib::mcp_stdio::run());
    }
    qqhu_app_lib::run()
}
