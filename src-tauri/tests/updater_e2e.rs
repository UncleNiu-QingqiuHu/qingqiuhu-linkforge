//! 在线更新端到端回归：mock 运行时 + 本地 HTTP 更新源，覆盖「检查清单 → 自动下载 → 验签 → 待安装」。

use qqhu_app_lib::updater::{run_check, UpdatePhase, UpdateState};
use tauri::Manager;

/// 测试专用固定密钥对的公钥；对应私钥在生成签名后即丢弃，仅用于离线单测验签。
const TEST_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDFFQzkzMjk0MjZDRERENUEKUldSYTNjMG1sRExKSGhBb1BMRENMUXlKMDlTM1UzOXlBTWxuNXQ4OFZraGlXT09nSGNMN2RvbEIK";
/// 对 [`TEST_BYTES`] 以版本 `99.0.0` 生成的 minisign 签名（带 version 可信注释）。
const TEST_SIG: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHNpZ25hdHVyZSBmcm9tIHRhdXJpIHNlY3JldCBrZXkKUlVSYTNjMG1sRExKSHRFbXRINk1jbDc1cW05aUVZcWJCNmUxUkpNcGpWSHZXTUJWQVNtdnM0b3hxNVM1U3FYUEw3eWJpNThxVzF5VFZmNnhIQ0RTNlM1a3Y4bEpoU25wbmc4PQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxNzk4MTk3Njg1CWZpbGU6YXBwXzk5LjAuMF94NjQtc2V0dXAuZXhlCXZlcnNpb246OTkuMC4wClNPV1BPN2hHbGFyd1N0QWZqanFxNlVuaG1UTU5qZ1RKNmo4dGpIUWczcFhNSHYxbWhDZ01jRHRGMWtHanh4QlpNQWUvTWRTRDUvYTdHL1VPU0lpdURnPT0K";
const TEST_BYTES: &[u8] = b"qqhu-linkforge updater test artifact v99";

/// 用项目真实 tauri.conf.json 构造上下文以加载 plugins.updater 配置（含 requireSignedVersion）。
///
/// 注意：`tauri::generate_context!()` 在 macOS 上会生成一次 `_EMBED_INFO_PLIST` 符号，
/// 多次直接展开会导致链接期符号重复，因此统一收敛到这个函数里只展开一次。
fn real_context() -> tauri::Context<tauri::test::MockRuntime> {
    tauri::generate_context!()
}

/// 供测试使用的全平台清单：仅声明当前工作流构建的四个平台键，避免在 Linux / macOS 上因缺少当前平台键而报错。
fn test_manifest(version: &str, notes: &str, signature: &str, port: u16) -> String {
    let url = format!("http://127.0.0.1:{port}/app_99.0.0_x64-setup.exe");
    let mut platforms = serde_json::Map::new();
    for platform in ["windows-x86_64", "darwin-aarch64", "darwin-x86_64", "linux-x86_64"] {
        platforms.insert(
            platform.to_string(),
            serde_json::json!({ "signature": signature, "url": url }),
        );
    }
    serde_json::json!({
        "version": version,
        "notes": notes,
        "pub_date": "2026-12-25T12:00:00Z",
        "platforms": platforms,
    })
    .to_string()
}

/// 用已绑定的 listener 起一个只响应「清单 + 安装包」两次请求的本地 HTTP 服务，模拟静态更新源。
fn serve_update(listener: std::net::TcpListener, manifest: String) {
    std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match std::io::Read::read(&mut stream, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let head = String::from_utf8_lossy(&req);
            let first_line = head.lines().next().unwrap_or("");
            let (code, body): (&str, &[u8]) = if first_line.contains("/latest.json") {
                ("200 OK", manifest.as_bytes())
            } else if first_line.contains("/app_99.0.0_x64-setup.exe") {
                ("200 OK", TEST_BYTES)
            } else {
                ("404 Not Found", b"")
            };
            let header = format!(
                "HTTP/1.1 {code}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = std::io::Write::write_all(&mut stream, header.as_bytes());
            let _ = std::io::Write::write_all(&mut stream, body);
            let _ = std::io::Write::flush(&mut stream);
        }
    });
}

#[test]
fn check_downloads_and_verifies_update() {
    use tauri::test::mock_builder;

    let data_dir = std::env::temp_dir().join(format!(
        "qqhu-updater-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&data_dir).unwrap();
    std::env::set_var("QQHU_DATA_DIR", &data_dir);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("绑定测试端口");
    let port = listener.local_addr().unwrap().port();
    let manifest = test_manifest("99.0.0", "mock update", TEST_SIG, port);
    serve_update(listener, manifest);
    std::env::set_var(
        "QQHU_UPDATE_ENDPOINT",
        format!("http://127.0.0.1:{port}/latest.json"),
    );

    // 用项目真实 tauri.conf.json 构造上下文以加载 plugins.updater 配置（含 requireSignedVersion），
    // 再用 Builder::pubkey 换成测试公钥，避免测试依赖发布私钥。
    let context = real_context();
    let app = mock_builder()
        .plugin(
            tauri_plugin_updater::Builder::new()
                .pubkey(TEST_PUBKEY)
                .build(),
        )
        .build(context)
        .expect("构建 mock 应用");
    // 数据目录指向临时目录，避免读写仓库下的 config/update.json
    app.manage(UpdateState::new());
    let handle = app.handle().clone();

    let status = tauri::async_runtime::block_on(run_check(&handle));

    std::env::remove_var("QQHU_UPDATE_ENDPOINT");
    let _ = std::fs::remove_dir_all(&data_dir);

    assert_eq!(
        status.phase,
        UpdatePhase::Ready,
        "检查与自动下载应走到待安装，错误：{:?}",
        status.error
    );
    assert_eq!(status.version.as_deref(), Some("99.0.0"));
    assert_eq!(status.notes.as_deref(), Some("mock update"));
    assert_eq!(status.error, None);
    assert_eq!(status.downloaded, TEST_BYTES.len() as u64);
    assert_eq!(status.total, Some(TEST_BYTES.len() as u64));
    assert!(status.last_check.is_some(), "成功检查后应记录上次检查时间");
    assert!(status.next_check.is_some(), "开启自动检查后应安排下次检查");

    // 反向用例：签名被篡改时下载后必须验签失败，停在错误态且不进入待安装。
    let bad_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("绑定测试端口");
    let bad_port = bad_listener.local_addr().unwrap().port();
    let bad_sig = TEST_SIG.replacen("UlVSYTNjMG1s", "UlVSYTNjMG1t", 1);
    let bad_manifest = test_manifest("99.0.0", "mock update with tampered signature", &bad_sig, bad_port);
    serve_update(bad_listener, bad_manifest);
    std::env::set_var(
        "QQHU_UPDATE_ENDPOINT",
        format!("http://127.0.0.1:{bad_port}/latest.json"),
    );

    let bad_app = mock_builder()
        .plugin(
            tauri_plugin_updater::Builder::new()
                .pubkey(TEST_PUBKEY)
                .build(),
        )
        .build(real_context())
        .expect("构建 mock 应用");
    bad_app.manage(UpdateState::new());
    let bad_handle = bad_app.handle().clone();
    let bad_status = tauri::async_runtime::block_on(run_check(&bad_handle));
    std::env::remove_var("QQHU_UPDATE_ENDPOINT");

    assert_eq!(
        bad_status.phase,
        UpdatePhase::Error,
        "篡改签名后不应进入待安装"
    );
    assert!(
        bad_status
            .error
            .as_deref()
            .is_some_and(|e| e.contains("下载更新失败")),
        "应报下载验签失败，实际：{:?}",
        bad_status.error
    );
    assert_eq!(bad_status.downloaded, 0, "验签失败后下载进度应清零");
}
