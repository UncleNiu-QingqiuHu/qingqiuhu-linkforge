//! Web 暴露面检查：安全响应头、Cookie 属性、技术栈指纹、常见敏感路径与 TLS 摘要。
//!
//! 只做只读 GET/HEAD 探测，不发送任何攻击载荷，不执行目录爆破；
//! 敏感路径清单是固定的小集合，用于发现误暴露的版本库、环境文件、管理后台等。

use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderItem {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderCheck {
    pub name: String,
    pub present: bool,
    pub ok: bool,
    pub value: Option<String>,
    pub note: String,
    /// high / medium / low / info
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieCheck {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechItem {
    pub name: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathProbe {
    pub path: String,
    pub status: Option<u16>,
    pub size: usize,
    pub interesting: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// high / medium / low / info
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub advice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsSummary {
    pub tls_version: String,
    pub cipher_suite: String,
    pub trusted: bool,
    pub hostname_matched: bool,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub days_remaining: Option<i64>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebExposureReport {
    pub target: String,
    pub base_url: String,
    pub final_url: String,
    pub status: u16,
    pub elapsed_ms: f64,
    pub title: Option<String>,
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub redirects: Vec<RedirectHop>,
    pub headers: Vec<HeaderItem>,
    pub security_headers: Vec<HeaderCheck>,
    pub cookies: Vec<CookieCheck>,
    pub tech: Vec<TechItem>,
    pub paths: Vec<PathProbe>,
    pub tls: Option<TlsSummary>,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

/// 固定探测的敏感路径（相对根路径），不提供自定义爆破入口。
pub const SENSITIVE_PATHS: [&str; 16] = [
    "/.git/config",
    "/.env",
    "/.svn/entries",
    "/robots.txt",
    "/sitemap.xml",
    "/phpinfo.php",
    "/server-status",
    "/.DS_Store",
    "/WEB-INF/web.xml",
    "/actuator",
    "/actuator/health",
    "/swagger-ui.html",
    "/admin/",
    "/manager/html",
    "/backup.zip",
    "/.htaccess",
];

/// 把用户输入归一化成 URL；不带协议时优先 https。
pub fn normalize_url(input: &str) -> Result<(String, String), String> {
    let t = input.trim();
    if t.is_empty() {
        return Err("请填写检查目标（域名或 URL）。".into());
    }
    let (scheme, rest) = if let Some(r) = t.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = t.strip_prefix("http://") {
        ("http", r)
    } else {
        ("https", t)
    };
    let host = rest.split('/').next().unwrap_or("").trim();
    if host.is_empty() {
        return Err("目标缺少主机名。".into());
    }
    let url = format!("{scheme}://{rest}");
    Ok((host.to_string(), url))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// 安全响应头检查（纯函数，便于单测）。
pub fn check_security_headers(headers: &[(String, String)]) -> Vec<HeaderCheck> {
    let get = |n: &str| header_value(headers, n).map(str::to_string);
    let mut out = Vec::new();

    // HSTS
    let hsts = get("strict-transport-security");
    let hsts_ok = hsts
        .as_deref()
        .map(|v| v.to_ascii_lowercase().contains("max-age=") && !v.contains("max-age=0"))
        .unwrap_or(false);
    out.push(HeaderCheck {
        name: "Strict-Transport-Security".into(),
        present: hsts.is_some(),
        ok: hsts_ok,
        value: hsts,
        note: if hsts_ok {
            "已启用 HSTS。".into()
        } else {
            "缺少 HSTS：浏览器首次访问仍可能被降级到明文 HTTP。".into()
        },
        severity: if hsts_ok { "info".into() } else { "medium".into() },
    });

    // CSP
    let csp = get("content-security-policy");
    let csp_ok = csp.is_some();
    out.push(HeaderCheck {
        name: "Content-Security-Policy".into(),
        present: csp.is_some(),
        ok: csp_ok,
        value: csp.clone(),
        note: match &csp {
            Some(v) if v.to_ascii_lowercase().contains("unsafe-inline") => {
                "存在 CSP，但包含 unsafe-inline，脚本注入防护被削弱。".into()
            }
            Some(_) => "已配置 CSP。".into(),
            None => "缺少 CSP：XSS 与第三方脚本注入缺少兜底限制。".into(),
        },
        severity: if csp_ok { "info".into() } else { "medium".into() },
    });

    // X-Frame-Options（或 CSP frame-ancestors 兜底）
    let xfo = get("x-frame-options");
    let frame_ok = xfo
        .as_deref()
        .map(|v| {
            let l = v.to_ascii_lowercase();
            l.contains("deny") || l.contains("sameorigin")
        })
        .unwrap_or(false)
        || csp
            .as_deref()
            .map(|v| v.to_ascii_lowercase().contains("frame-ancestors"))
            .unwrap_or(false);
    out.push(HeaderCheck {
        name: "X-Frame-Options".into(),
        present: xfo.is_some(),
        ok: frame_ok,
        value: xfo,
        note: if frame_ok {
            "已限制页面被第三方站点嵌入。".into()
        } else {
            "缺少 X-Frame-Options 且 CSP 未设置 frame-ancestors：存在点击劫持风险。".into()
        },
        severity: if frame_ok { "info".into() } else { "low".into() },
    });

    // X-Content-Type-Options
    let xcto = get("x-content-type-options");
    let xcto_ok = xcto
        .as_deref()
        .map(|v| v.eq_ignore_ascii_case("nosniff"))
        .unwrap_or(false);
    out.push(HeaderCheck {
        name: "X-Content-Type-Options".into(),
        present: xcto.is_some(),
        ok: xcto_ok,
        value: xcto,
        note: if xcto_ok {
            "已禁止 MIME 嗅探。".into()
        } else {
            "缺少 nosniff：浏览器可能按内容嗅探类型执行资源。".into()
        },
        severity: if xcto_ok { "info".into() } else { "low".into() },
    });

    // Referrer-Policy
    let rp = get("referrer-policy");
    let rp_ok = rp.is_some();
    out.push(HeaderCheck {
        name: "Referrer-Policy".into(),
        present: rp.is_some(),
        ok: rp_ok,
        value: rp,
        note: if rp_ok {
            "已设置 Referrer-Policy。".into()
        } else {
            "缺少 Referrer-Policy：跳转时可能通过 Referer 泄露内部地址。".into()
        },
        severity: if rp_ok { "info".into() } else { "low".into() },
    });

    // Permissions-Policy
    let pp = get("permissions-policy");
    let pp_present = pp.is_some();
    out.push(HeaderCheck {
        name: "Permissions-Policy".into(),
        present: pp_present,
        ok: pp_present,
        value: pp,
        note: if pp_present {
            "已声明浏览器特性权限策略。".into()
        } else {
            "缺少 Permissions-Policy：摄像头、麦克风、定位等特性未显式收敛。".into()
        },
        severity: if pp_present { "info".into() } else { "low".into() },
    });

    // 信息泄露类响应头
    for name in ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"] {
        if let Some(v) = get(name) {
            out.push(HeaderCheck {
                name: name.to_string(),
                present: true,
                ok: false,
                value: Some(v.clone()),
                note: format!("响应头暴露了服务端信息（{name}: {v}），建议隐藏或泛化。"),
                severity: "low".into(),
            });
        }
    }

    out
}

/// 解析 Set-Cookie 的属性。
pub fn parse_cookies(headers: &[(String, String)]) -> Vec<CookieCheck> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let mut parts = v.split(';');
        let first = parts.next().unwrap_or("").trim();
        let name = first.split('=').next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        let mut secure = false;
        let mut http_only = false;
        let mut same_site: Option<String> = None;
        for p in parts {
            let p = p.trim();
            let lower = p.to_ascii_lowercase();
            if lower == "secure" {
                secure = true;
            } else if lower == "httponly" {
                http_only = true;
            } else if let Some(s) = lower.strip_prefix("samesite=") {
                same_site = Some(s.trim().to_string());
            }
        }
        let mut missing: Vec<&str> = Vec::new();
        if !secure {
            missing.push("Secure");
        }
        if !http_only {
            missing.push("HttpOnly");
        }
        if same_site.is_none() {
            missing.push("SameSite");
        }
        let note = if missing.is_empty() {
            "Secure / HttpOnly / SameSite 均已设置。".to_string()
        } else {
            format!("缺少属性：{}。", missing.join(" / "))
        };
        out.push(CookieCheck {
            name,
            secure,
            http_only,
            same_site,
            note,
        });
    }
    out
}

fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let close = lower[open_end..].find("</title>")? + open_end;
    let raw = body[open_end..close].trim();
    if raw.is_empty() {
        return None;
    }
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(collapsed.chars().take(120).collect())
}

/// 技术栈指纹：基于响应头、Cookie 名与页面特征串，返回命中项与证据。
pub fn fingerprint(headers: &[(String, String)], body: &str) -> Vec<TechItem> {
    let mut out: Vec<TechItem> = Vec::new();
    let mut push = |name: &str, evidence: String| {
        if !out.iter().any(|t| t.name == name) {
            out.push(TechItem {
                name: name.to_string(),
                evidence,
            });
        }
    };

    if let Some(v) = header_value(headers, "server") {
        let lower = v.to_ascii_lowercase();
        if lower.contains("nginx") {
            push("Nginx", format!("Server: {v}"));
        }
        if lower.contains("apache") {
            push("Apache", format!("Server: {v}"));
        }
        if lower.contains("iis") || lower.contains("microsoft-httpapi") {
            push("IIS", format!("Server: {v}"));
        }
        if lower.contains("openresty") {
            push("OpenResty", format!("Server: {v}"));
        }
        if lower.contains("caddy") {
            push("Caddy", format!("Server: {v}"));
        }
        if lower.contains("tomcat") || lower.contains("jetty") {
            push("Java 容器", format!("Server: {v}"));
        }
    }
    if let Some(v) = header_value(headers, "x-powered-by") {
        let lower = v.to_ascii_lowercase();
        if lower.contains("php") {
            push("PHP", format!("X-Powered-By: {v}"));
        }
        if lower.contains("asp.net") {
            push("ASP.NET", format!("X-Powered-By: {v}"));
        }
        if lower.contains("express") {
            push("Express", format!("X-Powered-By: {v}"));
        }
        if lower.contains("next.js") {
            push("Next.js", format!("X-Powered-By: {v}"));
        }
    }
    if header_value(headers, "x-nextjs-cache").is_some() || header_value(headers, "x-nextjs-request-id").is_some() {
        push("Next.js", "响应头含 x-nextjs-*".into());
    }
    if header_value(headers, "x-vercel-id").is_some() {
        push("Vercel", "响应头含 x-vercel-id".into());
    }
    if header_value(headers, "cf-ray").is_some() {
        push("Cloudflare", "响应头含 cf-ray".into());
    }
    if header_value(headers, "x-amz-cf-id").is_some() {
        push("AWS CloudFront", "响应头含 x-amz-cf-id".into());
    }
    if header_value(headers, "x-sharepointhealthscore").is_some() || header_value(headers, "microsoftsharepointteamservices").is_some() {
        push("SharePoint", "响应头含 SharePoint 标识".into());
    }
    if let Some(v) = header_value(headers, "set-cookie") {
        let lower = v.to_ascii_lowercase();
        if lower.contains("jsessionid") {
            push("Java / Servlet", "Cookie: JSESSIONID".into());
        }
        if lower.contains("phpsessid") {
            push("PHP", "Cookie: PHPSESSID".into());
        }
        if lower.contains("asp.net_sessionid") {
            push("ASP.NET", "Cookie: ASP.NET_SessionId".into());
        }
        if lower.contains("laravel_session") {
            push("Laravel", "Cookie: laravel_session".into());
        }
        if lower.contains("csrftoken") && lower.contains("sessionid") {
            push("Django", "Cookie: csrftoken / sessionid".into());
        }
        if lower.contains("wordpress_") {
            push("WordPress", "Cookie: wordpress_*".into());
        }
        if lower.contains("rememberme") && lower.contains("shiro") {
            push("Apache Shiro", "Cookie: rememberMe".into());
        }
    }

    let lower_body = body.to_ascii_lowercase();
    let body_markers: [(&str, &str, &str); 18] = [
        ("WordPress", "wp-content", "页面含 wp-content"),
        ("WordPress", "wp-includes", "页面含 wp-includes"),
        ("Next.js", "__next_data__", "页面含 __NEXT_DATA__"),
        ("React", "data-reactroot", "页面含 data-reactroot"),
        ("Vue.js", "data-v-", "页面含 Vue 作用域样式标记"),
        ("jQuery", "jquery", "页面引用 jQuery"),
        ("Bootstrap", "bootstrap", "页面引用 Bootstrap"),
        ("ThinkPHP", "thinkphp", "页面含 ThinkPHP 特征"),
        ("Discuz", "discuz", "页面含 Discuz 特征"),
        ("DedeCMS", "dedecms", "页面含 DedeCMS 特征"),
        ("phpMyAdmin", "phpmyadmin", "页面含 phpMyAdmin 特征"),
        ("Grafana", "grafana", "页面含 Grafana 特征"),
        ("Kibana", "kibana", "页面含 Kibana 特征"),
        ("Jenkins", "jenkins", "页面含 Jenkins 特征"),
        ("Swagger UI", "swagger-ui", "页面含 Swagger UI 特征"),
        ("Spring Boot", "whitelabel error page", "页面含 Spring Boot 默认错误页"),
        ("Tomcat", "apache tomcat", "页面含 Tomcat 特征"),
        ("Weblogic", "weblogic", "页面含 WebLogic 特征"),
    ];
    for (name, marker, evidence) in body_markers {
        if lower_body.contains(marker) {
            push(name, evidence.to_string());
        }
    }

    out
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// 根据响应头、Cookie、路径探测结果生成发现项。
pub fn build_findings(
    checks: &[HeaderCheck],
    cookies: &[CookieCheck],
    paths: &[PathProbe],
    https: bool,
) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();

    if !https {
        out.push(Finding {
            severity: "high".into(),
            title: "站点未使用 HTTPS".into(),
            detail: "当前通过明文 HTTP 访问，登录凭据与业务数据在传输链路上可被窃听或篡改。".into(),
            advice: "为站点部署证书并强制跳转 HTTPS，同时开启 HSTS。".into(),
        });
    }
    for c in checks {
        if c.ok {
            continue;
        }
        // 信息泄露头与缺失安全头分别成条
        let title = if c.present {
            format!("响应头泄露服务端信息：{}", c.name)
        } else {
            format!("缺少安全响应头：{}", c.name)
        };
        out.push(Finding {
            severity: c.severity.clone(),
            title,
            detail: c.note.clone(),
            advice: match c.name.as_str() {
                "Strict-Transport-Security" => "添加 Strict-Transport-Security，建议 max-age 不少于 15552000 并考虑 includeSubDomains。".into(),
                "Content-Security-Policy" => "按业务实际资源来源配置最小化 CSP，避免 unsafe-inline 与通配符来源。".into(),
                "X-Frame-Options" => "添加 X-Frame-Options: DENY 或 SAMEORIGIN，或使用 CSP frame-ancestors。".into(),
                "X-Content-Type-Options" => "添加 X-Content-Type-Options: nosniff。".into(),
                "Referrer-Policy" => "添加 Referrer-Policy: strict-origin-when-cross-origin 或更严格策略。".into(),
                "Permissions-Policy" => "按需声明 Permissions-Policy，关闭不需要的浏览器特性。".into(),
                _ => "在反向代理或应用层移除版本与框架标识响应头。".into(),
            },
        });
    }
    for ck in cookies {
        let missing: Vec<&str> = [
            (!ck.secure).then_some("Secure"),
            (!ck.http_only).then_some("HttpOnly"),
            (ck.same_site.is_none()).then_some("SameSite"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !missing.is_empty() {
            out.push(Finding {
                severity: "medium".into(),
                title: format!("Cookie 缺少安全属性：{}", ck.name),
                detail: format!("Cookie「{}」{}。", ck.name, ck.note),
                advice: "为会话 Cookie 补齐 Secure、HttpOnly 与 SameSite=Lax/Strict，并避免在 Cookie 中存放敏感明文。".into(),
            });
        }
    }
    for p in paths {
        if p.interesting {
            out.push(Finding {
                severity: "high".into(),
                title: format!("敏感路径可访问：{}", p.path),
                detail: format!("{}（HTTP {}）", p.note, p.status.unwrap_or(0)),
                advice: "确认该路径是否应对外暴露；不应暴露时在反向代理或应用层拒绝访问，并排查是否已泄露凭据或源码。".into(),
            });
        }
    }
    out.sort_by(|a, b| severity_rank(&b.severity).cmp(&severity_rank(&a.severity)));
    out
}

/// 判断路径探测结果是否属于「值得关注」。
pub fn classify_path(path: &str, status: u16, body: &str) -> (bool, String) {
    let lower = body.to_ascii_lowercase();
    match status {
        200..=299 => {
            // 某些站点对任意路径都返回 200 的软 404，按特征排除
            if lower.contains("<title>404") || lower.contains("not found") && body.len() < 2000 {
                return (false, "疑似软 404，未判定为暴露。".into());
            }
            let note = match path {
                "/.git/config" => "Git 配置可读取，可能泄露仓库地址与凭据。".to_string(),
                "/.env" => "环境变量文件可读取，可能包含数据库口令与密钥。".to_string(),
                "/.svn/entries" => "SVN 元数据可读取，源码可能被完整还原。".to_string(),
                "/.DS_Store" => "macOS 目录索引可读取，可能泄露文件清单。".to_string(),
                "/WEB-INF/web.xml" => "Java Web 部署描述符可读取，可能泄露路由与类名。".to_string(),
                "/actuator" | "/actuator/health" => "Spring Boot Actuator 端点可访问，需确认是否泄露环境与配置。".to_string(),
                "/phpinfo.php" => "phpinfo 页面可访问，泄露系统与 PHP 配置。".to_string(),
                "/server-status" => "Apache 状态页可访问，泄露请求与客户端地址。".to_string(),
                "/admin/" => "管理后台入口可访问，需确认是否具备认证与访问控制。".to_string(),
                "/manager/html" => "Tomcat Manager 可访问，需确认是否限制来源与强口令。".to_string(),
                "/backup.zip" => "备份压缩包可下载，可能包含源码与配置。".to_string(),
                "/.htaccess" => "Apache 配置片段可读取。".to_string(),
                "/swagger-ui.html" => "Swagger UI 可访问，接口文档对外暴露。".to_string(),
                "/robots.txt" => "robots.txt 可读取，可能暴露敏感目录线索。".to_string(),
                "/sitemap.xml" => "站点地图可读取，便于梳理站点结构。".to_string(),
                _ => format!("路径返回 {status}，可访问。"),
            };
            let interesting = !matches!(path, "/robots.txt" | "/sitemap.xml");
            (interesting, note)
        }
        401 | 403 => (
            false,
            format!("路径存在但返回 {status}，受访问控制保护（可作为资产线索）。"),
        ),
        300..=399 => (false, format!("路径返回重定向 {status}。")),
        _ => (false, format!("路径返回 {status}。")),
    }
}

async fn probe_path(
    client: &reqwest::Client,
    base: &str,
    path: &str,
) -> PathProbe {
    let url = format!("{base}{path}");
    match client
        .get(&url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let truncated: String = body.chars().take(4096).collect();
            let (interesting, note) = classify_path(path, status, &truncated);
            PathProbe {
                path: path.to_string(),
                status: Some(status),
                size: body.len(),
                interesting,
                note,
            }
        }
        Err(e) => PathProbe {
            path: path.to_string(),
            status: None,
            size: 0,
            interesting: false,
            note: format!("请求失败：{e}"),
        },
    }
}

/// 执行一次 Web 暴露面检查。
pub async fn check_exposure(input: &str, timeout_ms: u64) -> Result<WebExposureReport, String> {
    let (host, first_url) = normalize_url(input)?;
    let started = Instant::now();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .user_agent("Mozilla/5.0 (compatible; QingqiuhuLinkforge-ExposureCheck/1.0)")
        .timeout(Duration::from_millis(timeout_ms.clamp(1000, 20_000)))
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败：{e}"))?;

    // 手动跟随重定向，保留跳转链
    let mut redirects: Vec<RedirectHop> = Vec::new();
    let mut current = first_url.clone();
    let mut warnings: Vec<String> = Vec::new();
    let mut final_resp: Option<(String, u16, Vec<(String, String)>, String)> = None;

    for _ in 0..6 {
        let resp = match client.get(&current).send().await {
            Ok(r) => r,
            Err(e) => {
                // 首次 https 失败时回退 http 再试一次
                if current.starts_with("https://") && redirects.is_empty() {
                    let fallback = format!("http://{}", current.trim_start_matches("https://"));
                    warnings.push(format!("HTTPS 请求失败（{e}），已回退到 HTTP 重试。"));
                    current = fallback;
                    continue;
                }
                return Err(format!("请求 {current} 失败：{e}"));
            }
        };
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or("<非 UTF-8 值>").to_string(),
                )
            })
            .collect();
        let location = header_value(&headers, "location").map(str::to_string);
        if (300..400).contains(&status) {
            redirects.push(RedirectHop {
                url: current.clone(),
                status,
                location: location.clone(),
            });
            if let Some(loc) = location {
                let next = if loc.starts_with("http://") || loc.starts_with("https://") {
                    loc
                } else if loc.starts_with('/') {
                    let base = current.split('/').take(3).collect::<Vec<_>>().join("/");
                    format!("{base}{loc}")
                } else {
                    format!("{}/{}", current.trim_end_matches('/'), loc)
                };
                current = next;
                continue;
            }
        }
        let bytes = resp.bytes().await.unwrap_or_default();
        let limit = bytes.len().min(262_144);
        let body = String::from_utf8_lossy(&bytes[..limit]).to_string();
        final_resp = Some((current.clone(), status, headers, body));
        break;
    }

    let (final_url, status, headers, body) =
        final_resp.ok_or_else(|| "请求重定向次数过多，未能取得最终响应。".to_string())?;
    let elapsed_ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

    let base_url = {
        let mut parts = final_url.splitn(4, '/');
        let scheme = parts.next().unwrap_or("https");
        let _ = parts.next();
        let authority = parts.next().unwrap_or(&host);
        format!("{scheme}://{authority}")
    };

    let server = header_value(&headers, "server").map(str::to_string);
    let powered_by = header_value(&headers, "x-powered-by").map(str::to_string);
    let title = extract_title(&body);
    let security_headers = check_security_headers(&headers);
    let cookies = parse_cookies(&headers);
    let tech = fingerprint(&headers, &body);

    // 敏感路径并发探测（固定清单）
    let mut set = tokio::task::JoinSet::new();
    for path in SENSITIVE_PATHS {
        let c = client.clone();
        let b = base_url.clone();
        let p = path.to_string();
        set.spawn(async move { probe_path(&c, &b, &p).await });
    }
    let mut paths: Vec<PathProbe> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(p) = res {
            paths.push(p);
        }
    }
    paths.sort_by_key(|p| {
        SENSITIVE_PATHS
            .iter()
            .position(|x| *x == p.path)
            .unwrap_or(usize::MAX)
    });

    let https = final_url.starts_with("https://");
    let tls = if https {
        let target = base_url.trim_start_matches("https://").to_string();
        match crate::sslcert::check_certificate(
            &target,
            crate::sslcert::SslCheckOptions { timeout_ms: 6000 },
        )
        .await
        {
            Ok(rep) => Some(TlsSummary {
                tls_version: rep.tls_version,
                cipher_suite: rep.cipher_suite,
                trusted: rep.trusted,
                hostname_matched: rep.hostname_matched,
                subject: rep.chain.first().map(|c| c.subject.clone()),
                issuer: rep.chain.first().map(|c| c.issuer.clone()),
                days_remaining: rep.chain.first().map(|c| c.days_remaining),
                warnings: rep.warnings,
            }),
            Err(e) => {
                warnings.push(format!("TLS 证书检查失败：{e}"));
                None
            }
        }
    } else {
        None
    };

    let findings = build_findings(&security_headers, &cookies, &paths, https);

    Ok(WebExposureReport {
        target: input.trim().to_string(),
        base_url,
        final_url,
        status,
        elapsed_ms,
        title,
        server,
        powered_by,
        redirects,
        headers: headers
            .iter()
            .map(|(k, v)| HeaderItem {
                name: k.clone(),
                value: v.clone(),
            })
            .collect(),
        security_headers,
        cookies,
        tech,
        paths,
        tls,
        findings,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn normalize_url_variants() {
        assert_eq!(
            normalize_url("example.com").unwrap().1,
            "https://example.com"
        );
        assert_eq!(
            normalize_url("http://example.com/a").unwrap().1,
            "http://example.com/a"
        );
        assert_eq!(
            normalize_url(" https://example.com ").unwrap().1,
            "https://example.com"
        );
        assert!(normalize_url("  ").is_err());
    }

    #[test]
    fn detects_missing_and_present_headers() {
        let checks = check_security_headers(&hdr(&[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"),
        ]));
        let find = |n: &str| checks.iter().find(|c| c.name == n).unwrap();
        assert!(find("Strict-Transport-Security").ok);
        assert!(find("X-Content-Type-Options").ok);
        assert!(!find("Content-Security-Policy").ok);
        assert_eq!(find("Content-Security-Policy").severity, "medium");
        assert!(!find("X-Frame-Options").ok);
    }

    #[test]
    fn csp_frame_ancestors_satisfies_frame_protection() {
        let checks = check_security_headers(&hdr(&[(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'",
        )]));
        let xfo = checks.iter().find(|c| c.name == "X-Frame-Options").unwrap();
        assert!(xfo.ok);
    }

    #[test]
    fn parses_cookie_flags() {
        let cookies = parse_cookies(&hdr(&[
            ("Set-Cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ("Set-Cookie", "track=1; Path=/"),
        ]));
        assert_eq!(cookies.len(), 2);
        assert!(cookies[0].secure && cookies[0].http_only);
        assert_eq!(cookies[0].same_site.as_deref(), Some("lax"));
        assert!(!cookies[1].secure);
        assert!(cookies[1].note.contains("Secure"));
    }

    #[test]
    fn fingerprint_from_headers_and_body() {
        let tech = fingerprint(
            &hdr(&[
                ("Server", "nginx/1.24.0"),
                ("X-Powered-By", "PHP/8.2.1"),
                ("Set-Cookie", "PHPSESSID=xyz; Path=/"),
            ]),
            "<html><head><title>T</title><script src='/wp-content/a.js'></script></head></html>",
        );
        let names: Vec<&str> = tech.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"Nginx"));
        assert!(names.contains(&"PHP"));
        assert!(names.contains(&"WordPress"));
    }

    #[test]
    fn title_extraction() {
        assert_eq!(
            extract_title("<html><title>  Hello   World </title></html>").as_deref(),
            Some("Hello World")
        );
        assert_eq!(extract_title("<html></html>"), None);
    }

    #[test]
    fn path_classification() {
        let (interesting, note) = classify_path("/.git/config", 200, "[core]");
        assert!(interesting);
        assert!(note.contains("Git"));
        let (i2, _) = classify_path("/admin/", 403, "");
        assert!(!i2);
        let (i3, _) = classify_path("/.env", 200, "<html><title>404 Not Found</title></html>");
        assert!(!i3);
    }

    #[test]
    fn findings_sorted_by_severity() {
        let checks = check_security_headers(&hdr(&[]));
        let f = build_findings(&checks, &[], &[], false);
        assert_eq!(f[0].severity, "high");
        let ranks: Vec<u8> = f.iter().map(|x| severity_rank(&x.severity)).collect();
        assert!(ranks.windows(2).all(|w| w[0] >= w[1]));
    }

    #[tokio::test]
    #[ignore = "需要外网 HTTPS 可达"]
    async fn real_check_example_com() {
        let r = check_exposure("https://example.com", 8000).await.unwrap();
        assert_eq!(r.status, 200);
        assert!(r.final_url.starts_with("https://"));
        assert!(!r.paths.is_empty());
        assert!(r.security_headers.iter().any(|h| h.name == "Content-Security-Policy"));
        assert!(!r.findings.is_empty(), "无安全头的站点应产出发现项");
    }
}
