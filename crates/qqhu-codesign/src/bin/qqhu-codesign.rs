//! qqhu-codesign 命令行入口。
//!
//! 用法：
//!   qqhu-codesign ca create --store <dir> --cn <名称> [--org <组织>] [--country CN] [--days 3650] [--bits 2048]
//!   qqhu-codesign ca export --store <dir> --id <id> --out <ca.cer>
//!   qqhu-codesign cert issue --store <dir> --ca <ca-id> --cn <名称> [--days 730]
//!   qqhu-codesign cert import --store <dir> --pfx <file.pfx> --password <口令>
//!   qqhu-codesign cert list --store <dir>
//!   qqhu-codesign sign --store <dir> --cert <id> [--tsa <url>]... [--no-timestamp] [--recursive]
//!                       [--backup] [--out <dir>] [--skip-third-party] <文件或目录>...
//!   qqhu-codesign verify <文件>...
//!
//! 作为 Tauri `bundle.windows.signCommand` 使用时，直接传单个文件路径，
//! 从环境变量取配置：
//!   QQHU_CODESIGN_STORE  证书库目录（默认：数据目录下 codesign）
//!   QQHU_CODESIGN_ID     签名身份 id
//!   QQHU_CODESIGN_TSA    时间戳地址，逗号分隔（默认公共 TSA）
//!   QQHU_CODESIGN_NO_TIMESTAMP=1  允许无时间戳签名

use qqhu_codesign::model::*;
use qqhu_codesign::store::CodeSignStore;
use qqhu_codesign::{sign, verify, CodeSignError};
use std::path::PathBuf;

fn usage() -> &'static str {
    "用法：\n  qqhu-codesign ca create --store <dir> --cn <名称> [--org <组织>] [--country CN] [--days 3650] [--bits 2048]\n  qqhu-codesign ca export --store <dir> --id <id> --out <ca.cer>\n  qqhu-codesign cert issue --store <dir> --ca <ca-id> --cn <名称> [--org <组织>] [--country CN] [--days 730] [--bits 2048]\n  qqhu-codesign cert import --store <dir> --pfx <file.pfx> --password <口令>\n  qqhu-codesign cert list --store <dir>\n  qqhu-codesign sign --store <dir> --cert <id> [--tsa <url>]... [--no-timestamp] [--recursive] [--backup] [--out <dir>] <文件或目录>...\n  qqhu-codesign verify <文件>..."
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == name {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

fn flag_values(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
                i += 1;
            }
        } else if let Some(v) = args[i].strip_prefix(&format!("{name}=")) {
            out.push(v.to_string());
        }
        i += 1;
    }
    out
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

/// 取位置参数（跳过 --key value 形式的参数对与 --flag）。
fn positionals(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with("--") {
            let name = a.split('=').next().unwrap_or(a);
            if !a.contains('=') && value_flags.contains(&name) {
                i += 1;
            }
        } else {
            out.push(a.clone());
        }
        i += 1;
    }
    out
}

fn require_store(args: &[String]) -> Result<CodeSignStore, String> {
    let dir = flag_value(args, "--store")
        .or_else(|| std::env::var("QQHU_CODESIGN_STORE").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| "缺少 --store <证书库目录>".to_string())?;
    Ok(CodeSignStore::new(dir))
}

fn default_store() -> PathBuf {
    if let Ok(s) = std::env::var("QQHU_CODESIGN_STORE") {
        if !s.trim().is_empty() {
            return PathBuf::from(s);
        }
    }
    if let Ok(d) = std::env::var("QQHU_DATA_DIR") {
        if !d.trim().is_empty() {
            return PathBuf::from(d).join("codesign");
        }
    }
    PathBuf::from("codesign")
}

fn spec_parts(args: &[String], prefix: &str, defaults: (Option<String>, Option<String>, u32, u32)) -> (Option<String>, Option<String>, Option<String>, Option<String>, Option<u32>, Option<u32>) {
    (
        flag_value(args, prefix),
        flag_value(args, "--org").or(defaults.0),
        flag_value(args, "--ou").or(defaults.1),
        flag_value(args, "--country").or(Some("CN".into())),
        flag_value(args, "--days").and_then(|v| v.parse().ok()).or(Some(defaults.2)),
        flag_value(args, "--bits").and_then(|v| v.parse().ok()).or(Some(defaults.3)),
    )
}

fn print_cert(m: &CertMeta) {
    println!(
        "  {}  [{}]  {}  {}  {}  到期 {}（剩 {} 天）  指纹 {}",
        m.id,
        if m.is_ca { "CA" } else { "签名身份" },
        m.common_name,
        m.key_algorithm,
        m.source,
        m.not_after.format("%Y-%m-%d"),
        m.days_remaining,
        m.fingerprint
    );
}

async fn run() -> Result<(), CodeSignError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") {
        println!("{}", usage());
        return Ok(());
    }

    // signCommand 快捷模式：第一个参数是现存文件且设置了 QQHU_CODESIGN_ID
    let first = &args[0];
    if !first.starts_with('-')
        && PathBuf::from(first).is_file()
        && std::env::var("QQHU_CODESIGN_ID").map(|s| !s.is_empty()).unwrap_or(false)
    {
        let store = CodeSignStore::new(default_store());
        let id = std::env::var("QQHU_CODESIGN_ID").unwrap_or_default();
        let identity = store.load_identity(&id)?;
        let tsa: Vec<String> = std::env::var("QQHU_CODESIGN_TSA")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let no_ts = std::env::var("QQHU_CODESIGN_NO_TIMESTAMP").map(|v| v == "1").unwrap_or(false);
        let opts = SignOptions {
            paths: args.clone(),
            recursive: false,
            extensions: vec![],
            tsa_urls: tsa,
            allow_no_timestamp: no_ts,
            skip_third_party: true,
            output_mode: OutputMode::InPlace,
            out_dir: None,
            concurrency: Some(1),
        };
        let batch = sign::batch_sign(&opts, &identity, None).await;
        for r in &batch.results {
            println!("[{}] {}  {}", r.status.as_str(), r.file_name, r.message);
        }
        if batch.failed > 0 {
            return Err(CodeSignError::Invalid("签名失败".into()));
        }
        return Ok(());
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    let value_flags = [
        "--store", "--cn", "--org", "--ou", "--country", "--days", "--bits", "--id", "--out",
        "--ca", "--pfx", "--password", "--cert", "--tsa", "--out", "--concurrency", "--out-dir",
        "--id", "--ext", "--manifest",
    ];
    match cmd {
        "ca" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            let sub_args = if rest.len() > 1 { &rest[1..] } else { &[][..] };
            match sub {
                "create" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    let (cn, org, ou, country, days, bits) = spec_parts(sub_args, "--cn", (None, None, 3650, 2048));
                    let spec = CaSpec {
                        common_name: cn.ok_or_else(|| CodeSignError::Invalid("缺少 --cn".into()))?,
                        organization: org,
                        organizational_unit: ou,
                        country,
                        state: None,
                        locality: None,
                        validity_days: days,
                        key_bits: bits,
                    };
                    let meta = store.create_ca(&spec)?;
                    println!("已创建根 CA：");
                    print_cert(&meta);
                }
                "export" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    let id = flag_value(sub_args, "--id").ok_or_else(|| CodeSignError::Invalid("缺少 --id".into()))?;
                    let out = flag_value(sub_args, "--out").ok_or_else(|| CodeSignError::Invalid("缺少 --out".into()))?;
                    let der = store.export_root_der(&id)?;
                    std::fs::write(&out, &der)?;
                    println!("已导出根证书（DER）：{out}");
                }
                "list" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    for m in store.list_cas()? {
                        print_cert(&m);
                    }
                }
                _ => return Err(CodeSignError::Invalid(usage().into())),
            }
        }
        "cert" => {
            let sub = rest.first().map(String::as_str).unwrap_or("");
            let sub_args = if rest.len() > 1 { &rest[1..] } else { &[][..] };
            match sub {
                "issue" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    let ca = flag_value(sub_args, "--ca").ok_or_else(|| CodeSignError::Invalid("缺少 --ca".into()))?;
                    let (cn, org, ou, country, days, bits) = spec_parts(sub_args, "--cn", (None, None, 730, 2048));
                    let spec = IdentitySpec {
                        ca_id: Some(ca),
                        common_name: cn.ok_or_else(|| CodeSignError::Invalid("缺少 --cn".into()))?,
                        organization: org,
                        organizational_unit: ou,
                        country,
                        validity_days: days,
                        key_bits: bits,
                    };
                    let meta = store.issue_identity(&spec)?;
                    println!("已签发数字签名证书：");
                    print_cert(&meta);
                }
                "import" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    let pfx = flag_value(sub_args, "--pfx").ok_or_else(|| CodeSignError::Invalid("缺少 --pfx".into()))?;
                    let password = flag_value(sub_args, "--password").unwrap_or_default();
                    let bytes = std::fs::read(&pfx)?;
                    let meta = store.import_pfx(&bytes, &password)?;
                    println!("已导入签名身份：");
                    print_cert(&meta);
                }
                "list" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    for m in store.list_identities()? {
                        print_cert(&m);
                    }
                }
                "export-pfx" => {
                    let store = require_store(sub_args).map_err(CodeSignError::Invalid)?;
                    let id = flag_value(sub_args, "--id").ok_or_else(|| CodeSignError::Invalid("缺少 --id".into()))?;
                    let out = flag_value(sub_args, "--out").ok_or_else(|| CodeSignError::Invalid("缺少 --out".into()))?;
                    let password = flag_value(sub_args, "--password").unwrap_or_default();
                    let identity = store.load_identity(&id)?;
                    let pfx = qqhu_codesign::cert::to_pfx(&identity.cert_der, &identity.key_pkcs8_der, &identity.chain_ders, &password, &identity.subject)?;
                    std::fs::write(&out, pfx)?;
                    println!("已导出 PFX：{out}");
                }
                _ => return Err(CodeSignError::Invalid(usage().into())),
            }
        }
        "sign" => {
            let store = require_store(rest).map_err(CodeSignError::Invalid)?;
            let cert_id = flag_value(rest, "--cert").ok_or_else(|| CodeSignError::Invalid("缺少 --cert".into()))?;
            let identity = store.load_identity(&cert_id)?;
            let paths = positionals(rest, &value_flags);
            if paths.is_empty() {
                return Err(CodeSignError::Invalid("未指定待签名文件".into()));
            }
            let out_dir = flag_value(rest, "--out");
            let output_mode = if out_dir.is_some() {
                OutputMode::OutDir
            } else if has_flag(rest, "--backup") {
                OutputMode::Backup
            } else {
                OutputMode::InPlace
            };
            let mut tsa = flag_values(rest, "--tsa");
            let no_ts = has_flag(rest, "--no-timestamp") || has_flag(rest, "--allow-no-timestamp");
            if no_ts {
                tsa.clear();
            }
            let opts = SignOptions {
                paths,
                recursive: has_flag(rest, "--recursive"),
                extensions: flag_values(rest, "--ext"),
                tsa_urls: tsa,
                allow_no_timestamp: no_ts,
                skip_third_party: !has_flag(rest, "--no-skip-third-party"),
                output_mode,
                out_dir,
                concurrency: flag_value(rest, "--concurrency").and_then(|v| v.parse().ok()),
            };
            let batch = sign::batch_sign(&opts, &identity, None).await;
            for r in &batch.results {
                println!(
                    "[{}] {}  {}  {}",
                    r.status.as_str(),
                    r.file_name,
                    r.message,
                    r.timestamp_time
                        .map(|t| format!("时间戳 {}", t.format("%Y-%m-%d %H:%M:%SZ")))
                        .unwrap_or_default()
                );
            }
            println!(
                "合计 {}：成功 {}，跳过 {}，失败 {}",
                batch.total, batch.signed, batch.skipped, batch.failed
            );
            if let Some(m) = flag_value(rest, "--manifest") {
                std::fs::write(&m, sign::manifest_json(&batch)?)?;
                println!("manifest 已写入：{m}");
            }
            if batch.failed > 0 {
                return Err(CodeSignError::Invalid("存在签名失败的文件".into()));
            }
        }
        "verify" => {
            let paths = positionals(rest, &value_flags);
            if paths.is_empty() {
                return Err(CodeSignError::Invalid("未指定待验证文件".into()));
            }
            let mut bad = 0;
            for p in paths {
                let report = verify::verify_file(&PathBuf::from(&p));
                println!(
                    "[{}] {}  {}\n    签名者：{}  指纹：{}\n    时间戳：{}",
                    report.status,
                    p,
                    report.message,
                    report.signer_subject,
                    report.signer_fingerprint,
                    report
                        .timestamp
                        .as_ref()
                        .and_then(|t| t.gen_time)
                        .map(|t| format!("{}", t.format("%Y-%m-%d %H:%M:%SZ")))
                        .unwrap_or_else(|| "无".into())
                );
                if report.status == "invalid" || report.status == "unsigned" {
                    bad += 1;
                }
            }
            if bad > 0 {
                return Err(CodeSignError::Invalid("存在验签未通过的文件".into()));
            }
        }
        other => {
            return Err(CodeSignError::Invalid(format!("未知命令：{other}\n{}", usage())));
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("错误：{e}");
        std::process::exit(1);
    }
}
