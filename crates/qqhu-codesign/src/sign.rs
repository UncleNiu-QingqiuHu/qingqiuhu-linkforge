//! 单文件签名、批量调度与原子写回。

use crate::cert;
use crate::model::*;
use crate::pe;
use crate::pkcs7;
use crate::store::SigningIdentity;
use crate::timestamp;
use crate::CodeSignError;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// 单个 PE 的签名产物与关键元数据。
pub struct SignedOutcome {
    pub bytes: Vec<u8>,
    pub signer_subject: String,
    pub signer_fingerprint: String,
    pub timestamp_time: Option<DateTime<Utc>>,
    pub tsa_subject: Option<String>,
    pub timestamped: bool,
}

/// 对内存中的 PE 字节签名（可选 RFC 3161 时间戳），签名后立即自检。
pub async fn sign_pe_bytes(
    pe_bytes: &[u8],
    identity: &SigningIdentity,
    tsa_urls: &[String],
    allow_no_timestamp: bool,
) -> Result<SignedOutcome, CodeSignError> {
    let base = pe::prepare_base(pe_bytes)?;
    let digest = pe::digest_of_base(&base)?;
    let key = cert::load_private_key(&identity.key_pkcs8_der)?;
    let signing_time = Utc::now();
    let core = pkcs7::sign_core(&digest, &key, signing_time)?;

    let mut token: Option<Vec<u8>> = None;
    let mut timestamp_time = None;
    let mut tsa_subject = None;
    let mut timestamped = false;
    if tsa_urls.is_empty() {
        if !allow_no_timestamp {
            return Err(CodeSignError::Timestamp("未配置时间戳服务地址".into()));
        }
    } else {
        match timestamp::fetch_timestamp(&core.signature, tsa_urls).await {
            Ok(ts) => {
                timestamp_time = Some(ts.parsed.gen_time);
                tsa_subject = ts.parsed.tsa_subject.clone();
                token = Some(ts.token_der);
                timestamped = true;
            }
            Err(e) => {
                if !allow_no_timestamp {
                    return Err(e);
                }
            }
        }
    }

    let pkcs7_der = pkcs7::assemble_pkcs7(&core, &identity.cert_der, &identity.chain_ders, token.as_deref())?;

    // 签名后立即自检：密码学结构不通过就不落盘
    let check = pkcs7::parse_and_verify(&pkcs7_der, &digest)?;
    if !check.signature_verified || !check.content_digest_ok {
        return Err(CodeSignError::Pkcs7("签名后自检失败，产物未写入".into()));
    }

    let signed = pe::attach_signature(base, &pkcs7_der)?;
    if pe::authenticode_digest(&signed)? != digest {
        return Err(CodeSignError::Pe("签名后摘要不一致".into()));
    }

    Ok(SignedOutcome {
        bytes: signed,
        signer_subject: identity.subject.clone(),
        signer_fingerprint: identity.fingerprint.clone(),
        timestamp_time,
        tsa_subject,
        timestamped,
    })
}

/// 检查已有签名的发布者是否与本身份不同（第三方已签）。
fn existing_signer_is_third_party(data: &[u8], identity: &SigningIdentity) -> (bool, bool) {
    if !pe::has_signature(data) {
        return (false, false);
    }
    let Ok(digest) = pe::authenticode_digest(data) else {
        return (true, true);
    };
    let Ok(Some(p7)) = pe::extract_cert_table(data) else {
        return (true, true);
    };
    match pkcs7::parse_and_verify(&p7, &digest) {
        Ok(parsed) => match cert::parse_cert(&parsed.signer_cert_der) {
            Ok(info) => (true, info.fingerprint != identity.fingerprint),
            Err(_) => (true, true),
        },
        Err(_) => (true, true),
    }
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), CodeSignError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.qqhusign.tmp"));
    std::fs::write(&tmp, bytes).map_err(|e| CodeSignError::Io(format!("写入临时文件失败：{e}")))?;
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CodeSignError::Io(format!("替换目标文件失败（可能被占用）：{e}")));
    }
    Ok(())
}

fn failed(path: &Path, msg: impl Into<String>) -> FileSignResult {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    FileSignResult {
        path: path.to_string_lossy().to_string(),
        file_name,
        status: SignStatus::Failed,
        message: msg.into(),
        size_before: 0,
        size_after: 0,
        sha256_before: String::new(),
        sha256_after: String::new(),
        signer_subject: String::new(),
        signer_fingerprint: String::new(),
        timestamp_time: None,
        tsa_subject: None,
        timestamped: false,
        had_previous_signature: false,
    }
}

/// 签名单个文件并按输出模式落盘。
pub async fn sign_file(
    path: &Path,
    identity: &SigningIdentity,
    opts: &SignOptions,
) -> FileSignResult {
    let base_result = |status: SignStatus, message: String| FileSignResult {
        path: path.to_string_lossy().to_string(),
        file_name: path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string(),
        status,
        message,
        size_before: 0,
        size_after: 0,
        sha256_before: String::new(),
        sha256_after: String::new(),
        signer_subject: identity.subject.clone(),
        signer_fingerprint: identity.fingerprint.clone(),
        timestamp_time: None,
        tsa_subject: None,
        timestamped: false,
        had_previous_signature: false,
    };

    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => return failed(path, format!("读取失败：{e}")),
    };
    let sha_before = sha256_hex(&data);
    let (had_sig, third_party) = existing_signer_is_third_party(&data, identity);
    if had_sig && third_party && opts.skip_third_party {
        let mut r = base_result(
            SignStatus::Skipped,
            "已有其他发布者的签名，按设置跳过".into(),
        );
        r.size_before = data.len() as u64;
        r.size_after = data.len() as u64;
        r.sha256_before = sha_before.clone();
        r.sha256_after = sha_before;
        r.had_previous_signature = true;
        return r;
    }

    // 显式允许无时间戳且未配置地址时，跳过时间戳步骤（离线签发 / 单测用）
    let tsa = if opts.tsa_urls.is_empty() && opts.allow_no_timestamp {
        Vec::new()
    } else {
        opts.normalized_tsa()
    };
    let signed = match sign_pe_bytes(&data, identity, &tsa, opts.allow_no_timestamp).await {
        Ok(s) => s,
        Err(e) => {
            let mut r = failed(path, e.to_string());
            r.size_before = data.len() as u64;
            r.sha256_before = sha_before;
            r.had_previous_signature = had_sig;
            return r;
        }
    };

    // 落盘
    let write_result = match opts.output_mode {
        OutputMode::InPlace => write_atomic(path, &signed.bytes),
        OutputMode::Backup => {
            let bak = PathBuf::from(format!("{}.bak", path.to_string_lossy()));
            match std::fs::write(&bak, &data) {
                Ok(()) => write_atomic(path, &signed.bytes),
                Err(e) => Err(CodeSignError::Io(format!("写入备份失败：{e}"))),
            }
        }
        OutputMode::OutDir => {
            let dir = opts
                .out_dir
                .clone()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            match dir {
                Some(d) => {
                    if let Err(e) = std::fs::create_dir_all(&d) {
                        Err(CodeSignError::Io(format!("创建输出目录失败：{e}")))
                    } else {
                        let target = d.join(path.file_name().unwrap_or_default());
                        write_atomic(&target, &signed.bytes)
                    }
                }
                None => Err(CodeSignError::Invalid("未指定输出目录".into())),
            }
        }
    };
    if let Err(e) = write_result {
        let mut r = failed(path, e.to_string());
        r.size_before = data.len() as u64;
        r.sha256_before = sha_before;
        return r;
    }

    let mut r = base_result(
        SignStatus::Signed,
        if signed.timestamped {
            "签名并附加时间戳成功".into()
        } else {
            "签名成功（未附加时间戳）".into()
        },
    );
    r.size_before = data.len() as u64;
    r.size_after = signed.bytes.len() as u64;
    r.sha256_before = sha_before;
    r.sha256_after = sha256_hex(&signed.bytes);
    r.timestamp_time = signed.timestamp_time;
    r.tsa_subject = signed.tsa_subject;
    r.timestamped = signed.timestamped;
    r.had_previous_signature = had_sig;
    r
}

/// 展开批量目标：目录按扩展名过滤（可选递归），显式文件不按扩展名过滤。
pub fn collect_targets(paths: &[String], recursive: bool, exts: &[String]) -> Vec<PathBuf> {
    let exts: Vec<String> = exts.iter().map(|e| e.to_ascii_lowercase()).collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for raw in paths {
        let p = PathBuf::from(raw);
        if p.is_file() {
            out.push(p);
        } else if p.is_dir() {
            walk_dir(&p, recursive, &exts, &mut out, 0);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn walk_dir(dir: &Path, recursive: bool, exts: &[String], out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 32 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let Ok(ft) = std::fs::symlink_metadata(&p).map(|m| m.file_type()) else {
            continue;
        };
        if ft.is_dir() {
            if recursive {
                walk_dir(&p, true, exts, out, depth + 1);
            }
        } else if ft.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if exts.is_empty() || exts.contains(&ext) {
                out.push(p);
            }
        }
    }
}

/// 批量签名，带并发上限；单文件失败不影响其它文件。
pub async fn batch_sign(
    opts: &SignOptions,
    identity: &SigningIdentity,
    progress: Option<&(dyn Fn(&FileSignResult) + Send + Sync)>,
) -> BatchResult {
    let started_at = Utc::now();
    let exts = opts.normalized_extensions();
    let targets = collect_targets(&opts.paths, opts.recursive, &exts);
    let concurrency = opts.normalized_concurrency();

    let mut results: Vec<FileSignResult> = Vec::with_capacity(targets.len());
    let mut set = tokio::task::JoinSet::new();
    let mut iter = targets.into_iter();
    let opts_arc = std::sync::Arc::new(opts.clone());
    let identity = identity.clone();

    loop {
        while set.len() < concurrency {
            let Some(path) = iter.next() else { break };
            let opts = opts_arc.clone();
            let identity = identity.clone();
            set.spawn(async move { sign_file(&path, &identity, &opts).await });
        }
        match set.join_next().await {
            Some(Ok(res)) => {
                if let Some(cb) = progress {
                    cb(&res);
                }
                results.push(res);
            }
            Some(Err(e)) => {
                results.push(failed(Path::new(""), format!("任务异常终止：{e}")));
            }
            None => break,
        }
    }
    results.sort_by(|a, b| a.path.cmp(&b.path));
    let signed = results.iter().filter(|r| r.status == SignStatus::Signed).count();
    let skipped = results.iter().filter(|r| r.status == SignStatus::Skipped).count();
    let failed_n = results.iter().filter(|r| r.status == SignStatus::Failed).count();
    BatchResult {
        total: results.len(),
        signed,
        skipped,
        failed: failed_n,
        started_at,
        finished_at: Utc::now(),
        results,
    }
}

/// 批量结果写成 manifest JSON。
pub fn manifest_json(batch: &BatchResult) -> Result<String, CodeSignError> {
    serde_json::to_string_pretty(batch).map_err(|e| CodeSignError::Store(format!("manifest 序列化失败：{e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert as cert_mod;
    use std::io::Write;

    fn identity() -> (tempfile::TempDir, SigningIdentity) {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::store::CodeSignStore::new(tmp.path().join("codesign"));
        let ca = store
            .create_ca(&CaSpec {
                common_name: "测试根 CA".into(),
                organization: None,
                organizational_unit: None,
                country: Some("CN".into()),
                state: None,
                locality: None,
                validity_days: Some(365),
                key_bits: Some(2048),
            })
            .unwrap();
        let meta = store
            .issue_identity(&IdentitySpec {
                ca_id: Some(ca.id),
                common_name: "测试签名证书".into(),
                organization: None,
                organizational_unit: None,
                country: Some("CN".into()),
                validity_days: Some(365),
                key_bits: Some(2048),
            })
            .unwrap();
        let id = store.load_identity(&meta.id).unwrap();
        (tmp, id)
    }

    #[test]
    fn batch_sign_without_timestamp_roundtrip() {
        let (_tmp, id) = identity();
        let work = tempfile::tempdir().unwrap();
        let pe = crate::pe::minimal_pe(333);
        let f1 = work.path().join("a.exe");
        let f2 = work.path().join("b.dll");
        let f3 = work.path().join("note.txt");
        std::fs::File::create(&f1).unwrap().write_all(&pe).unwrap();
        std::fs::File::create(&f2).unwrap().write_all(&pe).unwrap();
        std::fs::File::create(&f3).unwrap().write_all(b"hello").unwrap();

        let opts = SignOptions {
            paths: vec![work.path().to_string_lossy().to_string()],
            recursive: false,
            extensions: vec!["exe".into(), "dll".into()],
            tsa_urls: vec![],
            allow_no_timestamp: true,
            skip_third_party: true,
            output_mode: OutputMode::InPlace,
            out_dir: None,
            concurrency: Some(2),
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let batch = rt.block_on(batch_sign(&opts, &id, None));
        assert_eq!(batch.total, 2);
        assert_eq!(batch.signed, 2);
        assert_eq!(batch.failed, 0);

        // 每个签出的文件都能通过自研验签
        let rep = crate::verify::verify_file(&f1);
        assert!(rep.signature_ok, "{}", rep.message);
        assert!(rep.pe_digest_ok);
        assert!(rep.signer_subject.contains("测试签名证书"));
        // txt 未被动过
        assert_eq!(std::fs::read(&f3).unwrap(), b"hello");

        // 重签不会叠加证书表
        let size1 = std::fs::metadata(&f1).unwrap().len();
        let batch2 = rt.block_on(batch_sign(&opts, &id, None));
        assert_eq!(batch2.signed, 2);
        let rep2 = crate::verify::verify_file(&f1);
        assert!(rep2.signature_ok);
        let size2 = std::fs::metadata(&f1).unwrap().len();
        assert!(size2 <= size1 + 8, "重签不应持续膨胀：{size1} -> {size2}");
    }

    #[test]
    fn third_party_signature_is_skipped() {
        let (_tmp, id) = identity();
        let (_tmp2, other) = identity();
        let work = tempfile::tempdir().unwrap();
        let pe = crate::pe::minimal_pe(64);
        let f = work.path().join("lib.dll");
        // 用另一套证书先签一遍
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let signed = rt.block_on(sign_pe_bytes(&pe, &other, &[], true)).unwrap();
        std::fs::write(&f, &signed.bytes).unwrap();

        let opts = SignOptions {
            paths: vec![f.to_string_lossy().to_string()],
            recursive: false,
            extensions: vec![],
            tsa_urls: vec![],
            allow_no_timestamp: true,
            skip_third_party: true,
            output_mode: OutputMode::InPlace,
            out_dir: None,
            concurrency: None,
        };
        let batch = rt.block_on(batch_sign(&opts, &id, None));
        assert_eq!(batch.skipped, 1);
        assert_eq!(batch.signed, 0);
        // 文件字节没变
        assert_eq!(std::fs::read(&f).unwrap(), signed.bytes);
    }

    #[test]
    fn bad_timestamp_fails_without_touching_original() {
        let (_tmp, id) = identity();
        let work = tempfile::tempdir().unwrap();
        let pe = crate::pe::minimal_pe(64);
        let f = work.path().join("a.exe");
        std::fs::write(&f, &pe).unwrap();
        let opts = SignOptions {
            paths: vec![f.to_string_lossy().to_string()],
            recursive: false,
            extensions: vec![],
            tsa_urls: vec!["http://127.0.0.1:1/tsa".into()],
            allow_no_timestamp: false,
            skip_third_party: true,
            output_mode: OutputMode::InPlace,
            out_dir: None,
            concurrency: None,
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let batch = rt.block_on(batch_sign(&opts, &id, None));
        assert_eq!(batch.failed, 1);
        assert_eq!(std::fs::read(&f).unwrap(), pe, "时间戳失败不应改动原文件");
    }

    #[test]
    fn collect_targets_recursive_filters() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a.exe"), b"x").unwrap();
        std::fs::write(dir.path().join("b.txt"), b"x").unwrap();
        std::fs::write(dir.path().join("sub/c.dll"), b"x").unwrap();
        let exts = vec!["exe".to_string(), "dll".to_string()];
        let flat = collect_targets(&[dir.path().to_string_lossy().to_string()], false, &exts);
        assert_eq!(flat.len(), 1);
        let rec = collect_targets(&[dir.path().to_string_lossy().to_string()], true, &exts);
        assert_eq!(rec.len(), 2);
    }

    #[test]
    fn sha_prefix_is_stable() {
        assert_eq!(cert_mod::parse_cert(&crate::pe::minimal_pe(0)).is_err(), true);
        assert_eq!(sha256_hex(b"abc").len(), 64);
    }
}
