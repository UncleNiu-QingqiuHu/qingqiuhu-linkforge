//! 数字签名模块的 Tauri 命令层。
//!
//! 业务逻辑都在 `qqhu-codesign` crate；这里只负责目录解析、进度事件与导出路径。

use chrono::Utc;
use qqhu_codesign::model::*;
use qqhu_codesign::store::CodeSignStore;
use qqhu_codesign::{cert, sign, verify};
use serde::Serialize;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter};

pub const CODESIGN_PROGRESS_EVENT: &str = "codesign-progress";

fn store() -> CodeSignStore {
    CodeSignStore::new(crate::paths::codesign_dir())
}

fn exports_dir() -> PathBuf {
    let dir = crate::paths::codesign_dir().join("exports");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn manifests_dir() -> PathBuf {
    let dir = crate::paths::codesign_dir().join("manifests");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeSignOverview {
    pub cas: Vec<CertMeta>,
    pub identities: Vec<CertMeta>,
    pub root_dir: String,
    pub secret_backend: String,
    pub default_tsa: Vec<String>,
}

#[tauri::command]
pub fn codesign_overview() -> Result<CodeSignOverview, String> {
    let store = store();
    Ok(CodeSignOverview {
        cas: store.list_cas().map_err(|e| e.to_string())?,
        identities: store.list_identities().map_err(|e| e.to_string())?,
        root_dir: store.root().to_string_lossy().to_string(),
        secret_backend: store.backend().to_string(),
        default_tsa: DEFAULT_TSA_URLS.iter().map(|s| s.to_string()).collect(),
    })
}

#[tauri::command]
pub fn codesign_create_ca(spec: CaSpec) -> Result<CertMeta, String> {
    store().create_ca(&spec).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn codesign_issue_identity(spec: IdentitySpec) -> Result<CertMeta, String> {
    store().issue_identity(&spec).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn codesign_import_pfx(pfx_path: String, password: String) -> Result<CertMeta, String> {
    let bytes = std::fs::read(pfx_path.trim()).map_err(|e| format!("读取 PFX 失败：{e}"))?;
    store()
        .import_pfx(&bytes, &password)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn codesign_delete_ca(id: String) -> Result<(), String> {
    store().delete_ca(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn codesign_delete_identity(id: String) -> Result<(), String> {
    store().delete_identity(&id).map_err(|e| e.to_string())
}

/// 导出根证书 DER 到数据目录下的 `exports/`，返回文件路径。
#[tauri::command]
pub fn codesign_export_root(ca_id: String) -> Result<String, String> {
    let der = store().export_root_der(&ca_id).map_err(|e| e.to_string())?;
    let path = exports_dir().join(format!("codesign-ca-{ca_id}.cer"));
    std::fs::write(&path, der).map_err(|e| format!("写入根证书失败：{e}"))?;
    Ok(path.to_string_lossy().to_string())
}

/// 按用户指定口令导出签名身份 PFX（用于备份或迁移到其它机器）。
#[tauri::command]
pub fn codesign_export_pfx(id: String, password: String) -> Result<String, String> {
    if password.trim().len() < 4 {
        return Err("导出 PFX 的口令至少 4 位。".into());
    }
    let store = store();
    let identity = store.load_identity(&id).map_err(|e| e.to_string())?;
    let pfx = cert::to_pfx(
        &identity.cert_der,
        &identity.key_pkcs8_der,
        &identity.chain_ders,
        &password,
        &identity.subject,
    )
    .map_err(|e| e.to_string())?;
    let path = exports_dir().join(format!("codesign-identity-{id}.pfx"));
    std::fs::write(&path, pfx).map_err(|e| format!("写入 PFX 失败：{e}"))?;
    Ok(path.to_string_lossy().to_string())
}

#[tauri::command]
pub fn codesign_dir_of(kind: String, id: String) -> Result<String, String> {
    let dir = match kind.as_str() {
        "ca" => crate::paths::codesign_dir().join("cas").join(&id),
        _ => crate::paths::codesign_dir().join("identities").join(&id),
    };
    if dir.exists() {
        Ok(dir.to_string_lossy().to_string())
    } else {
        Err("目录不存在".into())
    }
}

/// 预扫描待签名文件列表，供界面在签名前展示。
#[tauri::command]
pub fn codesign_collect_files(paths: Vec<String>, recursive: bool, extensions: Vec<String>) -> Vec<String> {
    let exts: Vec<String> = extensions
        .iter()
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect();
    let exts = if exts.is_empty() {
        vec!["exe".to_string(), "dll".to_string()]
    } else {
        exts
    };
    sign::collect_targets(&paths, recursive, &exts)
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect()
}

/// 批量签名：进度通过 `codesign-progress` 事件逐文件推送，全部结束返回汇总。
#[tauri::command]
pub async fn codesign_sign_batch(
    app: AppHandle,
    identity_id: String,
    options: SignOptions,
) -> Result<BatchResult, String> {
    let identity = store().load_identity(&identity_id).map_err(|e| e.to_string())?;
    let progress = move |result: &FileSignResult| {
        let _ = app.emit(CODESIGN_PROGRESS_EVENT, result);
    };
    let batch = sign::batch_sign(&options, &identity, Some(&progress)).await;
    Ok(batch)
}

/// 批量验签（阻塞调用放到阻塞线程池，避免卡住 UI）。
#[tauri::command]
pub async fn codesign_verify_files(paths: Vec<String>) -> Result<Vec<VerifyReport>, String> {
    tokio::task::spawn_blocking(move || {
        paths
            .iter()
            .map(|p| verify::verify_file(&PathBuf::from(p)))
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| format!("验签任务异常：{e}"))
}

/// 保存批量结果 manifest；未指定路径时写入 `codesign/manifests/`。
#[tauri::command]
pub fn codesign_save_manifest(batch: BatchResult, out_path: Option<String>) -> Result<String, String> {
    let json = sign::manifest_json(&batch).map_err(|e| e.to_string())?;
    let path = match out_path.filter(|p| !p.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => manifests_dir().join(format!(
            "batch-{}.json",
            Utc::now().format("%Y%m%d-%H%M%S")
        )),
    };
    std::fs::write(&path, json).map_err(|e| format!("写入 manifest 失败：{e}"))?;
    Ok(path.to_string_lossy().to_string())
}
