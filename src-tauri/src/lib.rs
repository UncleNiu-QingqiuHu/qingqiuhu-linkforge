//! 应用入口：注册命令、初始化日志。

pub mod agent;
pub mod codesign;
pub mod commands;
pub mod connections;
pub mod insight;
pub mod mcp_stdio;
pub mod netinfo;
pub mod paths;
pub mod portscan;
pub mod renewal;
pub mod tray;
pub mod updater;

use tauri::Manager;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(commands::ScanState::default())
        .manage(portscan::PortScanState::default())
        .manage(renewal::RenewalState::default())
        .manage(agent::AgentState::default())
        .setup(|app| {
            // 数据目录必须先就绪：报告、证书库、Agent 配置全都挂在它下面。
            // 失败就直接拦在这里 —— 放过去只会在第一次写文件时抛出无关的错。
            let data = paths::init().map_err(|e| {
                eprintln!("[启动失败] {e}");
                e.to_string()
            })?;
            if !data.migrated.is_empty() {
                eprintln!(
                    "[数据迁移] 已从 {} 迁移：{}",
                    data.migrated_from
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    data.migrated.join("、")
                );
            }
            // 后台续期：启动即检查一次，之后每 6 小时一轮
            renewal::spawn(app.handle().clone());
            // 在线更新：启动后延迟检查一次，之后每 6 小时一轮，可自动下载待确认安装
            app.manage(updater::UpdateState::new());
            updater::spawn(app.handle().clone());
            // 托盘常驻：关闭窗口后应用继续留在托盘
            tray::setup(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| tray::on_window_event(window, event))
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::local_network,
            netinfo::host_network_info,
            netinfo::host_system_status,
            connections::local_connections,
            netinfo::public_ip_probe,
            commands::ssl_check,
            commands::trace_route,
            commands::probe_mtu,
            commands::pki_overview,
            commands::pki_create_ca,
            commands::pki_delete_ca,
            commands::pki_issue,
            commands::pki_delete_cert,
            commands::pki_export_pfx,
            commands::pki_cert_text,
            commands::pki_dir_of,
            codesign::codesign_overview,
            codesign::codesign_create_ca,
            codesign::codesign_issue_identity,
            codesign::codesign_import_pfx,
            codesign::codesign_delete_ca,
            codesign::codesign_delete_identity,
            codesign::codesign_export_root,
            codesign::codesign_export_pfx,
            codesign::codesign_dir_of,
            codesign::codesign_collect_files,
            codesign::codesign_sign_batch,
            codesign::codesign_verify_files,
            codesign::codesign_save_manifest,
            commands::acme_overview,
            commands::acme_issue,
            commands::acme_delete_cert,
            commands::acme_cert_text,
            commands::acme_export_pfx,
            commands::acme_dir_of,
            commands::acme_set_auto_renew,
            commands::acme_renewal_status,
            commands::acme_check_renewals,
            commands::acme_renew_now,
            commands::about_info,
            commands::license_text,
            commands::subnet_calc,
            commands::subnet_from_cidr,
            commands::subnet_subdivide,
            commands::subnet_calc_v6,
            insight::dns_record_types,
            insight::dns_diagnose,
            insight::web_exposure_check,
            insight::subdomain_enum,
            insight::baseline_load,
            insight::baseline_save,
            insight::baseline_export,
            insight::baseline_auto_check,
            insight::portscan_history,
            insight::portscan_compare,
            commands::run_diagnosis,
            commands::ip_scan_start,
            commands::ip_scan_cancel,
            commands::ip_scan_export_csv,
            commands::mac_scan_run,
            commands::mac_scan_export_csv,
            portscan::portscan_agreement,
            portscan::portscan_accept_agreement,
            portscan::portscan_revoke_agreement,
            portscan::portscan_tools,
            portscan::portscan_set_tool_path,
            portscan::portscan_start,
            portscan::portscan_custom_start,
            portscan::portscan_cancel,
            agent::agent_config,
            agent::agent_save_model,
            agent::agent_delete_model,
            agent::agent_fetch_models,
            agent::agent_set_key,
            agent::agent_set_active_model,
            agent::agent_set_options,
            agent::agent_set_permission,
            agent::agent_set_persona,
            agent::agent_skills,
            agent::agent_scan_skills,
            agent::agent_import_skill,
            agent::agent_set_skill_enabled,
            agent::agent_delete_skill,
            agent::agent_chat,
            agent::agent_cancel,
            agent::agent_confirm,
            agent::agent_status,
            agent::agent_sessions,
            agent::agent_session_get,
            agent::agent_session_new,
            agent::agent_session_save,
            agent::agent_session_rename,
            agent::agent_session_delete,
            agent::agent_session_append,
            agent::agent_session_export,
            mcp_stdio::agent_mcp_set_enabled,
            updater::update_status,
            updater::update_config_get,
            updater::update_config_set,
            updater::update_check,
            updater::update_download,
            updater::update_install,
        ])
        .run(tauri::generate_context!())
        .expect("应用启动失败");
}
