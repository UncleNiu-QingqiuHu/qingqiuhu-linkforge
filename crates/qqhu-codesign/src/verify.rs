//! 签名验证：纯 Rust 密码学校验 + Windows 下 WinVerifyTrust 权威判定。

use crate::cert;
use crate::model::{TimestampInfo, VerifyReport};
use crate::pe;
use crate::pkcs7;
use crate::timestamp;
use sha2::{Digest, Sha256};
use std::path::Path;

fn base_report(path: &Path) -> VerifyReport {
    VerifyReport {
        path: path.to_string_lossy().to_string(),
        file_name: path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string(),
        status: "invalid".into(),
        message: String::new(),
        pe_digest_ok: false,
        signature_ok: false,
        digest_algorithm: String::new(),
        signer_subject: String::new(),
        signer_issuer: String::new(),
        signer_fingerprint: String::new(),
        serial: String::new(),
        not_before: None,
        not_after: None,
        timestamp: None,
        windows_trust_code: None,
        system_trusted: false,
    }
}

#[cfg(target_os = "windows")]
mod win {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        file_path: *const u16,
        file_handle: *mut c_void,
        known_subject: *mut c_void,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        policy_callback_data: *mut c_void,
        sip_client_data: *mut c_void,
        ui_choice: u32,
        revocation_checks: u32,
        union_choice: u32,
        file: *mut WintrustFileInfo,
        state_action: u32,
        state_data: *mut c_void,
        url_reference: *const u16,
        prov_flags: u32,
        ui_context: u32,
        signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(hwnd: *mut c_void, action: *const Guid, data: *mut c_void) -> i32;
    }

    /// 返回 WinVerifyTrust 的 HRESULT（0 表示 Windows 认可签名有效）。
    pub fn verify_trust(path: &Path) -> i32 {
        const WTD_UI_NONE: u32 = 2;
        const WTD_REVOKE_NONE: u32 = 0;
        const WTD_CHOICE_FILE: u32 = 1;
        const WTD_STATEACTION_VERIFY: u32 = 1;
        const WTD_STATEACTION_CLOSE: u32 = 2;
        // WTD_CACHE_ONLY_URL_RETRIEVAL：避免离线环境因联网吊销检查超时
        const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;

        let action = Guid {
            data1: 0x00aac56b,
            data2: 0xcd44,
            data3: 0x11d0,
            data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
        };
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut file = WintrustFileInfo {
            cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
            file_path: wide.as_ptr(),
            file_handle: std::ptr::null_mut(),
            known_subject: std::ptr::null_mut(),
        };
        let mut data = WintrustData {
            cb_struct: std::mem::size_of::<WintrustData>() as u32,
            policy_callback_data: std::ptr::null_mut(),
            sip_client_data: std::ptr::null_mut(),
            ui_choice: WTD_UI_NONE,
            revocation_checks: WTD_REVOKE_NONE,
            union_choice: WTD_CHOICE_FILE,
            file: &mut file,
            state_action: WTD_STATEACTION_VERIFY,
            state_data: std::ptr::null_mut(),
            url_reference: std::ptr::null(),
            prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ui_context: 0,
            signature_settings: std::ptr::null_mut(),
        };
        let code = unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &action,
                &mut data as *mut WintrustData as *mut c_void,
            )
        };
        data.state_action = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                std::ptr::null_mut(),
                &action,
                &mut data as *mut WintrustData as *mut c_void,
            );
        }
        code
    }
}

fn trust_code_is_untrusted(code: i32) -> bool {
    // TRUST_E_NOSIGNATURE / CERT_E_UNTRUSTEDROOT / CERT_E_CHAINING / CERT_E_UNTRUSTEDTESTROOT /
    // TRUST_E_EXPLICIT_DISTRUST / CERT_E_WRONG_USAGE
    matches!(
        code as u32,
        0x800B0100 | 0x800B0109 | 0x800B010A | 0x800B010D | 0x800B0111 | 0x800B0110
    )
}

fn trust_code_text(code: i32) -> String {
    match code as u32 {
        0 => "Windows 信任校验通过".into(),
        0x800B0100 => "Windows：未找到签名（TRUST_E_NOSIGNATURE）".into(),
        0x800B0109 => "Windows：根证书不受信任（CERT_E_UNTRUSTEDROOT），请将根证书导入受信任的根证书颁发机构".into(),
        0x800B010A => "Windows：证书链无法构建（CERT_E_CHAINING）".into(),
        0x800B0101 => "Windows：证书已过期（CERT_E_EXPIRED）".into(),
        0x800B010C => "Windows：证书已被吊销（CERT_E_REVOKED）".into(),
        0x80096010 => "Windows：摘要不匹配，签名无效（TRUST_E_BAD_DIGEST）".into(),
        0x800B0111 => "Windows：该发布者被显式不信任（TRUST_E_EXPLICIT_DISTRUST）".into(),
        other => format!("Windows 信任校验失败（HRESULT 0x{other:08X}）"),
    }
}

/// 在非 Windows 平台上检查叶证书是否可由内嵌证书链验证（仅密码学层面）。
#[cfg(not(target_os = "windows"))]
fn embedded_chain_cryptographically_ok(parsed: &pkcs7::ParsedSignature) -> bool {
    let Ok(leaf) = cert::parse_cert(&parsed.signer_cert_der) else {
        return false;
    };
    let leaf_key = cert::rsa_public_from_cert(&parsed.signer_cert_der).ok();
    if leaf_key.is_some() {
        // 叶证书自身签名由上级验证；逐级向上找签发者，直到自签根。
        let mut current = leaf;
        for _ in 0..8 {
            if current.issuer == current.subject {
                return current.is_ca;
            }
            let Some(parent_der) = parsed
                .all_certs
                .iter()
                .find(|c| cert::parse_cert(c).map(|i| i.subject == current.issuer).unwrap_or(false))
            else {
                return false;
            };
            let Ok(parent) = cert::parse_cert(parent_der) else {
                return false;
            };
            // 验证 current 证书签名
            let Ok(top) = crate::der::expect_one(&current.der, 0x30) else {
                return false;
            };
            let Ok(kids) = top.children() else { return false };
            if kids.len() < 3 {
                return false;
            }
            let tbs = kids[0].full;
            let sig = if kids[2].content.is_empty() {
                &[][..]
            } else {
                &kids[2].content[1..]
            };
            if !cert::verify_rsa_sig(parent_der, tbs, sig) {
                return false;
            }
            current = parent;
        }
    }
    false
}

/// 验签主入口。
pub fn verify_file(path: &Path) -> VerifyReport {
    let mut rep = base_report(path);
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            rep.message = format!("读取失败：{e}");
            return rep;
        }
    };
    verify_bytes(path, &data, &mut rep);
    rep
}

fn verify_bytes(path: &Path, data: &[u8], rep: &mut VerifyReport) {
    let info = match pe::parse_pe(data) {
        Ok(i) => i,
        Err(e) => {
            rep.message = e.to_string();
            return;
        }
    };
    if info.cert_table_offset.is_none() {
        rep.status = "unsigned".into();
        rep.message = "文件未签名".into();
        return;
    }
    let digest = match pe::authenticode_digest(data) {
        Ok(d) => d,
        Err(e) => {
            rep.message = e.to_string();
            return;
        }
    };
    let p7 = match pe::extract_cert_table(data) {
        Ok(Some(p7)) => p7,
        Ok(None) => {
            rep.status = "unsigned".into();
            rep.message = "文件未签名".into();
            return;
        }
        Err(e) => {
            rep.message = e.to_string();
            return;
        }
    };
    let parsed = match pkcs7::parse_and_verify(&p7, &digest) {
        Ok(p) => p,
        Err(e) => {
            rep.message = e.to_string();
            return;
        }
    };

    rep.pe_digest_ok = parsed.signature_verified;
    rep.signature_ok = parsed.signature_verified;
    rep.digest_algorithm = "SHA-256".into();

    if let Ok(si) = cert::parse_cert(&parsed.signer_cert_der) {
        rep.signer_subject = si.subject;
        rep.signer_issuer = si.issuer;
        rep.signer_fingerprint = si.fingerprint;
        rep.serial = si.serial;
        rep.not_before = Some(si.not_before);
        rep.not_after = Some(si.not_after);
    }

    // 时间戳
    let mut timestamp_bad = false;
    if let Some(tok) = &parsed.timestamp_token {
        match timestamp::parse_timestamp_token(tok) {
            Ok(t) => {
                let expected = Sha256::digest(&parsed.signature);
                let imprint_ok = t.hashed_message == expected.as_slice();
                let ok = imprint_ok && t.token_signature_ok;
                if !ok {
                    timestamp_bad = true;
                }
                rep.timestamp = Some(TimestampInfo {
                    present: true,
                    kind: "rfc3161".into(),
                    gen_time: Some(t.gen_time),
                    tsa_subject: t.tsa_subject,
                    message_imprint_matches: ok,
                });
            }
            Err(e) => {
                timestamp_bad = true;
                rep.timestamp = Some(TimestampInfo {
                    present: true,
                    kind: "rfc3161".into(),
                    gen_time: None,
                    tsa_subject: None,
                    message_imprint_matches: false,
                });
                rep.message = format!("时间戳解析失败：{e}");
            }
        }
    } else if parsed.has_legacy_countersignature {
        rep.timestamp = Some(TimestampInfo {
            present: true,
            kind: "pkcs9".into(),
            gen_time: None,
            tsa_subject: None,
            message_imprint_matches: false,
        });
    }

    if !parsed.signature_verified || !parsed.content_digest_ok {
        rep.status = "invalid".into();
        rep.message = "签名或摘要校验失败，文件可能已被篡改".into();
        return;
    }
    if timestamp_bad {
        rep.status = "invalid".into();
        if rep.message.is_empty() {
            rep.message = "时间戳校验失败".into();
        }
        return;
    }

    #[cfg(target_os = "windows")]
    {
        let code = win::verify_trust(path);
        rep.windows_trust_code = Some(code);
        if code == 0 {
            rep.status = "valid".into();
            rep.system_trusted = true;
            rep.message = trust_code_text(code);
        } else if trust_code_is_untrusted(code) {
            rep.status = "untrusted".into();
            rep.message = trust_code_text(code);
        } else {
            rep.status = "invalid".into();
            rep.message = trust_code_text(code);
        }
        if rep.timestamp.as_ref().map(|t| t.kind == "rfc3161" && !t.message_imprint_matches).unwrap_or(false) {
            rep.status = "invalid".into();
            rep.message = "时间戳校验失败".into();
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        if embedded_chain_cryptographically_ok(&parsed) {
            rep.status = "untrusted".into();
            rep.message = "密码学校验与内嵌证书链通过；当前平台未做系统信任链判定（Windows 上由 WinVerifyTrust 给出结论）".into();
        } else {
            rep.status = "invalid".into();
            rep.message = "签名有效，但证书链无法验证到内嵌根证书".into();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CaSpec, IdentitySpec};
    use crate::store::CodeSignStore;

    fn setup_signed() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
        let tmp = tempfile::tempdir().unwrap();
        let store = CodeSignStore::new(tmp.path().join("codesign"));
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
        let pe = crate::pe::minimal_pe(128);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let signed = rt.block_on(crate::sign::sign_pe_bytes(&pe, &id, &[], true)).unwrap();
        let file = tmp.path().join("signed.exe");
        std::fs::write(&file, &signed.bytes).unwrap();
        (tmp, file, signed.bytes)
    }

    #[test]
    fn unsigned_file_reports_unsigned() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("plain.exe");
        std::fs::write(&f, crate::pe::minimal_pe(16)).unwrap();
        let r = verify_file(&f);
        assert_eq!(r.status, "unsigned");
        assert!(!r.signature_ok);
    }

    #[test]
    fn signed_file_verifies_and_tamper_fails() {
        let (_tmp, file, signed_bytes) = setup_signed();
        let r = verify_file(&file);
        assert!(r.signature_ok, "{}", r.message);
        assert!(r.pe_digest_ok);
        assert!(r.signer_subject.contains("测试签名证书"));
        assert!(!r.system_trusted, "自签根未部署，不该被系统信任");

        // 改一个载荷字节
        let mut tampered = signed_bytes.clone();
        tampered[20] ^= 0xff;
        let f2 = file.with_file_name("tampered.exe");
        std::fs::write(&f2, &tampered).unwrap();
        let r2 = verify_file(&f2);
        assert_eq!(r2.status, "invalid");
        assert!(!r2.signature_ok);
    }

    #[test]
    fn trust_code_mapping() {
        assert!(trust_code_is_untrusted(0x800B0109u32 as i32));
        assert!(!trust_code_is_untrusted(0x80096010u32 as i32));
    }
}
