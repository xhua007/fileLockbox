pub mod biometrics;
pub mod crypto;
pub mod fs;
pub mod keychain;
pub mod media;
pub mod models;
pub mod pack;
pub mod preview_server;
pub mod vault;
pub mod webdav;

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::models::{
    ActiveEditSession, AuditLogEntry, AutoTagResult, BackupSyncResult, BackupVerifyResult,
    ClipboardImportResult, CreateVaultResult, CsvImportResult, EntryRevision, OcrReindexResult,
    PasswordHealthReport, QuickAccessCard, RedactRect, ShamirShardsResult, TotpCodeResult,
    VaultCleanupResult, VaultEntry, VaultHealthReport, VaultInfo, VaultStorageAnalysis,
    WatchFolderConfigInfo, WatchFolderScanResult,
};
use crate::vault::VaultManager;

type VaultState = Arc<Mutex<VaultManager>>;
type WebDavState = Mutex<webdav::WebDavManager>;
type PreviewServerState = Mutex<preview_server::PreviewServer>;

// ---------- Tauri Commands ----------

#[tauri::command]
fn vault_exists(state: State<VaultState>) -> bool {
    state.lock().map(|v| v.vault_exists()).unwrap_or(false)
}

#[tauri::command]
async fn setup_password(
    password: String,
    remember: bool,
    state: State<'_, VaultState>,
) -> Result<String, String> {
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.set_password(&password, remember)
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
async fn unlock(
    password: String,
    remember: bool,
    state: State<'_, VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.unlock(&password, remember)
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
fn lock(
    state: State<VaultState>,
    webdav_state: State<WebDavState>,
    preview_state: State<PreviewServerState>,
) -> Result<(), String> {
    if let Ok(mut wd) = webdav_state.lock() {
        wd.stop();
    }
    if let Ok(ps) = preview_state.lock() {
        ps.revoke_tokens();
    }
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    if v.is_unlocked && !v.is_duress_mode {
        let (_, auto_bk, dir_opt) = v.get_backup_config();
        if auto_bk && dir_opt.is_some() {
            let _ = v.sync_zero_knowledge_backup(None);
        }
    }
    v.lock();
    Ok(())
}

/// 用户活动心跳：前端在鼠标/键盘活动时调用，供 Rust 侧权威自动锁判断空闲。
#[tauri::command]
fn touch_activity(state: State<VaultState>) {
    if let Ok(v) = state.lock() {
        v.touch_activity();
    }
}

#[tauri::command]
fn is_unlocked(state: State<VaultState>) -> bool {
    state.lock().map(|v| v.is_unlocked).unwrap_or(false)
}

#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
pub fn apply_privacy_screen_protection(
    window: &tauri::WebviewWindow,
    enabled: bool,
) -> Result<(), String> {
    use objc::{msg_send, sel, sel_impl};
    let ns_window_ptr = window
        .ns_window()
        .map_err(|e| format!("获取原生窗口指针失败: {e}"))?;
    // NSWindowSharingNone = 0, NSWindowSharingReadOnly = 1
    let sharing_type: usize = if enabled { 0 } else { 1 };
    unsafe {
        let () =
            msg_send![ns_window_ptr as *mut objc::runtime::Object, setSharingType: sharing_type];
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn apply_privacy_screen_protection(
    window: &tauri::WebviewWindow,
    enabled: bool,
) -> Result<(), String> {
    use std::ffi::c_void;
    if let Ok(hwnd) = window.hwnd() {
        // WDA_NONE = 0x00000000, WDA_EXCLUDEFROMCAPTURE = 0x00000011
        let affinity: u32 = if enabled { 0x00000011 } else { 0x00000000 };
        #[link(name = "user32")]
        extern "system" {
            fn SetWindowDisplayAffinity(hWnd: *mut c_void, dwAffinity: u32) -> i32;
        }
        unsafe {
            let _ = SetWindowDisplayAffinity(hwnd.0 as *mut c_void, affinity);
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn apply_privacy_screen_protection(
    _window: &tauri::WebviewWindow,
    _enabled: bool,
) -> Result<(), String> {
    Ok(())
}

#[tauri::command]
fn get_privacy_screen_protection(state: State<VaultState>) -> bool {
    state
        .lock()
        .map(|v| v.get_privacy_screen_protection())
        .unwrap_or(false)
}

#[tauri::command]
fn set_privacy_screen_protection(
    window: tauri::WebviewWindow,
    enabled: bool,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_privacy_screen_protection(enabled)?;
    apply_privacy_screen_protection(&window, enabled)?;
    Ok(())
}

#[tauri::command]
fn get_shred_source(state: State<VaultState>) -> bool {
    state.lock().map(|v| v.get_shred_source()).unwrap_or(true)
}

#[tauri::command]
fn set_shred_source(enabled: bool, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_shred_source(enabled)
}

#[tauri::command]
fn open_entry_for_edit(id: String, state: State<VaultState>) -> Result<String, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.record_entry_access(&id);
    v.open_entry_for_edit(&id)
}

#[tauri::command]
fn finish_entry_edit(id: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.finish_entry_edit(&id)
}

#[tauri::command]
fn list_active_edits(state: State<VaultState>) -> Result<Vec<ActiveEditSession>, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    Ok(v.list_active_edits())
}

#[tauri::command]
fn is_biometrics_available(state: State<VaultState>) -> bool {
    state
        .lock()
        .map(|v| v.is_biometrics_available())
        .unwrap_or(false)
}

#[tauri::command]
fn get_biometrics_enabled(state: State<VaultState>) -> bool {
    state
        .lock()
        .map(|v| v.get_biometrics_enabled())
        .unwrap_or(false)
}

#[tauri::command]
fn set_biometrics_enabled(enabled: bool, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_biometrics_enabled(enabled)
}

#[tauri::command]
async fn unlock_with_biometrics(state: State<'_, VaultState>) -> Result<Vec<VaultEntry>, String> {
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.unlock_with_biometrics()
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

/// 老板键 / 防窥急救锁：立即清空内存主密钥回归锁定态，并隐藏主窗口
#[tauri::command]
fn panic_lock(
    app: tauri::AppHandle,
    state: State<VaultState>,
    webdav_state: State<WebDavState>,
    preview_state: State<PreviewServerState>,
) -> Result<(), String> {
    if let Ok(mut wd) = webdav_state.lock() {
        wd.stop();
    }
    if let Ok(ps) = preview_state.lock() {
        ps.revoke_tokens();
    }
    {
        let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.lock();
        v.clear_session_pin();
    }
    let _ = app.emit("vault-auto-locked", ());
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
    Ok(())
}

#[tauri::command]
fn has_session_pin(state: State<VaultState>) -> bool {
    state.lock().map(|v| v.has_session_pin()).unwrap_or(false)
}

#[tauri::command]
fn set_session_pin(pin: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_session_pin(&pin)
}

#[tauri::command]
fn clear_session_pin(state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.clear_session_pin();
    Ok(())
}

#[tauri::command]
fn unlock_with_pin(pin: String, state: State<VaultState>) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.unlock_with_pin(&pin)
}

#[tauri::command]
fn has_saved_password(state: State<VaultState>) -> bool {
    state
        .lock()
        .map(|v| v.has_saved_password())
        .unwrap_or(false)
}

/// 使用系统钥匙串中已记住的密码解锁（非生物识别）。
#[tauri::command]
async fn unlock_with_keychain(state: State<'_, VaultState>) -> Result<Vec<VaultEntry>, String> {
    keychain::reset_keychain_denied();
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.unlock_with_keychain()
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
fn list_entries(state: State<VaultState>) -> Result<Vec<VaultEntry>, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.list_entries()
}

#[tauri::command]
fn rename_entry(
    id: String,
    new_name: String,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.rename_entry(&id, &new_name)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn batch_rename_entries(
    ids: Vec<String>,
    mode: String,
    prefix: String,
    suffix: String,
    find_text: String,
    replace_text: String,
    start_number: u32,
    pad_width: u32,
    ext_case: String,
    state: State<VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.batch_rename_entries(
        &ids,
        &mode,
        &prefix,
        &suffix,
        &find_text,
        &replace_text,
        start_number,
        pad_width,
        &ext_case,
    )
}

#[tauri::command]
fn set_entries_starred(
    ids: Vec<String>,
    starred: bool,
    state: State<VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entries_starred(&ids, starred)
}

#[tauri::command]
fn set_entry_memo(
    id: String,
    memo: Option<String>,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entry_memo(&id, memo)
}

#[tauri::command]
async fn rebuild_search_index(state: State<'_, VaultState>) -> Result<OcrReindexResult, String> {
    let vm_arc = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vm_arc.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.rebuild_search_index()
    })
    .await
    .map_err(|e| format!("后台索引任务失败: {e}"))?
}

#[tauri::command]
fn list_entry_revisions(id: String, state: State<VaultState>) -> Result<Vec<EntryRevision>, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.list_entry_revisions(&id)
}

#[tauri::command]
fn restore_entry_revision(
    id: String,
    rev_id: String,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.restore_entry_revision(&id, &rev_id)
}

#[tauri::command]
fn delete_entry_revision(
    id: String,
    rev_id: String,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.delete_entry_revision(&id, &rev_id)
}

#[tauri::command]
fn extract_archive_member(
    id: String,
    member_path: String,
    dest_path: String,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.extract_archive_member_to_path(&id, &member_path, &dest_path)
}

#[tauri::command]
fn export_image_with_watermark(
    id: String,
    dest_path: String,
    text: String,
    color_mode: String,
    opacity: f64,
    tiled: bool,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_image_with_watermark(&id, &dest_path, &text, &color_mode, opacity, tiled)
}

#[tauri::command]
fn export_redacted_image(
    id: String,
    dest_path: String,
    rects: Vec<RedactRect>,
    mode: String,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_redacted_image(&id, &dest_path, &rects, &mode)
}

#[tauri::command]
fn copy_entry_to_clipboard(
    id: String,
    rects: Option<Vec<RedactRect>>,
    mode: Option<String>,
    timeout_secs: Option<u64>,
    state: State<VaultState>,
) -> Result<String, String> {
    let timeout = timeout_secs.unwrap_or(30).clamp(5, 300);
    let payload = {
        let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.copy_entry_to_clipboard_payload(&id, rects.as_deref(), mode.as_deref())?
    };
    match payload.kind.as_str() {
        "text" => {
            let text = payload.text.unwrap_or_default();
            copy_sensitive_text(text, Some(timeout))?;
            Ok("text".to_string())
        }
        "image" => {
            let bytes = payload.image_bytes.ok_or_else(|| "图片数据为空".to_string())?;
            copy_image_bytes_sensitive(&bytes, timeout)?;
            Ok("image".to_string())
        }
        _ => Err("不支持的复制类型".into()),
    }
}

#[tauri::command]
fn import_passwords_csv(
    csv_path: String,
    parent_id: Option<String>,
    clean_source: bool,
    state: State<VaultState>,
) -> Result<CsvImportResult, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.import_passwords_csv(&csv_path, parent_id, clean_source)
}

#[tauri::command]
fn export_images_as_pdf(
    ids: Vec<String>,
    dest_path: String,
    watermark_text: Option<String>,
    color_mode: String,
    opacity: f64,
    tiled_watermark: bool,
    merge_two_per_page: bool,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_images_as_pdf(
        &ids,
        &dest_path,
        watermark_text,
        &color_mode,
        opacity,
        tiled_watermark,
        merge_two_per_page,
    )
}

#[tauri::command]
fn export_pdf_with_watermark(
    id: String,
    dest_path: String,
    text: String,
    color_mode: String,
    opacity: f64,
    tiled: bool,
    open_password: Option<String>,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_pdf_with_watermark(
        &id,
        &dest_path,
        &text,
        &color_mode,
        opacity,
        tiled,
        open_password,
    )
}

#[tauri::command]
fn export_id_card_a4_collage(
    ids: Vec<String>,
    dest_path: String,
    watermark_text: Option<String>,
    color_mode: String,
    opacity: f64,
    tiled: bool,
    output_format: String,
    scan_enhance_mode: Option<String>,
    open_password: Option<String>,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_id_card_a4_collage(
        &ids,
        &dest_path,
        watermark_text,
        &color_mode,
        opacity,
        tiled,
        &output_format,
        scan_enhance_mode,
        open_password,
    )
}

#[tauri::command]
fn auto_tag_entries(
    ids: Option<Vec<String>>,
    state: State<VaultState>,
) -> Result<AutoTagResult, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.auto_tag_vault_entries(ids)
}

#[tauri::command]
fn get_pdf_page_count(id: String, state: State<VaultState>) -> Result<usize, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.get_pdf_page_count(&id)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn export_pdf_page_range(
    id: String,
    dest_path: String,
    page_spec: String,
    watermark_text: Option<String>,
    color_mode: String,
    opacity: f64,
    tiled: bool,
    open_password: Option<String>,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_pdf_page_range(
        &id,
        &dest_path,
        &page_spec,
        watermark_text,
        &color_mode,
        opacity,
        tiled,
        open_password,
    )
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn export_mixed_binder_pdf(
    ids: Vec<String>,
    dest_path: String,
    watermark_text: Option<String>,
    color_mode: String,
    opacity: f64,
    tiled: bool,
    open_password: Option<String>,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_mixed_binder_pdf(
        &ids,
        &dest_path,
        watermark_text,
        &color_mode,
        opacity,
        tiled,
        open_password,
    )
}

#[tauri::command]
fn preview_enhanced_scan_image(
    id: String,
    mode: String,
    state: State<VaultState>,
) -> Result<String, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.preview_enhanced_scan_image(&id, &mode)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn export_enhanced_scan_image(
    id: String,
    dest_path: String,
    mode: String,
    watermark_text: Option<String>,
    color_mode: String,
    opacity: f64,
    tiled: bool,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_enhanced_scan_image(
        &id,
        &dest_path,
        &mode,
        watermark_text,
        &color_mode,
        opacity,
        tiled,
    )
}

#[tauri::command]
fn detect_entry_qr_codes(id: String, state: State<VaultState>) -> Result<Vec<String>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.detect_entry_qr_codes(&id)
}

#[tauri::command]
fn generate_entry_qr_code(
    id: Option<String>,
    text: Option<String>,
    state: State<VaultState>,
) -> Result<String, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.generate_entry_qr_code(id, text)
}

#[tauri::command]
fn generate_totp_code(
    secret_or_uri: String,
    timestamp_secs: Option<u64>,
) -> Result<TotpCodeResult, String> {
    let ts = timestamp_secs.unwrap_or_else(|| chrono::Utc::now().timestamp().max(0) as u64);
    crypto::compute_totp(&secret_or_uri, ts)
}

#[tauri::command]
fn compute_entry_totp(
    id: String,
    field_index: usize,
    state: State<VaultState>,
) -> Result<TotpCodeResult, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.compute_entry_totp(&id, field_index, None)
}

#[tauri::command]
fn audit_password_health(state: State<VaultState>) -> Result<PasswordHealthReport, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.audit_password_health()
}

#[tauri::command]
fn quick_access_cards(state: State<VaultState>) -> Result<Vec<QuickAccessCard>, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.quick_access_cards()
}

#[tauri::command]
fn copy_quick_access_field(
    id: String,
    field_index: usize,
    timeout_secs: Option<u64>,
    state: State<VaultState>,
) -> Result<String, String> {
    let timeout = timeout_secs.unwrap_or(30).clamp(5, 300);
    let (label, payload) = {
        let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.copy_quick_access_field_payload(&id, field_index)?
    };
    if let Some(txt) = payload.text {
        copy_sensitive_text(txt, Some(timeout))?;
    }
    Ok(label)
}

#[tauri::command]
fn import_from_clipboard(
    parent_id: Option<String>,
    state: State<VaultState>,
) -> Result<ClipboardImportResult, String> {
    let (img, txt) = read_system_clipboard_payload()?;
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.import_clipboard_payload(img, txt, parent_id)
}

#[tauri::command]
fn add_files(
    paths: Vec<String>,
    parent_id: Option<String>,
    expand_dirs: Option<bool>,
    app: tauri::AppHandle,
    state: State<VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    let total_files = paths.len();
    let app_handle = app.clone();
    let res = v.add_files_in_folder_with_progress(
        paths,
        parent_id,
        expand_dirs.unwrap_or(true),
        move |prog| {
            let _ = app_handle.emit("vault-operation-progress", prog);
        },
    );
    let _ = app.emit(
        "vault-operation-progress",
        crate::models::OperationProgress {
            stage: "encrypt".to_string(),
            current_file: total_files,
            total_files,
            file_name: "".to_string(),
            processed_bytes: 0,
            total_bytes: 0,
            percent: 100.0,
            is_finished: true,
        },
    );
    res
}

#[tauri::command]
fn create_virtual_folder(
    name: String,
    parent_id: Option<String>,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.create_virtual_folder(&name, parent_id)
}

#[tauri::command]
fn move_entries_to_folder(
    ids: Vec<String>,
    target_parent_id: Option<String>,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.move_entries_to_folder(&ids, target_parent_id)
}

#[tauri::command]
fn read_entry_preview(
    id: String,
    state: State<VaultState>,
    preview_state: State<PreviewServerState>,
) -> Result<models::EntryPreviewData, String> {
    let mut data = {
        let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        let d = v.read_entry_preview_with_options(&id, true)?;
        v.record_entry_access(&id);
        d
    };
    if data.data_base64.is_none() && matches!(data.kind.as_str(), "video" | "audio" | "pdf") {
        let mut ps = preview_state
            .lock()
            .map_err(|e| format!("预览服务锁已被污染: {e}"))?;
        let url = ps.get_stream_url(Arc::clone(state.inner()), &id)?;
        data.stream_url = Some(url);
    }
    Ok(data)
}

#[tauri::command]
fn read_entry_thumbnail(id: String, state: State<VaultState>) -> Result<Option<String>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.read_entry_thumbnail(&id)
}

#[tauri::command]
fn get_strip_exif_on_import(state: State<VaultState>) -> bool {
    state
        .lock()
        .map(|v| v.get_strip_exif_on_import())
        .unwrap_or(false)
}

#[tauri::command]
fn set_strip_exif_on_import(enabled: bool, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_strip_exif_on_import(enabled)
}

#[tauri::command]
fn strip_entry_exif(id: String, state: State<VaultState>) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.strip_entry_exif_in_place(&id)
}

#[tauri::command]
fn audit_vault_integrity(state: State<VaultState>) -> Result<VaultHealthReport, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.audit_vault_integrity()
}

#[tauri::command]
fn cleanup_vault_orphans(
    remove_broken_ids: Vec<String>,
    orphan_files: Vec<String>,
    rebuild_thumbs: bool,
    state: State<VaultState>,
) -> Result<VaultCleanupResult, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.cleanup_vault_orphans(remove_broken_ids, orphan_files, rebuild_thumbs)
}

#[tauri::command]
fn analyze_vault_storage(state: State<VaultState>) -> Result<VaultStorageAnalysis, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.analyze_vault_storage()
}

#[tauri::command]
fn move_entries_between_vaults(
    ids: Vec<String>,
    target_vault_id: String,
    target_password: String,
    delete_source: bool,
    state: State<VaultState>,
) -> Result<usize, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.move_entries_between_vaults(&ids, &target_vault_id, &target_password, delete_source)
}

#[derive(serde::Serialize)]
struct BackupConfigInfo {
    target_dir: Option<String>,
    auto_enabled: bool,
    last_backup_at: Option<i64>,
}

#[tauri::command]
fn get_backup_config(state: State<VaultState>) -> Result<BackupConfigInfo, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    let (target_dir, auto_enabled, last_backup_at) = v.get_backup_config();
    Ok(BackupConfigInfo {
        target_dir,
        auto_enabled,
        last_backup_at,
    })
}

#[tauri::command]
fn set_backup_config(
    target_dir: Option<String>,
    auto_enabled: bool,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_backup_config(target_dir, auto_enabled)
}

#[tauri::command]
fn sync_zero_knowledge_backup(
    target_dir: Option<String>,
    state: State<VaultState>,
) -> Result<BackupSyncResult, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.sync_zero_knowledge_backup(target_dir)
}

#[tauri::command]
async fn verify_zero_knowledge_backup(
    target_dir: Option<String>,
    state: State<'_, VaultState>,
) -> Result<BackupVerifyResult, String> {
    let vm_arc = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vm_arc.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.verify_zero_knowledge_backup(target_dir)
    })
    .await
    .map_err(|e| format!("后台校验任务失败: {e}"))?
}

#[tauri::command]
fn get_watch_folder_config(state: State<VaultState>) -> WatchFolderConfigInfo {
    match state.lock() {
        Ok(v) => v.get_watch_folder_config(),
        Err(_) => WatchFolderConfigInfo {
            enabled: false,
            folder_path: None,
            target_folder_id: None,
            last_scan_at: None,
            is_duress_mode: false,
            folder_exists: false,
        },
    }
}

#[tauri::command]
fn set_watch_folder_config(
    enabled: bool,
    folder_path: Option<String>,
    target_folder_id: Option<String>,
    state: State<VaultState>,
) -> Result<WatchFolderConfigInfo, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_watch_folder_config(enabled, folder_path, target_folder_id)
}

#[tauri::command]
async fn scan_watch_folder_now(
    app: tauri::AppHandle,
    state: State<'_, VaultState>,
) -> Result<WatchFolderScanResult, String> {
    let vm_arc = Arc::clone(&state);
    let res = tauri::async_runtime::spawn_blocking(move || {
        let mut v = vm_arc.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.scan_watch_folder(true)
    })
    .await
    .map_err(|e| format!("后台扫描任务失败: {e}"))??;
    if res.imported_count > 0 {
        let _ = app.emit("watch-folder-imported", &res);
    }
    Ok(res)
}

#[tauri::command]
fn restore_zero_knowledge_backup(
    source_dir: String,
    state: State<VaultState>,
    webdav_state: State<WebDavState>,
    preview_state: State<PreviewServerState>,
) -> Result<VaultInfo, String> {
    if let Ok(mut wd) = webdav_state.lock() {
        wd.stop();
    }
    if let Ok(ps) = preview_state.lock() {
        ps.revoke_tokens();
    }
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.restore_zero_knowledge_backup(&source_dir)
}

#[tauri::command]
fn list_audit_logs(state: State<VaultState>) -> Result<Vec<AuditLogEntry>, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.list_audit_logs()
}

#[tauri::command]
fn clear_audit_logs(state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.clear_audit_logs()
}

#[tauri::command]
fn open_entry(id: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.record_entry_access(&id);
    v.open_entry(&id)
}

#[tauri::command]
fn export_entry(id: String, target_path: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.record_entry_access(&id);
    v.export_entry(&id, &target_path)
}

#[tauri::command]
fn export_entries_to_dir(
    ids: Vec<String>,
    dir: String,
    app: tauri::AppHandle,
    state: State<VaultState>,
) -> Result<(), String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    let total_files = ids.len();
    let app_handle = app.clone();
    let res = v.export_entries_to_dir_with_progress(&ids, &dir, move |prog| {
        let _ = app_handle.emit("vault-operation-progress", prog);
    });
    let _ = app.emit(
        "vault-operation-progress",
        crate::models::OperationProgress {
            stage: "export".to_string(),
            current_file: total_files,
            total_files,
            file_name: "".to_string(),
            processed_bytes: 0,
            total_bytes: 0,
            percent: 100.0,
            is_finished: true,
        },
    );
    res
}

#[tauri::command]
fn restore_entry(id: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.restore_entry(&id)
}

#[tauri::command]
fn delete_entry(id: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.delete_entry(&id)
}

#[tauri::command]
fn delete_entries(ids: Vec<String>, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.delete_entries(&ids)
}

#[tauri::command]
fn move_to_trash(ids: Vec<String>, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.move_to_trash(&ids)
}

#[tauri::command]
fn restore_from_trash(ids: Vec<String>, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.restore_from_trash(&ids)
}

#[tauri::command]
fn permanently_delete_entries(ids: Vec<String>, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.permanently_delete_entries(&ids)
}

#[tauri::command]
fn empty_trash(state: State<VaultState>) -> Result<usize, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.empty_trash()
}

#[tauri::command]
fn save_note(
    id: Option<String>,
    title: String,
    content: String,
    parent_id: Option<String>,
    state: State<VaultState>,
) -> Result<models::VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.save_note_in_folder(id, &title, &content, parent_id)
}

#[tauri::command]
fn read_note(id: String, state: State<VaultState>) -> Result<String, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    let res = v.read_note(&id)?;
    v.record_entry_access(&id);
    Ok(res)
}

#[tauri::command]
fn set_entry_tags(
    id: String,
    tags: Vec<String>,
    state: State<VaultState>,
) -> Result<models::VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entry_tags(&id, tags)
}

#[tauri::command]
fn set_entries_tags(
    ids: Vec<String>,
    tags: Vec<String>,
    merge: bool,
    state: State<VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entries_tags(&ids, tags, merge)
}

#[tauri::command]
fn get_trash_retention_days(state: State<VaultState>) -> u32 {
    state
        .lock()
        .map(|v| v.get_trash_retention_days())
        .unwrap_or(30)
}

#[tauri::command]
fn set_trash_retention_days(days: u32, state: State<VaultState>) -> Result<usize, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_trash_retention_days(days)
}

#[tauri::command]
fn generate_secure_password(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
) -> Result<String, String> {
    crypto::generate_secure_password(length, upper, lower, digits, symbols, exclude_ambiguous)
}

#[tauri::command]
fn export_flock_pack(
    ids: Vec<String>,
    password: String,
    out_path: String,
    state: State<VaultState>,
) -> Result<(), String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_flock_pack(&ids, &password, &out_path)
}

#[tauri::command]
fn export_self_decrypting_html(
    ids: Vec<String>,
    title: String,
    password: String,
    out_path: String,
    state: State<VaultState>,
) -> Result<(), String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_self_decrypting_html(&ids, &title, &password, &out_path)
}

#[tauri::command]
fn inspect_flock_pack(pack_path: String, password: String) -> Result<pack::FlockManifest, String> {
    pack::inspect_flock_pack(std::path::Path::new(&pack_path), &password)
}

#[tauri::command]
fn extract_flock_pack_to_dir(
    pack_path: String,
    password: String,
    target_dir: String,
) -> Result<usize, String> {
    let paths = pack::extract_flock_pack_to_dir(
        std::path::Path::new(&pack_path),
        &password,
        std::path::Path::new(&target_dir),
    )?;
    Ok(paths.len())
}

#[tauri::command]
fn import_flock_pack(
    pack_path: String,
    password: String,
    state: State<VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.import_flock_pack(&pack_path, &password)
}

#[tauri::command]
fn export_vault_backup(out_path: String, state: State<VaultState>) -> Result<(), String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.export_vault_backup(&out_path)
}

#[tauri::command]
fn import_vault_backup(
    backup_path: String,
    state: State<VaultState>,
    webdav_state: State<WebDavState>,
) -> Result<VaultInfo, String> {
    if let Ok(mut wd) = webdav_state.lock() {
        wd.stop();
    }
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.import_vault_backup(&backup_path)
}

#[tauri::command]
fn start_webdav_drive(
    state: State<VaultState>,
    webdav_state: State<WebDavState>,
) -> Result<webdav::WebDavStatus, String> {
    let mut wd = webdav_state
        .lock()
        .map_err(|e| format!("虚拟盘锁已被污染: {e}"))?;
    wd.start(state.inner().clone())
}

#[tauri::command]
fn stop_webdav_drive(webdav_state: State<WebDavState>) -> Result<(), String> {
    let mut wd = webdav_state
        .lock()
        .map_err(|e| format!("虚拟盘锁已被污染: {e}"))?;
    wd.stop();
    Ok(())
}

#[tauri::command]
fn get_webdav_status(webdav_state: State<WebDavState>) -> webdav::WebDavStatus {
    webdav_state
        .lock()
        .map(|wd| wd.status())
        .unwrap_or(webdav::WebDavStatus {
            running: false,
            port: 0,
            url: String::new(),
            username: String::new(),
            password: String::new(),
        })
}

#[tauri::command]
fn mount_webdav_drive(url: String) -> Result<(), String> {
    webdav::mount_macos_drive(&url)
}

#[tauri::command]
fn set_entry_expiration(
    id: String,
    expires_at: Option<i64>,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entry_expiration(&id, expires_at)
}

#[tauri::command]
fn set_entries_expiration(
    ids: Vec<String>,
    expires_at: Option<i64>,
    state: State<VaultState>,
) -> Result<Vec<VaultEntry>, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entries_expiration(&ids, expires_at)
}

#[tauri::command]
fn set_entry_reminder(
    id: String,
    remind_at: Option<i64>,
    days_before: Option<u32>,
    remind_note: Option<String>,
    state: State<VaultState>,
) -> Result<VaultEntry, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_entry_reminder(&id, remind_at, days_before, remind_note)
}

#[tauri::command]
fn generate_recovery_shards(
    threshold: u8,
    total: u8,
    state: State<VaultState>,
) -> Result<ShamirShardsResult, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.generate_recovery_shards(threshold, total)
}

#[tauri::command]
async fn recover_password_with_shards(
    shards: Vec<String>,
    new_password: String,
    state: State<'_, VaultState>,
) -> Result<String, String> {
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.recover_password_with_shards(shards, &new_password)
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
fn has_duress_password(state: State<VaultState>) -> bool {
    state
        .lock()
        .map(|v| v.has_duress_password())
        .unwrap_or(false)
}

#[tauri::command]
fn set_duress_password(duress_password: String, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_duress_password(&duress_password)
}

#[tauri::command]
fn clear_duress_password(state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.clear_duress_password()
}

#[tauri::command]
async fn change_password(
    old: String,
    new: String,
    state: State<'_, VaultState>,
) -> Result<String, String> {
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.change_password(&old, &new)
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
async fn recover_password(
    recovery_code: String,
    new_password: String,
    state: State<'_, VaultState>,
) -> Result<String, String> {
    let vault = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let mut v = vault.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
        v.recover_password(&recovery_code, &new_password)
    })
    .await
    .map_err(|e| format!("后台任务执行失败: {e}"))?
}

#[tauri::command]
fn temporary_export_url(id: String, state: State<VaultState>) -> Result<String, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.temporary_export_url(&id)
}

#[tauri::command]
fn clear_temp(state: State<VaultState>) -> Result<(), String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.clear_temp()
}

#[tauri::command]
fn get_auto_lock_minutes(state: State<VaultState>) -> u64 {
    state.lock().map(|v| v.get_auto_lock_minutes()).unwrap_or(5)
}

#[tauri::command]
fn set_auto_lock_minutes(mins: u64, state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.set_auto_lock_minutes(mins);
    Ok(())
}

#[tauri::command]
fn reset_vault(
    state: State<VaultState>,
    preview_state: State<PreviewServerState>,
) -> Result<(), String> {
    if let Ok(ps) = preview_state.lock() {
        ps.revoke_tokens();
    }
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.reset_vault()
}

#[tauri::command]
fn forget_saved_password(state: State<VaultState>) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.forget_saved_password()
}

#[tauri::command]
fn get_vault_size(state: State<VaultState>) -> Result<u64, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.get_vault_size()
}

// 多保险箱命令
#[tauri::command]
fn get_current_vault(state: State<VaultState>) -> Result<VaultInfo, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    Ok(v.get_current_vault_info())
}

#[tauri::command]
fn list_vaults(state: State<VaultState>) -> Result<Vec<VaultInfo>, String> {
    let v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.list_vaults()
}

#[tauri::command]
fn switch_vault(
    vault_id: String,
    state: State<VaultState>,
    preview_state: State<PreviewServerState>,
) -> Result<VaultInfo, String> {
    if let Ok(ps) = preview_state.lock() {
        ps.revoke_tokens();
    }
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.switch_vault(&vault_id)
}

#[tauri::command]
fn create_vault(
    name: String,
    password: String,
    remember: bool,
    state: State<VaultState>,
) -> Result<CreateVaultResult, String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.create_vault(&name, &password, remember)
}

#[tauri::command]
fn rename_vault(
    vault_id: String,
    new_name: String,
    state: State<VaultState>,
) -> Result<(), String> {
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.rename_vault(&vault_id, &new_name)
}

#[tauri::command]
fn delete_vault(
    vault_id: String,
    state: State<VaultState>,
    preview_state: State<PreviewServerState>,
) -> Result<VaultInfo, String> {
    if let Ok(ps) = preview_state.lock() {
        ps.revoke_tokens();
    }
    let mut v = state.lock().map_err(|e| format!("状态锁已被污染: {e}"))?;
    v.delete_vault(&vault_id)
}

// ---------- 原生文件对话框（仅由 Rust 侧调用，前端无 dialog 权限）----------

#[tauri::command]
async fn pick_paths(
    app: tauri::AppHandle,
    directory: bool,
    multiple: bool,
) -> Result<Vec<String>, String> {
    let dialog = app.dialog().file().set_title(if directory {
        "选择文件夹"
    } else {
        "选择文件"
    });
    let picked: Vec<tauri_plugin_dialog::FilePath> = if directory {
        if multiple {
            dialog.blocking_pick_folders().unwrap_or_default()
        } else {
            dialog.blocking_pick_folder().into_iter().collect()
        }
    } else if multiple {
        dialog.blocking_pick_files().unwrap_or_default()
    } else {
        dialog.blocking_pick_file().into_iter().collect()
    };
    Ok(picked
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

#[tauri::command]
async fn pick_save_path(
    app: tauri::AppHandle,
    default_name: String,
) -> Result<Option<String>, String> {
    let picked = app
        .dialog()
        .file()
        .set_title("导出文件")
        .set_file_name(default_name)
        .blocking_save_file();
    Ok(picked
        .and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().into_owned()))
}

static COPY_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 复制敏感文本（如恢复码）并配置剪贴板安全防护：
/// - macOS 上设置 NSPasteboard ConcealedType & AutoGeneratedType 防止第三方剪贴板记录软件捕获；
/// - 后台启动倒计时异步任务，在 timeout_secs（默认 30s）后自动清空剪贴板。
#[tauri::command]
fn copy_sensitive_text(text: String, timeout_secs: Option<u64>) -> Result<(), String> {
    let timeout = timeout_secs.unwrap_or(30);
    let seq = COPY_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;

    #[cfg(target_os = "macos")]
    {
        let script = format!(
            r#"ObjC.import("AppKit");
var pb = $.NSPasteboard.generalPasteboard;
pb.clearContents;
pb.setStringForType($({}), $("public.utf8-plain-text"));
pb.setStringForType($(""), $("org.nspasteboard.ConcealedType"));
pb.setStringForType($(""), $("org.nspasteboard.AutoGeneratedType"));
"#,
            serde_json::to_string(&text).unwrap_or_else(|_| "\"\"".to_string())
        );
        let mut child = std::process::Command::new("osascript")
            .arg("-l")
            .arg("JavaScript")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("写入系统剪贴板失败: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(script.as_bytes());
        }
        let _ = child.wait();
    }

    #[cfg(not(target_os = "macos"))]
    {
        #[cfg(target_os = "windows")]
        {
            windows_clipboard::set_sensitive_text(&text)?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let Ok(mut child) = std::process::Command::new("wl-copy")
                .stdin(std::process::Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = child.wait();
            } else if let Ok(mut child) = std::process::Command::new("xclip")
                .args(["-selection", "clipboard"])
                .stdin(std::process::Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = child.wait();
            }
        }
    }

    // 后台定时清空剪贴板（使用标准线程，避免在同步 Tauri 命令上下文中调用 tokio::spawn 导致 panic 崩溃）
    let expected_text = text;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(timeout));
        if COPY_SEQUENCE.load(std::sync::atomic::Ordering::SeqCst) == seq {
            #[cfg(target_os = "macos")]
            {
                if let Ok(output) = std::process::Command::new("pbpaste").output() {
                    if let Ok(curr) = String::from_utf8(output.stdout) {
                        if curr.trim() == expected_text.trim() {
                            let _ = std::process::Command::new("pbcopy")
                                .stdin(std::process::Stdio::null())
                                .status();
                        }
                    }
                }
            }
            #[cfg(target_os = "windows")]
            {
                windows_clipboard::clear_clipboard_if_matches(&expected_text);
            }
        }
    });

    Ok(())
}

/// 复制图片字节到系统剪贴板（macOS 写入 NSPasteboard 图像 + 隐私防窥标记，并在 timeout_secs 后校验 changeCount 自动清空）
fn copy_image_bytes_sensitive(bytes: &[u8], timeout_secs: u64) -> Result<(), String> {
    let seq = COPY_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;

    #[cfg(target_os = "macos")]
    #[allow(unexpected_cfgs)]
    {
        use objc::{msg_send, sel, sel_impl};

        let (uti, payload): (&str, Vec<u8>) = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            ("public.png", bytes.to_vec())
        } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
            ("public.jpeg", bytes.to_vec())
        } else if let Some(jpg) = crate::media::transcode_image_to_jpeg(bytes, 4096) {
            ("public.jpeg", jpg)
        } else {
            return Err("暂不支持将该图片格式直接复制到系统剪贴板".into());
        };

        let cls_pb = objc::runtime::Class::get("NSPasteboard")
            .ok_or_else(|| "无法访问系统剪贴板服务".to_string())?;
        let cls_str = objc::runtime::Class::get("NSString")
            .ok_or_else(|| "无法访问 NSString".to_string())?;
        let cls_data = objc::runtime::Class::get("NSData")
            .ok_or_else(|| "无法访问 NSData".to_string())?;

        let expected_cc: isize = objc::rc::autoreleasepool(|| unsafe {
            let pb: *mut objc::runtime::Object = msg_send![cls_pb, generalPasteboard];
            if pb.is_null() {
                return Err("无法获取剪贴板实例".to_string());
            }
            let _: isize = msg_send![pb, clearContents];

            let ns_data: *mut objc::runtime::Object = msg_send![
                cls_data,
                dataWithBytes: payload.as_ptr() as *const std::ffi::c_void
                length: payload.len()
            ];
            if ns_data.is_null() {
                return Err("创建剪贴板图像数据失败".to_string());
            }

            let make_nsstr = |s: &str| -> *mut objc::runtime::Object {
                let cstr = std::ffi::CString::new(s).unwrap_or_default();
                msg_send![cls_str, stringWithUTF8String: cstr.as_ptr()]
            };

            let ns_uti = make_nsstr(uti);
            let ok: objc::runtime::BOOL = msg_send![pb, setData: ns_data forType: ns_uti];
            if ok == objc::runtime::NO {
                return Err("写入剪贴板图像失败".to_string());
            }

            let ns_empty = make_nsstr("");
            let ns_concealed = make_nsstr("org.nspasteboard.ConcealedType");
            let ns_autogen = make_nsstr("org.nspasteboard.AutoGeneratedType");
            let _: objc::runtime::BOOL = msg_send![pb, setString: ns_empty forType: ns_concealed];
            let _: objc::runtime::BOOL = msg_send![pb, setString: ns_empty forType: ns_autogen];

            let cc: isize = msg_send![pb, changeCount];
            Ok(cc)
        })?;

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(timeout_secs));
            if COPY_SEQUENCE.load(std::sync::atomic::Ordering::SeqCst) == seq {
                objc::rc::autoreleasepool(|| unsafe {
                    if let Some(cls_pb) = objc::runtime::Class::get("NSPasteboard") {
                        let pb: *mut objc::runtime::Object = msg_send![cls_pb, generalPasteboard];
                        if !pb.is_null() {
                            let cc: isize = msg_send![pb, changeCount];
                            if cc == expected_cc {
                                let _: isize = msg_send![pb, clearContents];
                            }
                        }
                    }
                });
            }
        });
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (bytes, timeout_secs, seq);
        Err("当前操作系统暂不支持直接复制加密图片到剪贴板，请使用导出功能".into())
    }
}

/// 读取系统剪贴板中的图片字节或纯文本（macOS 支持 PNG 与截图默认的 TIFF 自动转码，0 临时磁盘写入）
fn read_system_clipboard_payload() -> Result<(Option<Vec<u8>>, Option<String>), String> {
    #[cfg(target_os = "macos")]
    #[allow(unexpected_cfgs)]
    {
        use objc::{msg_send, sel, sel_impl};
        let cls_pb = objc::runtime::Class::get("NSPasteboard")
            .ok_or_else(|| "无法访问系统剪贴板服务".to_string())?;
        let cls_str = objc::runtime::Class::get("NSString").unwrap();
        let pb: *mut objc::runtime::Object = unsafe { msg_send![cls_pb, generalPasteboard] };
        if pb.is_null() {
            return Err("无法获取剪贴板实例".into());
        }

        let make_nsstring = |s: &str| -> *mut objc::runtime::Object {
            unsafe {
                let obj: *mut objc::runtime::Object = msg_send![cls_str, alloc];
                msg_send![
                    obj,
                    initWithBytes: s.as_bytes().as_ptr()
                    length: s.len()
                    encoding: 4usize
                ]
            }
        };

        let read_pasteboard_data = |uti: &str| -> Option<Vec<u8>> {
            unsafe {
                let ns_uti = make_nsstring(uti);
                if ns_uti.is_null() {
                    return None;
                }
                let data_obj: *mut objc::runtime::Object = msg_send![pb, dataForType: ns_uti];
                let _: () = msg_send![ns_uti, release];
                if data_obj.is_null() {
                    return None;
                }
                let len: usize = msg_send![data_obj, length];
                let ptr: *const u8 = msg_send![data_obj, bytes];
                if len == 0 || ptr.is_null() {
                    return None;
                }
                Some(std::slice::from_raw_parts(ptr, len).to_vec())
            }
        };

        if let Some(png_bytes) = read_pasteboard_data("public.png") {
            return Ok((Some(png_bytes), None));
        }
        if let Some(tiff_bytes) = read_pasteboard_data("public.tiff") {
            if let Some(jpeg_bytes) = crate::media::transcode_image_to_jpeg(&tiff_bytes, 4096) {
                return Ok((Some(jpeg_bytes), None));
            }
        }
        unsafe {
            let ns_text_uti = make_nsstring("public.utf8-plain-text");
            if !ns_text_uti.is_null() {
                let s_obj: *mut objc::runtime::Object = msg_send![pb, stringForType: ns_text_uti];
                let _: () = msg_send![ns_text_uti, release];
                if !s_obj.is_null() {
                    let cstr: *const libc::c_char = msg_send![s_obj, UTF8String];
                    if !cstr.is_null() {
                        let s = std::ffi::CStr::from_ptr(cstr).to_string_lossy().to_string();
                        if !s.trim().is_empty() {
                            return Ok((None, Some(s)));
                        }
                    }
                }
            }
        }
        return Err("剪贴板中暂无可加密存入的图片或文本".into());
    }

    #[cfg(not(target_os = "macos"))]
    {
        #[cfg(target_os = "windows")]
        {
            if let Some(txt) = windows_clipboard::get_text() {
                if !txt.trim().is_empty() {
                    return Ok((None, Some(txt)));
                }
            }
            return Err("当前剪贴板中没有文本内容".into());
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if let Ok(out) = std::process::Command::new("xclip")
                .args(["-o", "-selection", "clipboard"])
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout).to_string();
                if !s.trim().is_empty() {
                    return Ok((None, Some(s)));
                }
            }
            Err("当前剪贴板中没有可导入的文本或图片".into())
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_clipboard {
    use std::ffi::c_void;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hWnd: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn RegisterClipboardFormatW(lpszFormat: *const u16) -> u32;
        fn SetClipboardData(uFormat: u32, hMem: *mut c_void) -> *mut c_void;
        fn GetClipboardData(uFormat: u32) -> *mut c_void;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(uFlags: u32, dwBytes: usize) -> *mut c_void;
        fn GlobalLock(hMem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(hMem: *mut c_void) -> i32;
        fn GlobalFree(hMem: *mut c_void) -> *mut c_void;
    }

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// 将敏感文本写入剪贴板，同时附加 Windows 剪贴板历史记录与云同步排除标志。
    pub fn set_sensitive_text(text: &str) -> Result<(), String> {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("无法打开 Windows 剪贴板".into());
            }
            EmptyClipboard();

            let wide = to_wide(text);
            let bytes_len = wide.len() * 2;
            let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes_len);
            if !h_mem.is_null() {
                let ptr = GlobalLock(h_mem) as *mut u16;
                if !ptr.is_null() {
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                    GlobalUnlock(h_mem);
                    SetClipboardData(CF_UNICODETEXT, h_mem);
                } else {
                    GlobalFree(h_mem);
                }
            }

            // 注册格式并写入 DWORD 0，彻底阻止 Win+V 剪贴板历史记录与微软云剪贴板抓取
            let formats = [
                "Clipboard Viewer Ignore",
                "ExcludeClipboardContentFromMonitorProcessing",
                "CanIncludeInClipboardHistory",
                "CanUploadToCloudClipboard",
            ];
            for fmt_name in formats {
                let fmt_wide = to_wide(fmt_name);
                let format_id = RegisterClipboardFormatW(fmt_wide.as_ptr());
                if format_id != 0 {
                    let dword_mem = GlobalAlloc(GMEM_MOVEABLE, 4);
                    if !dword_mem.is_null() {
                        let ptr = GlobalLock(dword_mem) as *mut u32;
                        if !ptr.is_null() {
                            *ptr = 0;
                            GlobalUnlock(dword_mem);
                            SetClipboardData(format_id, dword_mem);
                        } else {
                            GlobalFree(dword_mem);
                        }
                    }
                }
            }

            CloseClipboard();
            Ok(())
        }
    }

    /// 若当前剪贴板内容与预期敏感文本一致，通过 Win32 API 彻底清空，无需唤起 cmd/clip 控制台黑窗
    pub fn clear_clipboard_if_matches(expected: &str) {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) != 0 {
                let h_data = GetClipboardData(CF_UNICODETEXT);
                if !h_data.is_null() {
                    let ptr = GlobalLock(h_data) as *const u16;
                    if !ptr.is_null() {
                        let mut len = 0;
                        while *ptr.add(len) != 0 {
                            len += 1;
                        }
                        let slice = std::slice::from_raw_parts(ptr, len);
                        let s = String::from_utf16_lossy(slice);
                        GlobalUnlock(h_data);
                        if s.trim() == expected.trim() {
                            EmptyClipboard();
                        }
                    }
                }
                CloseClipboard();
            }
        }
    }

    pub fn get_text() -> Option<String> {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            let mut result = None;
            let h_data = GetClipboardData(CF_UNICODETEXT);
            if !h_data.is_null() {
                let ptr = GlobalLock(h_data) as *const u16;
                if !ptr.is_null() {
                    let mut len = 0;
                    while *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(ptr, len);
                    result = Some(String::from_utf16_lossy(slice));
                    GlobalUnlock(h_data);
                }
            }
            CloseClipboard();
            result
        }
    }
}

/// Windows 命名互斥量单实例保护守卫
#[cfg(windows)]
struct WindowsInstanceGuard {
    handle: *mut std::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for WindowsInstanceGuard {}
#[cfg(windows)]
unsafe impl Sync for WindowsInstanceGuard {}

#[cfg(windows)]
impl Drop for WindowsInstanceGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
            }
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// 单实例保护：在 Windows 上创建命名互斥量（Named Mutex），
/// 防止多实例并发启动造成索引写覆盖与数据损坏。
#[cfg(windows)]
fn acquire_single_instance() -> Option<WindowsInstanceGuard> {
    use std::ffi::c_void;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            lpMutexAttributes: *mut c_void,
            bInitialOwner: i32,
            lpName: *const u16,
        ) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_ACCESS_DENIED: u32 = 5;

    let mutex_name: Vec<u16> = OsStr::new("Local\\FileLocker_SingleInstance_Mutex")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let handle = CreateMutexW(std::ptr::null_mut(), 1, mutex_name.as_ptr());
        if handle.is_null() {
            return None;
        }
        let err = GetLastError();
        if err == ERROR_ALREADY_EXISTS || err == ERROR_ACCESS_DENIED {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(hObject: *mut c_void) -> i32;
            }
            CloseHandle(handle);
            return None;
        }
        Some(WindowsInstanceGuard { handle })
    }
}

/// 单实例保护：在应用数据目录下绑定 Unix socket。
/// 返回 None 表示已有实例在运行；返回 Some 时监听器需一直持有到进程退出。
#[cfg(unix)]
fn acquire_single_instance() -> Option<std::os::unix::net::UnixListener> {
    use std::os::unix::net::{UnixListener, UnixStream};
    let path = vault::app_data_dir().join("instance.sock");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // 先探测是否已有活着的实例；socket 文件残留（上次崩溃）时清理后重绑
    if UnixStream::connect(&path).is_ok() {
        return None;
    }
    let _ = std::fs::remove_file(&path);
    UnixListener::bind(&path).ok()
}

/// Tauri 应用构建入口。main.rs 通过 `filelocker_lib::run()` 调用。
pub fn run() {
    let _instance_guard = match acquire_single_instance() {
        Some(guard) => guard,
        None => {
            eprintln!("已有 FileLocker 实例在运行，本次启动退出");
            return;
        }
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(Mutex::new(VaultManager::new())))
        .manage(Mutex::new(webdav::WebDavManager::default()))
        .manage(Mutex::new(preview_server::PreviewServer::new()))
        .setup(|app| {
            // 系统托盘常驻与菜单初始化
            let tray_menu = tauri::menu::MenuBuilder::new(app)
                .text("show", "打开 FileLocker")
                .text("quick_access", "快速取用账号与动态码…")
                .text("quick_clipboard", "将剪贴板内容加密存入")
                .text("quick_note", "快速新建机密便签…")
                .separator()
                .text("lock_all", "🔒 立即锁定保险箱")
                .text("boss_lock", "⚡ 紧急防窥锁屏 (Boss Key)")
                .separator()
                .text("quit", "退出 FileLocker")
                .build()?;

            if let Some(icon) = app.default_window_icon().cloned() {
                let _ = tauri::tray::TrayIconBuilder::new()
                    .icon(icon)
                    .menu(&tray_menu)
                    .show_menu_on_left_click(false)
                    .tooltip("FileLocker 本地安全保险箱")
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                        }
                        "quick_access" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                            let _ = app.emit("tray-quick-access", ());
                        }
                        "quick_note" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.unminimize();
                                let _ = w.set_focus();
                            }
                            let _ = app.emit("tray-quick-note", ());
                        }
                        "quick_clipboard" => {
                            let is_unlocked_now = {
                                let state = app.state::<VaultState>();
                                state.lock().map(|v| v.is_unlocked).unwrap_or(false)
                            };
                            if !is_unlocked_now {
                                if let Some(w) = app.get_webview_window("main") {
                                    let _ = w.show();
                                    let _ = w.unminimize();
                                    let _ = w.set_focus();
                                }
                                let _ = app.emit("tray-need-unlock-clipboard", ());
                                return;
                            }
                            if let Ok((img, txt)) = read_system_clipboard_payload() {
                                let res = {
                                    let state = app.state::<VaultState>();
                                    let imported = match state.lock() {
                                        Ok(mut v) => v.import_clipboard_payload(img, txt, None).ok(),
                                        Err(_) => None,
                                    };
                                    imported
                                };
                                if let Some(imported) = res {
                                    let _ = app.emit("vault-clipboard-imported", &imported);
                                }
                            } else {
                                if let Some(w) = app.get_webview_window("main") {
                                    let _ = w.show();
                                    let _ = w.set_focus();
                                }
                                let _ = app.emit("tray-clipboard-empty", ());
                            }
                        }
                        "lock_all" => {
                            let wd_state = app.state::<WebDavState>();
                            if let Ok(mut wd) = wd_state.lock() {
                                wd.stop();
                            }
                            let ps_state = app.state::<PreviewServerState>();
                            if let Ok(ps) = ps_state.lock() {
                                ps.revoke_tokens();
                            }
                            let state = app.state::<VaultState>();
                            if let Ok(mut v) = state.lock() {
                                if v.is_unlocked && !v.is_duress_mode {
                                    let (_, auto_bk, dir_opt) = v.get_backup_config();
                                    if auto_bk && dir_opt.is_some() {
                                        let _ = v.sync_zero_knowledge_backup(None);
                                    }
                                }
                                v.lock();
                            }
                            let _ = app.emit("vault-auto-locked", ());
                        }
                        "boss_lock" => {
                            let wd_state = app.state::<WebDavState>();
                            if let Ok(mut wd) = wd_state.lock() {
                                wd.stop();
                            }
                            let ps_state = app.state::<PreviewServerState>();
                            if let Ok(ps) = ps_state.lock() {
                                ps.revoke_tokens();
                            }
                            let state = app.state::<VaultState>();
                            if let Ok(mut v) = state.lock() {
                                v.lock();
                                v.clear_session_pin();
                            }
                            let _ = app.emit("vault-auto-locked", ());
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.hide();
                            }
                        }
                        "quit" => {
                            let wd_state = app.state::<WebDavState>();
                            if let Ok(mut wd) = wd_state.lock() {
                                wd.stop();
                            }
                            let ps_state = app.state::<PreviewServerState>();
                            if let Ok(mut ps) = ps_state.lock() {
                                ps.stop();
                            }
                            let state = app.state::<VaultState>();
                            if let Ok(mut v) = state.lock() {
                                v.lock();
                                v.clear_session_pin();
                            }
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let tauri::tray::TrayIconEvent::Click {
                            button: tauri::tray::MouseButton::Left,
                            button_state: tauri::tray::MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                if let Ok(visible) = w.is_visible() {
                                    if visible {
                                        let _ = w.hide();
                                    } else {
                                        let _ = w.show();
                                        let _ = w.unminimize();
                                        let _ = w.set_focus();
                                    }
                                }
                            }
                        }
                    })
                    .build(app);
            }

            // 应用启动时自动恢复防录屏/防截屏窗口保护状态
            let privacy_protection = {
                let state = app.state::<VaultState>();
                state
                    .lock()
                    .map(|v| v.get_privacy_screen_protection())
                    .unwrap_or(false)
            };
            if let Some(main_win) = app.get_webview_window("main") {
                let _ = apply_privacy_screen_protection(&main_win, privacy_protection);
            }

            // Rust 侧权威自动锁：不依赖前端计时器，前端被绕过也无法阻止空闲锁定。
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let mut was_unlocked = false;
                loop {
                    std::thread::sleep(Duration::from_secs(10));
                    let (unlocked, expired_names) = {
                        let state = handle.state::<VaultState>();
                        let result = match state.lock() {
                            Ok(mut v) => {
                                v.enforce_auto_lock();
                                let purged = if v.is_unlocked {
                                    v.purge_expired_entries().unwrap_or_default()
                                } else {
                                    Vec::new()
                                };
                                (v.is_unlocked, purged)
                            }
                            Err(_) => (false, Vec::new()),
                        };
                        result
                    };
                    if !expired_names.is_empty() {
                        let _ = handle.emit("vault-entries-expired", expired_names);
                    }
                    if was_unlocked && !unlocked {
                        let wd_state = handle.state::<WebDavState>();
                        if let Ok(mut wd) = wd_state.lock() {
                            wd.stop();
                        }
                        let ps_state = handle.state::<PreviewServerState>();
                        if let Ok(ps) = ps_state.lock() {
                            ps.revoke_tokens();
                        }
                        let _ = handle.emit("vault-auto-locked", ());
                    }
                    was_unlocked = unlocked;
                }
            });

            // 原地编辑后台自动同步监听协程（每 1.5 秒检查一次打开编辑的文件修改状态）
            let handle_sync = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_millis(1500));
                let synced_ids = {
                    let state = handle_sync.state::<VaultState>();
                    let result = match state.lock() {
                        Ok(mut v) => {
                            if v.is_unlocked && !v.active_edits.is_empty() {
                                v.check_and_sync_edits().unwrap_or_default()
                            } else {
                                Vec::new()
                            }
                        }
                        Err(_) => Vec::new(),
                    };
                    result
                };
                for id in synced_ids {
                    let _ = handle_sync.emit("vault-entry-auto-saved", id);
                }
            });

            // 安全投递箱（热文件夹）后台自动扫描协程（每 3 秒扫描一次，连续两次大小与修改时间稳定后再加密入库）
            let handle_watch = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(3));
                let scan_res = {
                    let state = handle_watch.state::<VaultState>();
                    let result = match state.lock() {
                        Ok(mut v) => {
                            if v.is_unlocked && !v.is_duress_mode {
                                v.scan_watch_folder(false).ok()
                            } else {
                                None
                            }
                        }
                        Err(_) => None,
                    };
                    result
                };
                if let Some(res) = scan_res {
                    if res.imported_count > 0 {
                        let _ = handle_watch.emit("watch-folder-imported", &res);
                    }
                }
            });

            // 后台定时与移动硬盘重连增量备份协程（每 60 秒探测一次，若距离上次备份超过 15 分钟且目标目录在线则静默增量同步）
            let handle_autobk = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(60));
                let sync_res = {
                    let state = handle_autobk.state::<VaultState>();
                    let result = match state.lock() {
                        Ok(mut v) => v.maybe_run_auto_backup(900).ok().flatten(),
                        Err(_) => None,
                    };
                    result
                };
                if let Some(res) = sync_res {
                    if res.copied_files > 0 || res.pruned_files > 0 {
                        let _ = handle_autobk.emit("vault-auto-backup-synced", &res);
                    }
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            pick_paths,
            pick_save_path,
            vault_exists,
            setup_password,
            unlock,
            lock,
            touch_activity,
            is_unlocked,
            has_session_pin,
            set_session_pin,
            clear_session_pin,
            unlock_with_pin,
            has_saved_password,
            unlock_with_keychain,
            list_entries,
            rename_entry,
            batch_rename_entries,
            set_entries_starred,
            set_entry_memo,
            rebuild_search_index,
            list_entry_revisions,
            restore_entry_revision,
            delete_entry_revision,
            extract_archive_member,
            export_image_with_watermark,
            export_redacted_image,
            copy_entry_to_clipboard,
            import_passwords_csv,
            export_images_as_pdf,
            export_pdf_with_watermark,
            export_id_card_a4_collage,
            auto_tag_entries,
            get_pdf_page_count,
            export_pdf_page_range,
            export_mixed_binder_pdf,
            preview_enhanced_scan_image,
            export_enhanced_scan_image,
            detect_entry_qr_codes,
            generate_entry_qr_code,
            generate_totp_code,
            compute_entry_totp,
            audit_password_health,
            quick_access_cards,
            copy_quick_access_field,
            import_from_clipboard,
            add_files,
            create_virtual_folder,
            move_entries_to_folder,
            read_entry_preview,
            read_entry_thumbnail,
            get_strip_exif_on_import,
            set_strip_exif_on_import,
            strip_entry_exif,
            audit_vault_integrity,
            cleanup_vault_orphans,
            analyze_vault_storage,
            move_entries_between_vaults,
            get_backup_config,
            set_backup_config,
            sync_zero_knowledge_backup,
            verify_zero_knowledge_backup,
            restore_zero_knowledge_backup,
            get_watch_folder_config,
            set_watch_folder_config,
            scan_watch_folder_now,
            list_audit_logs,
            clear_audit_logs,
            open_entry,
            export_entry,
            export_entries_to_dir,
            restore_entry,
            delete_entry,
            delete_entries,
            move_to_trash,
            restore_from_trash,
            permanently_delete_entries,
            empty_trash,
            save_note,
            read_note,
            set_entry_tags,
            set_entries_tags,
            get_trash_retention_days,
            set_trash_retention_days,
            generate_secure_password,
            change_password,
            recover_password,
            temporary_export_url,
            clear_temp,
            get_auto_lock_minutes,
            set_auto_lock_minutes,
            reset_vault,
            forget_saved_password,
            get_vault_size,
            get_current_vault,
            list_vaults,
            switch_vault,
            create_vault,
            rename_vault,
            delete_vault,
            copy_sensitive_text,
            get_privacy_screen_protection,
            set_privacy_screen_protection,
            get_shred_source,
            set_shred_source,
            open_entry_for_edit,
            finish_entry_edit,
            list_active_edits,
            is_biometrics_available,
            get_biometrics_enabled,
            set_biometrics_enabled,
            unlock_with_biometrics,
            panic_lock,
            export_flock_pack,
            export_self_decrypting_html,
            inspect_flock_pack,
            extract_flock_pack_to_dir,
            import_flock_pack,
            export_vault_backup,
            import_vault_backup,
            start_webdav_drive,
            stop_webdav_drive,
            get_webdav_status,
            mount_webdav_drive,
            set_entry_expiration,
            set_entries_expiration,
            set_entry_reminder,
            generate_recovery_shards,
            recover_password_with_shards,
            has_duress_password,
            set_duress_password,
            clear_duress_password,
        ])
        .on_window_event(|window, event| {
            match event {
                tauri::WindowEvent::CloseRequested { api, .. } => {
                    // 点击窗口关闭按钮 [X] 时，静默隐藏到系统托盘常驻，避免丢失后台监听
                    let _ = window.hide();
                    api.prevent_close();
                }
                tauri::WindowEvent::DragDrop(event) => {
                    match event {
                        tauri::DragDropEvent::Drop { paths, .. } => {
                            let string_paths: Vec<String> = paths
                                .iter()
                                .map(|p| p.to_string_lossy().to_string())
                                .collect();
                            let _ = window.emit("files-drag-dropped", string_paths);
                        }
                        tauri::DragDropEvent::Enter { .. } => {
                            let _ = window.emit("window-drag-entered", ());
                        }
                        tauri::DragDropEvent::Leave => {
                            let _ = window.emit("window-drag-left", ());
                        }
                        _ => {}
                    }
                }
                tauri::WindowEvent::Destroyed => {
                    if let Some(wd_state) = window.try_state::<WebDavState>() {
                        if let Ok(mut wd) = wd_state.lock() {
                            wd.stop();
                        }
                    }
                    if let Some(ps_state) = window.try_state::<PreviewServerState>() {
                        if let Ok(mut ps) = ps_state.lock() {
                            ps.stop();
                        }
                    }
                    if let Some(state) = window.try_state::<VaultState>() {
                        if let Ok(mut v) = state.lock() {
                            v.lock();
                        }
                    }
                }
                _ => {}
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
