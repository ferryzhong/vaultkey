use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_fs::{FsExt, OpenOptions};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

use crate::crypto::{
    prepare_key_rotation, sha256_hex, unlock_envelope, validate_envelope_bytes,
    validate_master_password_policy, verify_master_password, KdfConfig,
};
use crate::error::VaultError;
use crate::gdrive::{
    bind_loopback_listener, build_auth_url, build_http_client, delete_pending_oauth,
    download_remote_vault, ensure_valid_access_token, ensure_vaultkey_folder,
    exchange_code_for_tokens, extract_code_from_manual_input, fetch_user_email, find_remote_vault,
    generate_oauth_state, generate_pkce_verifier, load_gdrive_config, load_pending_oauth,
    pkce_challenge_s256, resolve_proxy_url_update, save_gdrive_config, save_pending_oauth,
    upload_remote_vault, validate_client_id, validate_remote_filename, wait_for_loopback_code,
    GDriveStatus, GDriveSyncResult, LoopbackWaitError, PendingOAuthSession,
    PENDING_OAUTH_TTL_SECS,
};
use crate::generator::{
    estimate_password_strength, generate_password as gen_pwd, GeneratedPassword, PasswordOptions,
    StrengthReport,
};
use crate::import::{
    build_import_preview, is_duplicate, parse_browser_csv, row_to_vault_item, ImportPreview,
    ImportResult,
};
use crate::prefs::{load_preferences, save_preferences, AppPreferences};
use crate::recent::{load_recent_vaults, record_recent_vault, remove_recent_vault, RecentVault};
use crate::state::{paths_same, AppState, VaultStatus};
use crate::totp::{generate_totp_now, parse_totp_input, TotpCode};
#[cfg(desktop)]
use crate::tray::apply_global_shortcut_with_fallback;
use crate::vault::{
    atomic_write_file, ensure_private_dir, now_unix_secs, read_bounded_vault_bytes,
    write_rolling_backup, ItemSummary, UnlockedVault, VaultItem, VaultSettings,
    MAX_ROLLING_BACKUPS, MAX_VAULT_FILE_BYTES,
};

#[derive(Debug, Clone, Serialize)]
pub struct PlatformInfo {
    pub is_mobile: bool,
    pub os: String,
    pub supports_content_protection: bool,
    pub supports_clipboard_history_exclusion: bool,
    pub default_vault_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultLockedEvent {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalChangeStatus {
    pub modified: bool,
    pub vault_path: String,
}

const MAX_CSV_FILE_BYTES: u64 = 20 * 1024 * 1024;

fn read_bounded_csv(path: &Path) -> Result<Zeroizing<String>, VaultError> {
    let meta = fs::metadata(path)?;
    if meta.len() == 0 {
        return Err(VaultError::InvalidInput("CSV file is empty".into()));
    }
    if meta.len() > MAX_CSV_FILE_BYTES {
        return Err(VaultError::InvalidInput(
            "CSV file exceeds maximum allowed size (20 MiB)".into(),
        ));
    }
    Ok(Zeroizing::new(fs::read_to_string(path)?))
}

fn app_data_dir(app: &AppHandle) -> Result<PathBuf, VaultError> {
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| VaultError::InvalidInput(format!("Unable to resolve app data dir: {e}")))?;
    let _ = ensure_private_dir(&dir);
    Ok(dir)
}

fn has_pmvault_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pmvault"))
        .unwrap_or(false)
}

/// Validates and normalizes the target path for `create_vault`:
/// - On mobile relative names, enforces safe ASCII filenames under `vaults/` (blocks `..`, `.`).
/// - Always enforces the `.pmvault` extension (rejects arbitrary non-`.pmvault` extensions).
pub fn resolve_create_vault_path(
    raw: &str,
    is_mobile: bool,
    mobile_vaults_dir: Option<&Path>,
) -> Result<PathBuf, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput("Vault path is required".into()));
    }

    if is_mobile && !trimmed.contains('/') && !trimmed.contains('\\') {
        let safe_name = validate_remote_filename(trimmed)?;
        let vaults_dir = mobile_vaults_dir.ok_or_else(|| {
            VaultError::InvalidInput("Unable to resolve mobile vaults directory".into())
        })?;
        let candidate = vaults_dir.join(&safe_name);
        if candidate.parent() != Some(vaults_dir) {
            return Err(VaultError::InvalidInput("Invalid vault file name".into()));
        }
        return Ok(candidate);
    }

    let mut path = PathBuf::from(trimmed);
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(VaultError::InvalidInput("Invalid vault file path".into()));
    };
    if file_name == "." || file_name == ".." {
        return Err(VaultError::InvalidInput("Invalid vault file path".into()));
    }
    if path.extension().is_none() {
        path.set_extension("pmvault");
    } else if !has_pmvault_extension(&path) {
        return Err(VaultError::InvalidInput(
            "Vault files must use the .pmvault extension".into(),
        ));
    }
    Ok(path)
}

/// Validates that `unlock_vault` targets a `.pmvault` file path.
pub fn validate_open_vault_path(raw: &str) -> Result<PathBuf, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput("Vault path is required".into()));
    }
    let path = PathBuf::from(trimmed);
    if !has_pmvault_extension(&path) {
        return Err(VaultError::InvalidInput(
            "Selected file must have a .pmvault extension".into(),
        ));
    }
    Ok(path)
}

fn backup_dir(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_local_data_dir()
        .ok()
        .map(|d| d.join("backups"))
}

#[tauri::command]
pub fn get_platform_info(app: AppHandle) -> PlatformInfo {
    let default_vault_dir = app
        .path()
        .app_local_data_dir()
        .ok()
        .map(|d| d.join("vaults").to_string_lossy().into_owned());
    PlatformInfo {
        is_mobile: cfg!(mobile),
        os: std::env::consts::OS.to_string(),
        supports_content_protection: cfg!(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "android",
            target_os = "ios"
        )),
        supports_clipboard_history_exclusion: cfg!(any(
            target_os = "windows",
            target_os = "android",
            target_os = "ios"
        )),
        default_vault_dir,
    }
}

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> VaultStatus {
    state.status()
}

#[tauri::command]
pub fn touch_activity(state: State<'_, AppState>) {
    state.touch();
}

/// Immediately evaluates inactivity auto-lock (including elapsed wall-clock time across
/// Android/OS deep sleep) and locks the vault + clears any secret clipboard entry if expired.
/// Returns `true` if the vault is now locked.
#[tauri::command]
pub fn check_auto_lock(app: AppHandle, state: State<'_, AppState>) -> bool {
    let Some(settings) = state.current_settings() else {
        return true;
    };
    if settings.auto_lock_seconds == 0 {
        return false;
    }
    if state.idle_secs() >= settings.auto_lock_seconds {
        state.lock();
        state.clipboard.clear_if_holding_secret(&app);
        let _ = app.emit(
            "vault:locked",
            VaultLockedEvent {
                reason: "inactivity".to_string(),
            },
        );
        return true;
    }
    false
}

#[tauri::command]
pub fn list_recent_vaults(app: AppHandle) -> Vec<RecentVault> {
    let Ok(dir) = app_data_dir(&app) else {
        return Vec::new();
    };
    let mut list = load_recent_vaults(&dir);

    // On mobile, also discover any .pmvault files stored inside app-private vaults/ directory.
    if cfg!(mobile) {
        let vaults_dir = dir.join("vaults");
        if let Ok(entries) = fs::read_dir(&vaults_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("pmvault") {
                    let p_str = p.to_string_lossy().into_owned();
                    if !list.iter().any(|rv| rv.path == p_str) {
                        let name = p
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("vault.pmvault")
                            .to_string();
                        list.push(RecentVault {
                            path: p_str,
                            name,
                            last_opened: 0,
                            exists: true,
                        });
                    }
                }
            }
        }
    }

    list
}

#[tauri::command]
pub fn delete_recent_vault(app: AppHandle, path: String) -> Result<Vec<RecentVault>, VaultError> {
    let dir = app_data_dir(&app)?;
    remove_recent_vault(&dir, &path)
}

#[tauri::command]
pub async fn pick_open_vault_path(app: AppHandle) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .set_title("Open VaultKey File")
        .add_filter("VaultKey Vault", &["pmvault"])
        .pick_file(move |file_path| {
            let resolved = file_path.and_then(|fp| fp.into_path().ok());
            let _ = tx.send(resolved);
        });

    tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten()
        .map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
pub async fn pick_create_vault_path(app: AppHandle) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .set_title("Create New VaultKey File")
        .set_file_name("personal.pmvault")
        .add_filter("VaultKey Vault", &["pmvault"])
        .save_file(move |file_path| {
            let resolved = file_path.and_then(|fp| fp.into_path().ok());
            let _ = tx.send(resolved);
        });

    tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten()
        .map(|mut p| {
            if p.extension().is_none() {
                p.set_extension("pmvault");
            }
            p.to_string_lossy().into_owned()
        })
}

#[tauri::command]
pub async fn pick_csv_file(app: AppHandle) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog()
        .file()
        .set_title("Select Browser Password CSV Export")
        .add_filter("CSV File", &["csv"])
        .pick_file(move |file_path| {
            let resolved = file_path.and_then(|fp| fp.into_path().ok());
            let _ = tx.send(resolved);
        });

    let picked = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten();

    if let Some(ref p) = picked {
        app.state::<AppState>().authorize_csv_path(p.clone());
    }

    picked.map(|p| p.to_string_lossy().into_owned())
}

#[tauri::command]
pub async fn create_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    master_password: String,
) -> Result<VaultStatus, VaultError> {
    let _kdf_permit = state.try_acquire_kdf()?;
    validate_master_password_policy(&master_password)?;
    let mobile_vaults_dir = if cfg!(mobile) {
        let dir = app_data_dir(&app)?.join("vaults");
        ensure_private_dir(&dir)?;
        Some(dir)
    } else {
        None
    };
    let vault_path =
        resolve_create_vault_path(&path, cfg!(mobile), mobile_vaults_dir.as_deref())?;

    let pw = Zeroizing::new(master_password.into_bytes());
    let path_for_create = vault_path.clone();

    let unlocked = tauri::async_runtime::spawn_blocking(move || {
        UnlockedVault::create(path_for_create, &pw, KdfConfig::default(), false)
    })
    .await
    .map_err(|e| VaultError::Crypto(format!("Background task error: {e}")))??;

    if let Ok(dir) = app_data_dir(&app) {
        let _ = record_recent_vault(&dir, &vault_path);
    }

    state.install_session(unlocked)?;
    state.touch();

    Ok(state.status())
}

#[tauri::command]
pub async fn unlock_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    master_password: String,
) -> Result<VaultStatus, VaultError> {
    let _kdf_permit = state.try_acquire_kdf()?;
    let vault_path = validate_open_vault_path(&path)?;
    let pw = Zeroizing::new(master_password.into_bytes());
    let path_for_open = vault_path.clone();

    let unlocked = tauri::async_runtime::spawn_blocking(move || {
        UnlockedVault::open(path_for_open, &pw)
    })
    .await
    .map_err(|e| VaultError::Crypto(format!("Background task error: {e}")))??;

    if let Ok(dir) = app_data_dir(&app) {
        let _ = record_recent_vault(&dir, &vault_path);
    }

    state.install_session(unlocked)?;
    state.touch();

    Ok(state.status())
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> VaultStatus {
    state.lock();
    state.clipboard.clear_if_holding_secret(&app);
    let _ = app.emit(
        "vault:locked",
        VaultLockedEvent {
            reason: "manual".to_string(),
        },
    );
    state.status()
}

#[tauri::command]
pub fn list_items(state: State<'_, AppState>) -> Result<Vec<ItemSummary>, VaultError> {
    state.touch();
    let guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
    Ok(vault.list_summaries())
}

#[tauri::command]
pub fn get_item(state: State<'_, AppState>, id: String) -> Result<VaultItem, VaultError> {
    state.touch();
    let guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
    vault.get_item(&id).cloned()
}

#[tauri::command]
pub fn save_item(
    app: AppHandle,
    state: State<'_, AppState>,
    mut item: VaultItem,
    force: Option<bool>,
) -> Result<VaultItem, VaultError> {
    if item.title.trim().is_empty() {
        return Err(VaultError::InvalidInput("Title cannot be empty".into()));
    }
    state.touch();

    // Normalize and validate TOTP config if present (supports Base32 or otpauth:// URI)
    if let Some(ref mut login) = item.login {
        if let Some(ref totp) = login.totp {
            let trimmed = totp.secret.trim();
            if trimmed.is_empty() {
                login.totp = None;
            } else {
                let mut parsed = parse_totp_input(trimmed)?;
                if !trimmed.to_ascii_lowercase().starts_with("otpauth://") {
                    if totp.digits == 6 || totp.digits == 8 {
                        parsed.digits = totp.digits;
                    }
                    if (10..=120).contains(&totp.period) {
                        parsed.period = totp.period;
                    }
                    if matches!(totp.algorithm.as_str(), "SHA1" | "SHA256" | "SHA512") {
                        parsed.algorithm = totp.algorithm.clone();
                    }
                }
                login.totp = Some(parsed);
            }
        }
    }

    let mut guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;

    let prev_items = vault.payload.items.clone();
    let prev_deleted = vault.payload.deleted_items.clone();
    let saved = vault.upsert_item(item);
    let backups = backup_dir(&app);

    if let Err(err) = vault.save(backups.as_deref(), force.unwrap_or(false)) {
        vault.payload.items = prev_items;
        vault.payload.deleted_items = prev_deleted;
        return Err(err);
    }

    Ok(saved)
}

#[tauri::command]
pub fn delete_item(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    force: Option<bool>,
) -> Result<(), VaultError> {
    state.touch();
    let mut guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;

    let prev_items = vault.payload.items.clone();
    let prev_deleted = vault.payload.deleted_items.clone();
    vault.delete_item(&id)?;
    let backups = backup_dir(&app);

    if let Err(err) = vault.save(backups.as_deref(), force.unwrap_or(false)) {
        vault.payload.items = prev_items;
        vault.payload.deleted_items = prev_deleted;
        return Err(err);
    }

    Ok(())
}

#[tauri::command]
pub fn toggle_favorite(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    force: Option<bool>,
) -> Result<VaultItem, VaultError> {
    state.touch();
    let mut guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;

    let prev_items = vault.payload.items.clone();
    let updated = {
        let item = vault
            .payload
            .items
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| VaultError::ItemNotFound(id.clone()))?;
        item.favorite = !item.favorite;
        item.updated_at = crate::vault::now_unix_secs();
        item.clone()
    };

    let backups = backup_dir(&app);
    if let Err(err) = vault.save(backups.as_deref(), force.unwrap_or(false)) {
        vault.payload.items = prev_items;
        return Err(err);
    }

    Ok(updated)
}

#[tauri::command]
pub fn copy_to_clipboard(
    app: AppHandle,
    state: State<'_, AppState>,
    text: String,
    sensitive: Option<bool>,
) -> Result<u64, VaultError> {
    let clear_secs = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        vault.payload.settings.clipboard_clear_seconds
    };
    state.touch();
    let is_sensitive = sensitive.unwrap_or(true);
    if is_sensitive {
        state
            .clipboard
            .copy_secret(&app, Zeroizing::new(text), clear_secs)?;
        Ok(clear_secs)
    } else {
        app.clipboard()
            .write_text(text)
            .map_err(|e| VaultError::InvalidInput(format!("Clipboard write failed: {e}")))?;
        Ok(0)
    }
}

#[tauri::command]
pub fn copy_item_secret(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    field: String,
) -> Result<u64, VaultError> {
    state.touch();
    let (value, is_sensitive, clear_secs) = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        let clear_secs = vault.payload.settings.clipboard_clear_seconds;
        let item = vault.get_item(&id)?;

        match field.as_str() {
            "username" => (
                item.login
                    .as_ref()
                    .map(|l| l.username.clone())
                    .unwrap_or_default(),
                false,
                clear_secs,
            ),
            "password" => (
                item.login
                    .as_ref()
                    .map(|l| l.password.clone())
                    .unwrap_or_default(),
                true,
                clear_secs,
            ),
            "notes" => (item.notes.clone(), true, clear_secs),
            other if other.starts_with("custom:") => {
                let idx: usize = other
                    .trim_start_matches("custom:")
                    .parse()
                    .map_err(|_| VaultError::InvalidInput("Invalid custom field index".into()))?;
                let cf = item
                    .custom_fields
                    .get(idx)
                    .ok_or_else(|| VaultError::InvalidInput("Custom field out of range".into()))?;
                (cf.value.clone(), cf.concealed, clear_secs)
            }
            _ => {
                return Err(VaultError::InvalidInput(format!(
                    "Unsupported secret field: {field}"
                )))
            }
        }
    };

    if is_sensitive {
        state
            .clipboard
            .copy_secret(&app, Zeroizing::new(value), clear_secs)?;
        Ok(clear_secs)
    } else {
        app.clipboard()
            .write_text(value)
            .map_err(|e| VaultError::InvalidInput(format!("Clipboard write failed: {e}")))?;
        Ok(0)
    }
}

#[tauri::command]
pub fn get_totp_code(state: State<'_, AppState>, id: String) -> Result<TotpCode, VaultError> {
    let config = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        let item = vault.get_item(&id)?;
        item.login
            .as_ref()
            .and_then(|l| l.totp.clone())
            .ok_or_else(|| VaultError::InvalidInput("Item has no TOTP configured".into()))?
    };
    generate_totp_now(&config)
}

#[tauri::command]
pub fn copy_totp_code(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(TotpCode, u64), VaultError> {
    state.touch();
    let (config, clear_secs) = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        let item = vault.get_item(&id)?;
        let cfg = item
            .login
            .as_ref()
            .and_then(|l| l.totp.clone())
            .ok_or_else(|| VaultError::InvalidInput("Item has no TOTP configured".into()))?;
        (cfg, vault.payload.settings.clipboard_clear_seconds)
    };

    let code = generate_totp_now(&config)?;
    state
        .clipboard
        .copy_secret(&app, Zeroizing::new(code.code.clone()), clear_secs)?;
    Ok((code, clear_secs))
}

#[tauri::command]
pub fn get_vault_settings(state: State<'_, AppState>) -> Result<VaultSettings, VaultError> {
    state.touch();
    state.current_settings().ok_or(VaultError::NotUnlocked)
}

#[tauri::command]
pub fn update_vault_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: VaultSettings,
    force: Option<bool>,
) -> Result<VaultSettings, VaultError> {
    state.touch();
    let mut guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;

    let prev = vault.payload.settings.clone();
    vault.payload.settings = settings.clone();
    let backups = backup_dir(&app);

    if let Err(err) = vault.save(backups.as_deref(), force.unwrap_or(false)) {
        vault.payload.settings = prev;
        return Err(err);
    }

    Ok(settings)
}

#[tauri::command]
pub async fn change_master_password(
    app: AppHandle,
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
) -> Result<(), VaultError> {
    let _kdf_permit = state.try_acquire_kdf()?;
    validate_master_password_policy(&new_password)?;
    state.touch();

    let cur_pw = Zeroizing::new(current_password.into_bytes());
    let new_pw = Zeroizing::new(new_password.into_bytes());
    let backups = backup_dir(&app);

    // Snapshot header metadata without emptying the active session during Argon2id derivation.
    let (expected_epoch, envelope_snapshot) = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        (state.epoch(), vault.envelope.clone())
    };

    let env_for_kdf = envelope_snapshot.clone();
    let rotation = tauri::async_runtime::spawn_blocking(move || {
        verify_master_password(&cur_pw, &env_for_kdf)?;
        prepare_key_rotation(&env_for_kdf, &new_pw, KdfConfig::default())
    })
    .await
    .map_err(|e| VaultError::Crypto(format!("Background task error: {e}")))??;

    // Re-acquire lock and ensure session was neither locked nor replaced while deriving keys.
    {
        let mut guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;
        if vault.envelope.vault_id != envelope_snapshot.vault_id
            || vault.envelope.wrapped_dek != envelope_snapshot.wrapped_dek
        {
            return Err(VaultError::ExternalModification);
        }
        vault.apply_key_rotation(rotation, backups.as_deref(), false)?;
    }
    state.touch();

    Ok(())
}

#[tauri::command]
pub fn check_external_change(state: State<'_, AppState>) -> Result<ExternalChangeStatus, VaultError> {
    let guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;

    let modified = match read_bounded_vault_bytes(&vault.path) {
        Ok(bytes) => sha256_hex(&bytes) != vault.disk_sha256,
        Err(_) => true,
    };

    Ok(ExternalChangeStatus {
        modified,
        vault_path: vault.path.to_string_lossy().into_owned(),
    })
}

#[tauri::command]
pub async fn reload_vault_from_disk(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<VaultStatus, VaultError> {
    let _kdf_permit = state.try_acquire_kdf()?;
    let (expected_epoch, path) = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        (state.epoch(), vault.path.clone())
    };

    let pw = Zeroizing::new(master_password.into_bytes());
    let reopened = tauri::async_runtime::spawn_blocking(move || UnlockedVault::open(path, &pw))
        .await
        .map_err(|e| VaultError::Crypto(format!("Background task error: {e}")))??;

    state.replace_session_if_epoch(expected_epoch, reopened)?;
    state.touch();

    Ok(state.status())
}

#[tauri::command]
pub fn preview_csv_import(
    state: State<'_, AppState>,
    path: String,
) -> Result<ImportPreview, VaultError> {
    state.touch();
    let guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
    let authorized_path = state.verify_authorized_csv_path(&path)?;
    let csv_text = read_bounded_csv(&authorized_path)?;
    build_import_preview(&csv_text, &vault.payload.items)
}

#[tauri::command]
pub fn commit_csv_import(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    skip_duplicates: bool,
    category: Option<String>,
    force: Option<bool>,
) -> Result<ImportResult, VaultError> {
    state.touch();
    let mut guard = state
        .session
        .lock()
        .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
    let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;
    let authorized_path = state.verify_authorized_csv_path(&path)?;
    let csv_text = read_bounded_csv(&authorized_path)?;
    let (rows, skipped_invalid) = parse_browser_csv(&csv_text)?;

    let prev_items = vault.payload.items.clone();
    let prev_deleted = vault.payload.deleted_items.clone();
    let clean_cat = category.and_then(|c| {
        let t = c.trim().to_string();
        if t.is_empty() { None } else { Some(t) }
    });

    let mut imported = 0usize;
    let mut skipped_duplicates = 0usize;

    for row in rows {
        if skip_duplicates && is_duplicate(&vault.payload.items, &row) {
            skipped_duplicates += 1;
            continue;
        }
        let item = row_to_vault_item(row, clean_cat.clone());
        vault.upsert_item(item);
        imported += 1;
    }

    if imported > 0 {
        let backups = backup_dir(&app);
        if let Err(err) = vault.save(backups.as_deref(), force.unwrap_or(false)) {
            vault.payload.items = prev_items;
            vault.payload.deleted_items = prev_deleted;
            return Err(err);
        }
    }

    state.clear_authorized_csv_path();

    Ok(ImportResult {
        imported,
        skipped_duplicates,
        skipped_invalid,
    })
}

fn dialog_to_fs_path(fp: tauri_plugin_dialog::FilePath) -> tauri_plugin_fs::FilePath {
    match fp {
        tauri_plugin_dialog::FilePath::Url(url) => tauri_plugin_fs::FilePath::Url(url),
        tauri_plugin_dialog::FilePath::Path(path) => tauri_plugin_fs::FilePath::Path(path),
    }
}

fn derive_safe_vault_stem(fp: &tauri_plugin_dialog::FilePath) -> String {
    let raw_name = match fp {
        tauri_plugin_dialog::FilePath::Path(p) => p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("imported")
            .to_string(),
        tauri_plugin_dialog::FilePath::Url(u) => {
            let last = u
                .path_segments()
                .and_then(|s| s.last())
                .unwrap_or("imported");
            let decoded = url::form_urlencoded::parse(format!("x={last}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_else(|| last.to_string());
            let tail = decoded
                .rsplit(['/', ':'])
                .next()
                .unwrap_or("imported");
            tail.strip_suffix(".pmvault")
                .or_else(|| tail.strip_suffix(".PMVAULT"))
                .unwrap_or(tail)
                .to_string()
        }
    };
    let clean: String = raw_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(48)
        .collect();
    if clean.is_empty() {
        "imported".to_string()
    } else {
        clean
    }
}

/// Imports an encrypted `.pmvault` file via the OS file picker (supports Android SAF `content://`
/// URIs as well as Desktop paths), validates the envelope header, and stores a copy in the
/// app-private `vaults/` directory ready to unlock.
#[tauri::command]
pub async fn import_vault_file(app: AppHandle) -> Result<Option<String>, VaultError> {
    let (tx, rx) = std::sync::mpsc::channel();
    #[allow(unused_mut)]
    let mut dialog = app
        .dialog()
        .file()
        .set_title("Import VaultKey File (.pmvault)");
    #[cfg(desktop)]
    {
        dialog = dialog.add_filter("VaultKey Vault", &["pmvault"]);
    }
    dialog.pick_file(move |file_path| {
        let _ = tx.send(file_path);
    });

    let Some(picked) = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten()
    else {
        return Ok(None);
    };

    let stem = derive_safe_vault_stem(&picked);
    let fs_fp = dialog_to_fs_path(picked);
    let dir = app_data_dir(&app)?;
    let app_for_io = app.clone();

    let dest = tauri::async_runtime::spawn_blocking(move || -> Result<PathBuf, VaultError> {
        let file = app_for_io
            .fs()
            .open(fs_fp, OpenOptions::new().read(true).to_owned())
            .map_err(|e| {
                VaultError::InvalidInput(format!("Failed to open selected file: {e}"))
            })?;

        let mut bytes = Vec::new();
        file.take(MAX_VAULT_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;

        if bytes.is_empty() {
            return Err(VaultError::CorruptedVault("Selected file is empty".into()));
        }
        if bytes.len() as u64 > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::CorruptedVault(
                "Selected vault file exceeds maximum allowed size (50 MiB)".into(),
            ));
        }

        // Verify it is a genuine VaultKey v1 envelope before storing locally
        validate_envelope_bytes(&bytes)?;

        let vaults_dir = dir.join("vaults");
        ensure_private_dir(&vaults_dir)?;

        let incoming_sha = sha256_hex(&bytes);
        let mut dest = vaults_dir.join(format!("{stem}.pmvault"));
        if dest.exists() {
            let same_content = read_bounded_vault_bytes(&dest)
                .map(|existing| sha256_hex(&existing) == incoming_sha)
                .unwrap_or(false);
            if !same_content {
                let mut found = None;
                for idx in 2usize..=10_000 {
                    let candidate = vaults_dir.join(format!("{stem}-{idx}.pmvault"));
                    if !candidate.exists() {
                        found = Some(candidate);
                        break;
                    }
                }
                dest = found.unwrap_or_else(|| {
                    vaults_dir.join(format!(
                        "{stem}-{}.pmvault",
                        &uuid::Uuid::new_v4().simple().to_string()[..8]
                    ))
                });
            }
        }

        atomic_write_file(&dest, &bytes)?;
        let _ = record_recent_vault(&dir, &dest);
        Ok(dest)
    })
    .await
    .map_err(|e| VaultError::Crypto(format!("Background import task error: {e}")))??;

    Ok(Some(dest.to_string_lossy().into_owned()))
}

#[tauri::command]
pub async fn export_encrypted_backup(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<String>, VaultError> {
    state.touch();
    let (expected_epoch, source_path) = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        (state.epoch(), vault.path.clone())
    };

    let (tx, rx) = std::sync::mpsc::channel();
    #[allow(unused_mut)]
    let mut dialog = app
        .dialog()
        .file()
        .set_title("Export Encrypted Vault Backup")
        .set_file_name("vaultkey-backup.pmvault");
    #[cfg(desktop)]
    {
        dialog = dialog.add_filter("VaultKey Vault", &["pmvault"]);
    }
    dialog.save_file(move |file_path| {
        let _ = tx.send(file_path);
    });

    let Some(dest_fp) = tauri::async_runtime::spawn_blocking(move || rx.recv().ok().flatten())
        .await
        .ok()
        .flatten()
    else {
        return Ok(None);
    };

    // Re-verify session remained unlocked on the same epoch while the save dialog was open.
    {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if state.epoch() != expected_epoch || guard.is_none() {
            return Err(VaultError::NotUnlocked);
        }
    }

    let bytes = read_bounded_vault_bytes(&source_path)?;

    let display_dest = match dest_fp {
        tauri_plugin_dialog::FilePath::Path(mut dest) => {
            if dest.extension().is_none() {
                dest.set_extension("pmvault");
            }
            if paths_same(&source_path, &dest) {
                return Err(VaultError::InvalidInput(
                    "Backup destination cannot overwrite the active vault file".into(),
                ));
            }
            atomic_write_file(&dest, &bytes)?;
            dest.to_string_lossy().into_owned()
        }
        tauri_plugin_dialog::FilePath::Url(url) => {
            let mut file = app
                .fs()
                .open(
                    tauri_plugin_fs::FilePath::Url(url.clone()),
                    OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .to_owned(),
                )
                .map_err(|e| {
                    VaultError::InvalidInput(format!("Failed to open export destination: {e}"))
                })?;
            file.write_all(&bytes)?;
            file.flush()?;
            let _ = file.sync_all();
            url.to_string()
        }
    };

    state.touch();
    Ok(Some(display_dest))
}

#[tauri::command]
pub fn get_gdrive_status(app: AppHandle, state: State<'_, AppState>) -> GDriveStatus {
    match app_data_dir(&app) {
        Ok(dir) => {
            let mut status = load_gdrive_config(&dir).to_status();
            let has_pending = !status.connected
                && (state
                    .get_pending_oauth()
                    .map(|p| now_unix_secs().saturating_sub(p.created_at) <= PENDING_OAUTH_TTL_SECS)
                    .unwrap_or(false)
                    || load_pending_oauth(&dir).is_some());
            status.has_pending_oauth = has_pending;
            status
        }
        Err(_) => GDriveStatus {
            connected: false,
            client_id: String::new(),
            has_client_secret: false,
            remote_filename: crate::gdrive::DEFAULT_REMOTE_FILENAME.to_string(),
            auto_sync: true,
            account_email: None,
            remote_file_id: None,
            synced_vault_id: None,
            last_synced_at: None,
            has_pending_oauth: false,
            proxy_url: String::new(),
        },
    }
}

#[tauri::command]
pub fn save_gdrive_settings(
    app: AppHandle,
    client_id: String,
    client_secret: Option<String>,
    remote_filename: String,
    auto_sync: bool,
    proxy_url: Option<String>,
) -> Result<GDriveStatus, VaultError> {
    let dir = app_data_dir(&app)?;
    let mut cfg = load_gdrive_config(&dir);

    let trimmed_id = client_id.trim().to_string();
    let filename = validate_remote_filename(&remote_filename)?;
    if !trimmed_id.is_empty() {
        validate_client_id(&trimmed_id)?;
    }

    if cfg.client_id != trimmed_id {
        cfg.clear_auth();
        cfg.client_id = trimmed_id;
    }

    if let Some(secret) = client_secret {
        let secret = Zeroizing::new(secret);
        let s = secret.trim().to_string();
        cfg.client_secret = if s.is_empty() { None } else { Some(s) };
    }

    if let Some(raw_proxy) = proxy_url {
        cfg.proxy_url = resolve_proxy_url_update(&raw_proxy, cfg.proxy_url.as_deref())?;
    }

    if cfg.remote_filename != filename {
        cfg.remote_filename = filename;
        cfg.clear_sync_binding();
    }

    cfg.auto_sync = auto_sync;
    save_gdrive_config(&dir, &cfg)?;
    Ok(cfg.to_status())
}

#[tauri::command]
pub async fn start_gdrive_auth(
    app: AppHandle,
    state: State<'_, AppState>,
    client_id: String,
    client_secret: Option<String>,
    remote_filename: Option<String>,
    proxy_url: Option<String>,
) -> Result<GDriveStatus, VaultError> {
    let _oauth_permit = state.try_acquire_oauth()?;
    let dir = app_data_dir(&app)?;
    let initial_cfg = load_gdrive_config(&dir);

    let valid_client_id = validate_client_id(&client_id)?;
    let valid_filename = match remote_filename {
        Some(name) => validate_remote_filename(&name)?,
        None => validate_remote_filename(&initial_cfg.remote_filename)?,
    };
    let valid_proxy = match proxy_url {
        Some(raw) => resolve_proxy_url_update(&raw, initial_cfg.proxy_url.as_deref())?,
        None => initial_cfg.proxy_url.clone(),
    };

    let effective_secret: Option<Zeroizing<String>> = match client_secret {
        Some(raw) => {
            let raw = Zeroizing::new(raw);
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(Zeroizing::new(trimmed))
            }
        }
        None => {
            if initial_cfg.client_id == valid_client_id {
                initial_cfg
                    .client_secret
                    .clone()
                    .filter(|s| !s.is_empty())
                    .map(Zeroizing::new)
            } else {
                None
            }
        }
    };

    let verifier = generate_pkce_verifier();
    let challenge = pkce_challenge_s256(&verifier);
    let oauth_state = generate_oauth_state();
    let (listener, redirect_uri) = bind_loopback_listener().await?;

    let auth_url = build_auth_url(&valid_client_id, &redirect_uri, &oauth_state, &challenge)?;

    let pending_session = PendingOAuthSession {
        code_verifier: (*verifier).clone(),
        state: oauth_state.clone(),
        redirect_uri: redirect_uri.clone(),
        client_id: valid_client_id.clone(),
        client_secret: effective_secret.as_ref().map(|s| (**s).clone()),
        remote_filename: valid_filename.clone(),
        proxy_url: valid_proxy.clone(),
        created_at: now_unix_secs(),
    };
    state.set_pending_oauth(pending_session.clone());
    // Persist briefly (15m TTL) so Android background kills while Chrome is open never lose PKCE state
    let _ = save_pending_oauth(&dir, &pending_session);

    if let Err(e) = app.opener().open_url(&auth_url, None::<&str>) {
        state.clear_pending_oauth();
        delete_pending_oauth(&dir);
        return Err(VaultError::Sync(format!(
            "Failed to open browser for Google sign-in: {e}"
        )));
    }

    let auth_code = match wait_for_loopback_code(listener, &oauth_state, 180).await {
        Ok(code) => code,
        Err(LoopbackWaitError::TimedOut(err)) => {
            // If user already completed sign-in via manual Verify while loopback waited, succeed cleanly
            let latest = load_gdrive_config(&dir);
            if latest.is_connected() && latest.client_id == valid_client_id {
                return Ok(latest.to_status());
            }
            // Keep pending_oauth (RAM + disk) so manual callback paste remains available
            return Err(err);
        }
        Err(LoopbackWaitError::Fatal(err)) => {
            state.clear_pending_oauth();
            delete_pending_oauth(&dir);
            return Err(err);
        }
    };

    let http = build_http_client(valid_proxy.as_deref(), Some(&dir))?;
    let (access_token, refresh_token, expires_at) = exchange_code_for_tokens(
        &http,
        &valid_client_id,
        effective_secret.as_deref().map(|s| s.as_str()),
        &auth_code,
        &verifier,
        &redirect_uri,
    )
    .await?;

    state.clear_pending_oauth();
    delete_pending_oauth(&dir);

    let account_email = fetch_user_email(&http, &access_token).await;

    // Reload latest config after network wait so concurrent preference edits are preserved
    let mut cfg = load_gdrive_config(&dir);
    if cfg.client_id != valid_client_id || cfg.remote_filename != valid_filename {
        cfg.clear_sync_binding();
        cfg.folder_id = None;
    }
    cfg.client_id = valid_client_id;
    cfg.client_secret = effective_secret.map(|s| (*s).clone());
    cfg.remote_filename = valid_filename;
    cfg.proxy_url = valid_proxy;
    cfg.access_token = Some((*access_token).clone());
    if let Some(rt) = refresh_token {
        cfg.refresh_token = Some((*rt).clone());
    }
    cfg.token_expires_at = expires_at;
    cfg.account_email = account_email;

    save_gdrive_config(&dir, &cfg)?;
    Ok(cfg.to_status())
}

#[tauri::command]
pub async fn complete_gdrive_auth_manual(
    app: AppHandle,
    state: State<'_, AppState>,
    callback_input: String,
    proxy_url: Option<String>,
) -> Result<GDriveStatus, VaultError> {
    let dir = app_data_dir(&app)?;
    let pending = state
        .get_pending_oauth()
        .or_else(|| load_pending_oauth(&dir))
        .ok_or_else(|| {
            VaultError::Sync(
                "No pending Google sign-in session. Click 'Connect Google Drive' first.".into(),
            )
        })?;

    if now_unix_secs().saturating_sub(pending.created_at) > PENDING_OAUTH_TTL_SECS {
        state.clear_pending_oauth();
        delete_pending_oauth(&dir);
        return Err(VaultError::Sync(
            "Sign-in session expired. Please click 'Connect Google Drive' again.".into(),
        ));
    }

    // Validate callback & exchange tokens BEFORE clearing pending_oauth so paste typos or
    // transient network errors never destroy the active sign-in session.
    let auth_code = extract_code_from_manual_input(&callback_input, &pending.state)?;
    let effective_proxy = match proxy_url {
        Some(raw) => {
            let existing = pending
                .proxy_url
                .clone()
                .or_else(|| load_gdrive_config(&dir).proxy_url.clone());
            resolve_proxy_url_update(&raw, existing.as_deref())?
        }
        None => pending
            .proxy_url
            .clone()
            .or_else(|| load_gdrive_config(&dir).proxy_url.clone()),
    };
    let http = build_http_client(effective_proxy.as_deref(), Some(&dir))?;
    let (access_token, refresh_token, expires_at) = exchange_code_for_tokens(
        &http,
        &pending.client_id,
        pending.client_secret.as_deref(),
        &auth_code,
        &pending.code_verifier,
        &pending.redirect_uri,
    )
    .await?;

    state.clear_pending_oauth();
    delete_pending_oauth(&dir);

    let account_email = fetch_user_email(&http, &access_token).await;

    let mut cfg = load_gdrive_config(&dir);
    if cfg.client_id != pending.client_id || cfg.remote_filename != pending.remote_filename {
        cfg.clear_sync_binding();
        cfg.folder_id = None;
    }
    cfg.client_id = pending.client_id.clone();
    cfg.client_secret = pending.client_secret.clone();
    cfg.remote_filename = pending.remote_filename.clone();
    cfg.proxy_url = effective_proxy;
    cfg.access_token = Some((*access_token).clone());
    if let Some(rt) = refresh_token {
        cfg.refresh_token = Some((*rt).clone());
    }
    cfg.token_expires_at = expires_at;
    cfg.account_email = account_email;

    save_gdrive_config(&dir, &cfg)?;
    Ok(cfg.to_status())
}

#[tauri::command]
pub fn disconnect_gdrive(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<GDriveStatus, VaultError> {
    state.clear_pending_oauth();
    let dir = app_data_dir(&app)?;
    delete_pending_oauth(&dir);
    let mut cfg = load_gdrive_config(&dir);
    cfg.clear_auth();
    save_gdrive_config(&dir, &cfg)?;
    Ok(cfg.to_status())
}

/// Downloads the encrypted `.pmvault` from Google Drive into app-private `vaults/` so a new
/// PC or Android device can unlock it immediately from the Unlock Screen.
#[tauri::command]
pub async fn pull_vault_from_gdrive(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, VaultError> {
    if state.status().unlocked {
        return Err(VaultError::Sync(
            "Lock the active vault before pulling a fresh copy from Google Drive, or use Sync Now to merge."
                .into(),
        ));
    }
    let _sync_permit = state.try_acquire_sync()?;
    let dir = app_data_dir(&app)?;
    let mut cfg = load_gdrive_config(&dir);
    if !cfg.is_connected() {
        return Err(VaultError::Sync(
            "Connect Google Drive before downloading your vault.".into(),
        ));
    }

    let http = build_http_client(cfg.proxy_url.as_deref(), Some(&dir))?;
    let (access_token, token_updated) = ensure_valid_access_token(&http, &mut cfg).await?;
    if token_updated {
        let _ = save_gdrive_config(&dir, &cfg);
    }

    let folder_id =
        ensure_vaultkey_folder(&http, &access_token, cfg.folder_id.as_deref()).await?;
    cfg.folder_id = Some(folder_id.clone());

    let remote_filename = validate_remote_filename(&cfg.remote_filename)?;
    let remote_meta = find_remote_vault(&http, &access_token, &folder_id, &remote_filename)
        .await?
        .ok_or_else(|| {
            VaultError::Sync(format!(
                "No '{remote_filename}' found in Google Drive folder 'VaultKey'. Sync from your primary device first."
            ))
        })?;

    let remote_bytes = download_remote_vault(&http, &access_token, &remote_meta.id).await?;
    let envelope = validate_envelope_bytes(&remote_bytes)?;

    if state.status().unlocked {
        return Err(VaultError::Sync(
            "A vault was unlocked during download; pull aborted to prevent overwriting.".into(),
        ));
    }

    let vaults_dir = dir.join("vaults");
    ensure_private_dir(&vaults_dir)?;
    let dest = vaults_dir.join(&remote_filename);

    if dest.exists() {
        if let (Some(bdir), Ok(existing)) = (backup_dir(&app), read_bounded_vault_bytes(&dest)) {
            let existing_vault_id = validate_envelope_bytes(&existing)
                .map(|e| e.vault_id)
                .unwrap_or_else(|_| envelope.vault_id.clone());
            let _ = write_rolling_backup(&bdir, &existing_vault_id, &existing, MAX_ROLLING_BACKUPS);
        }
    }

    atomic_write_file(&dest, &remote_bytes)?;
    let _ = record_recent_vault(&dir, &dest);

    let now = now_unix_secs();
    cfg.remote_file_id = Some(remote_meta.id);
    cfg.synced_vault_id = Some(envelope.vault_id);
    cfg.last_synced_md5 = remote_meta.md5_checksum;
    cfg.last_synced_version = remote_meta.version;
    cfg.last_synced_local_sha256 = Some(sha256_hex(&remote_bytes));
    cfg.last_synced_at = Some(now);
    save_gdrive_config(&dir, &cfg)?;

    Ok(dest.to_string_lossy().into_owned())
}

/// Performs bidirectional zero-knowledge sync with Google Drive using item-level merge.
#[tauri::command]
pub async fn sync_gdrive_now(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: Option<String>,
) -> Result<GDriveSyncResult, VaultError> {
    let _sync_permit = state.try_acquire_sync()?;
    let pw_bytes = master_password.map(|p| Zeroizing::new(p.into_bytes()));

    let (expected_epoch, local_path, local_vault_id, local_sha256) = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        (
            state.epoch(),
            vault.path.clone(),
            vault.envelope.vault_id.clone(),
            vault.disk_sha256.clone(),
        )
    };
    state.touch();

    let dir = app_data_dir(&app)?;
    let mut cfg = load_gdrive_config(&dir);
    if !cfg.is_connected() {
        return Err(VaultError::Sync(
            "Google Drive is not connected. Sign in from Settings first.".into(),
        ));
    }

    // Prevent cross-vault overwrite if the user opened a different .pmvault file
    if let Some(ref bound_vault_id) = cfg.synced_vault_id {
        if bound_vault_id != &local_vault_id {
            return Err(VaultError::Sync(
                "Google Drive sync is currently linked to a different vault. Unlock that vault, or change the remote filename / disconnect in Settings before syncing this vault."
                    .into(),
            ));
        }
    }

    let http = build_http_client(cfg.proxy_url.as_deref(), Some(&dir))?;
    let (access_token, token_updated) = ensure_valid_access_token(&http, &mut cfg).await?;
    if token_updated {
        let _ = save_gdrive_config(&dir, &cfg);
    }

    let folder_id =
        ensure_vaultkey_folder(&http, &access_token, cfg.folder_id.as_deref()).await?;
    cfg.folder_id = Some(folder_id.clone());

    let remote_filename = validate_remote_filename(&cfg.remote_filename)?;
    let remote_meta_opt =
        find_remote_vault(&http, &access_token, &folder_id, &remote_filename).await?;

    // Case A: Remote file does not exist yet -> upload local encrypted vault
    let Some(remote_meta) = remote_meta_opt else {
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        let local_bytes = read_bounded_vault_bytes(&local_path)?;
        let uploaded = upload_remote_vault(
            &http,
            &access_token,
            &folder_id,
            None,
            &remote_filename,
            &local_bytes,
        )
        .await?;

        let now = now_unix_secs();
        cfg.remote_file_id = Some(uploaded.id);
        cfg.synced_vault_id = Some(local_vault_id);
        cfg.last_synced_md5 = uploaded.md5_checksum;
        cfg.last_synced_version = uploaded.version;
        cfg.last_synced_local_sha256 = Some(sha256_hex(&local_bytes));
        cfg.last_synced_at = Some(now);
        save_gdrive_config(&dir, &cfg)?;
        state.touch();

        return Ok(GDriveSyncResult {
            action: "uploaded".to_string(),
            merge_summary: None,
            last_synced_at: now,
            message: format!("Uploaded encrypted vault to Google Drive ({remote_filename})."),
        });
    };

    // Re-read live disk_sha256 after network round-trip so edits made mid-sync are not missed
    let live_local_sha256 = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        guard
            .as_ref()
            .map(|v| v.disk_sha256.clone())
            .unwrap_or(local_sha256)
    };

    let remote_unchanged = cfg.last_synced_md5.is_some()
        && cfg.last_synced_md5 == remote_meta.md5_checksum
        && cfg.remote_file_id.as_deref() == Some(remote_meta.id.as_str())
        && cfg.synced_vault_id.as_deref() == Some(local_vault_id.as_str());
    let local_unchanged =
        cfg.last_synced_local_sha256.as_deref() == Some(live_local_sha256.as_str());

    // Case B1: Neither remote nor local changed since last sync
    if remote_unchanged && local_unchanged {
        let now = now_unix_secs();
        cfg.last_synced_at = Some(now);
        save_gdrive_config(&dir, &cfg)?;
        return Ok(GDriveSyncResult {
            action: "up_to_date".to_string(),
            merge_summary: None,
            last_synced_at: now,
            message: "Already up to date with Google Drive.".to_string(),
        });
    }

    // Case B2: Only local changed since last sync -> push local encrypted bytes directly
    if remote_unchanged && !local_unchanged {
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        let local_bytes = read_bounded_vault_bytes(&local_path)?;
        let uploaded = upload_remote_vault(
            &http,
            &access_token,
            &folder_id,
            Some(&remote_meta.id),
            &remote_filename,
            &local_bytes,
        )
        .await?;

        let now = now_unix_secs();
        cfg.remote_file_id = Some(uploaded.id);
        cfg.synced_vault_id = Some(local_vault_id);
        cfg.last_synced_md5 = uploaded.md5_checksum;
        cfg.last_synced_version = uploaded.version;
        cfg.last_synced_local_sha256 = Some(sha256_hex(&local_bytes));
        cfg.last_synced_at = Some(now);
        save_gdrive_config(&dir, &cfg)?;
        state.touch();

        return Ok(GDriveSyncResult {
            action: "uploaded".to_string(),
            merge_summary: None,
            last_synced_at: now,
            message: "Synced local changes to Google Drive.".to_string(),
        });
    }

    // Case B3: Remote changed (or first sync against existing Drive file) -> download & item-level merge
    let remote_bytes = download_remote_vault(&http, &access_token, &remote_meta.id).await?;
    let remote_envelope = validate_envelope_bytes(&remote_bytes)?;

    // Fast-path DEK decrypt (<1ms, no Argon2id); falls back to off-mutex Argon2id only if DEK rotated
    let fast_plaintext = {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        let vault = guard.as_ref().ok_or(VaultError::NotUnlocked)?;
        vault.try_decrypt_remote_with_current_dek(&remote_envelope)
    };

    let (remote_plaintext, rotated_dek) = match fast_plaintext {
        Ok(pt) => (pt, None),
        Err(_) => {
            let Some(pw) = pw_bytes else {
                return Err(VaultError::SyncPasswordRequired);
            };
            let _kdf_permit = state.try_acquire_kdf()?;
            let env_clone = remote_envelope.clone();
            let (pt, new_dek) =
                tauri::async_runtime::spawn_blocking(move || unlock_envelope(&pw, &env_clone))
                    .await
                    .map_err(|e| VaultError::Crypto(format!("Background task error: {e}")))??;
            (pt, Some(new_dek))
        }
    };

    let backups = backup_dir(&app);
    let (summary, updated_local_sha256, final_vault_id) = {
        let mut guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        let vault = guard.as_mut().ok_or(VaultError::NotUnlocked)?;
        let summary = vault.apply_decrypted_remote(
            &remote_bytes,
            remote_envelope,
            &remote_plaintext,
            rotated_dek,
            backups.as_deref(),
        )?;
        (
            summary,
            vault.disk_sha256.clone(),
            vault.envelope.vault_id.clone(),
        )
    };

    let now = now_unix_secs();
    if summary.needs_upload {
        if state.epoch() != expected_epoch {
            return Err(VaultError::NotUnlocked);
        }
        let merged_bytes = read_bounded_vault_bytes(&local_path)?;
        let uploaded = upload_remote_vault(
            &http,
            &access_token,
            &folder_id,
            Some(&remote_meta.id),
            &remote_filename,
            &merged_bytes,
        )
        .await?;

        cfg.remote_file_id = Some(uploaded.id);
        cfg.synced_vault_id = Some(final_vault_id);
        cfg.last_synced_md5 = uploaded.md5_checksum;
        cfg.last_synced_version = uploaded.version;
        cfg.last_synced_local_sha256 = Some(sha256_hex(&merged_bytes));
        cfg.last_synced_at = Some(now);
        save_gdrive_config(&dir, &cfg)?;
        state.touch();

        let (action, message) = if summary.changed_local {
            (
                "merged".to_string(),
                format!(
                    "Merged changes (+{} added, {} updated, {} deleted) and uploaded to Google Drive.",
                    summary.added_from_remote,
                    summary.updated_from_remote,
                    summary.deleted_from_remote
                ),
            )
        } else {
            (
                "uploaded".to_string(),
                "Uploaded newer local items to Google Drive.".to_string(),
            )
        };

        Ok(GDriveSyncResult {
            action,
            merge_summary: Some(summary),
            last_synced_at: now,
            message,
        })
    } else {
        cfg.remote_file_id = Some(remote_meta.id);
        cfg.synced_vault_id = Some(final_vault_id);
        cfg.last_synced_md5 = remote_meta.md5_checksum;
        cfg.last_synced_version = remote_meta.version;
        cfg.last_synced_local_sha256 = Some(updated_local_sha256);
        cfg.last_synced_at = Some(now);
        save_gdrive_config(&dir, &cfg)?;
        state.touch();

        let (action, message) = if summary.changed_local {
            (
                "downloaded".to_string(),
                format!(
                    "Pulled remote updates (+{} added, {} updated, {} deleted).",
                    summary.added_from_remote,
                    summary.updated_from_remote,
                    summary.deleted_from_remote
                ),
            )
        } else {
            (
                "up_to_date".to_string(),
                "Already up to date with Google Drive.".to_string(),
            )
        };

        Ok(GDriveSyncResult {
            action,
            merge_summary: Some(summary),
            last_synced_at: now,
            message,
        })
    }
}

#[tauri::command]
pub fn get_app_preferences(app: AppHandle) -> AppPreferences {
    match app_data_dir(&app) {
        Ok(dir) => load_preferences(&dir),
        Err(_) => AppPreferences::default(),
    }
}

#[tauri::command]
pub fn update_app_preferences(
    app: AppHandle,
    state: State<'_, AppState>,
    prefs: AppPreferences,
) -> Result<AppPreferences, VaultError> {
    {
        let guard = state
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if guard.is_none() {
            return Err(VaultError::NotUnlocked);
        }
    }
    state.touch();

    let dir = app_data_dir(&app)?;
    let prev_prefs = load_preferences(&dir);
    #[cfg(desktop)]
    {
        apply_global_shortcut_with_fallback(
            &app,
            &prefs.global_shortcut,
            Some(&prev_prefs.global_shortcut),
        )?;
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        if let Some(window) = app.get_webview_window("main") {
            window
                .set_content_protected(prefs.content_protected)
                .map_err(|e| {
                    VaultError::InvalidInput(format!(
                        "Failed to update screen-capture protection: {e}"
                    ))
                })?;
        }
    }
    #[cfg(mobile)]
    let _ = prev_prefs;
    state
        .minimize_to_tray
        .store(prefs.minimize_to_tray, Ordering::Relaxed);
    state
        .lock_on_minimize_to_tray
        .store(prefs.lock_on_minimize_to_tray, Ordering::Relaxed);
    save_preferences(&dir, &prefs)?;
    Ok(prefs)
}

#[tauri::command]
pub fn generate_password(options: PasswordOptions) -> Result<GeneratedPassword, VaultError> {
    gen_pwd(&options)
}

#[tauri::command]
pub fn check_password_strength(password: String) -> StrengthReport {
    let pw = Zeroizing::new(password);
    estimate_password_strength(&pw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_vault_path_blocks_mobile_traversal_and_non_pmvault_extensions() {
        let vaults_dir = PathBuf::from("/data/user/0/com.vaultkey.app/vaults");

        // Mobile relative traversal & hidden dotfiles must be rejected
        assert!(resolve_create_vault_path("..", true, Some(&vaults_dir)).is_err());
        assert!(resolve_create_vault_path(".", true, Some(&vaults_dir)).is_err());
        assert!(resolve_create_vault_path(".hidden", true, Some(&vaults_dir)).is_err());
        assert!(resolve_create_vault_path("bad name!.pmvault", true, Some(&vaults_dir)).is_err());

        // Valid mobile name gets normalized into vaults_dir with .pmvault suffix
        assert_eq!(
            resolve_create_vault_path("personal", true, Some(&vaults_dir)).unwrap(),
            vaults_dir.join("personal.pmvault")
        );

        // Desktop arbitrary extension must be rejected
        assert!(resolve_create_vault_path("/tmp/evil.sh", false, None).is_err());
        assert!(resolve_create_vault_path("/tmp/notes.txt", false, None).is_err());
        assert!(resolve_create_vault_path("..", false, None).is_err());

        // Desktop missing extension appends .pmvault; valid .pmvault passes
        assert_eq!(
            resolve_create_vault_path("/tmp/myvault", false, None).unwrap(),
            PathBuf::from("/tmp/myvault.pmvault")
        );
        assert_eq!(
            resolve_create_vault_path("/tmp/myvault.pmvault", false, None).unwrap(),
            PathBuf::from("/tmp/myvault.pmvault")
        );

        // unlock_vault must also require .pmvault extension
        assert!(validate_open_vault_path("/etc/passwd").is_err());
        assert!(validate_open_vault_path("/tmp/other.json").is_err());
        assert!(validate_open_vault_path("/tmp/personal.pmvault").is_ok());
    }
}
