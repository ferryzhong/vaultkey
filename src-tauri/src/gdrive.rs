use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::vault::{
    atomic_write_file, ensure_private_dir, now_unix_secs, MergeSummary, MAX_VAULT_FILE_BYTES,
};

const GDRIVE_CONFIG_FILENAME: &str = "gdrive_sync.json";
const PENDING_OAUTH_FILENAME: &str = "pending_oauth.json";
const ANDROID_SYSTEM_PROXY_FILENAME: &str = "android_system_proxy.txt";
pub const PENDING_OAUTH_TTL_SECS: i64 = 900;
#[cfg(windows)]
const DPAPI_ENTROPY_GDRIVE: &[u8] = b"VaultKey.GDriveConfig.v1";
#[cfg(windows)]
const DPAPI_ENTROPY_PENDING_OAUTH: &[u8] = b"VaultKey.PendingOAuth.v1";
pub const DEFAULT_REMOTE_FILENAME: &str = "personal.pmvault";
const VAULTKEY_DRIVE_FOLDER_NAME: &str = "VaultKey";
const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_DRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
const GOOGLE_DRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
const GOOGLE_DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const MAX_LOOPBACK_CONNECTIONS: usize = 32;

/// Constant-time string comparison for OAuth `state` verification.
fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Distinguishes a loopback timeout (where manual callback paste remains valid)
/// from an explicit OAuth denial or security mismatch (which must invalidate pending state).
pub enum LoopbackWaitError {
    TimedOut(VaultError),
    Fatal(VaultError),
}

/// Persisted Google Drive OAuth & sync metadata stored in `app_local_data_dir()/gdrive_sync.json`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GDriveConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default = "default_remote_filename")]
    pub remote_filename: String,
    #[serde(default = "default_auto_sync")]
    pub auto_sync: bool,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_expires_at: i64,
    #[serde(default)]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub remote_file_id: Option<String>,
    #[serde(default)]
    pub synced_vault_id: Option<String>,
    #[serde(default)]
    pub last_synced_md5: Option<String>,
    #[serde(default)]
    pub last_synced_version: Option<String>,
    #[serde(default)]
    pub last_synced_local_sha256: Option<String>,
    #[serde(default)]
    pub last_synced_at: Option<i64>,
    #[serde(default)]
    pub account_email: Option<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
}

fn default_remote_filename() -> String {
    DEFAULT_REMOTE_FILENAME.to_string()
}

fn default_auto_sync() -> bool {
    true
}

impl Default for GDriveConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            client_secret: None,
            remote_filename: default_remote_filename(),
            auto_sync: default_auto_sync(),
            access_token: None,
            refresh_token: None,
            token_expires_at: 0,
            folder_id: None,
            remote_file_id: None,
            synced_vault_id: None,
            last_synced_md5: None,
            last_synced_version: None,
            last_synced_local_sha256: None,
            last_synced_at: None,
            account_email: None,
            proxy_url: None,
        }
    }
}

impl fmt::Debug for GDriveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GDriveConfig")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("remote_filename", &self.remote_filename)
            .field("auto_sync", &self.auto_sync)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_expires_at", &self.token_expires_at)
            .field("folder_id", &self.folder_id)
            .field("remote_file_id", &self.remote_file_id)
            .field("synced_vault_id", &self.synced_vault_id)
            .field("last_synced_md5", &self.last_synced_md5)
            .field("last_synced_at", &self.last_synced_at)
            .field("account_email", &self.account_email)
            .field(
                "proxy_url",
                &self.proxy_url.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl GDriveConfig {
    pub fn is_connected(&self) -> bool {
        self.refresh_token
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || (self
                .access_token
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
                && self.token_expires_at > now_unix_secs())
    }

    pub fn to_status(&self) -> GDriveStatus {
        GDriveStatus {
            connected: self.is_connected(),
            client_id: self.client_id.clone(),
            has_client_secret: self
                .client_secret
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            remote_filename: if self.remote_filename.is_empty() {
                DEFAULT_REMOTE_FILENAME.to_string()
            } else {
                self.remote_filename.clone()
            },
            auto_sync: self.auto_sync,
            account_email: self.account_email.clone(),
            remote_file_id: self.remote_file_id.clone(),
            synced_vault_id: self.synced_vault_id.clone(),
            last_synced_at: self.last_synced_at,
            has_pending_oauth: false,
            proxy_url: self
                .proxy_url
                .as_deref()
                .map(redact_proxy_url_credentials)
                .unwrap_or_default(),
        }
    }

    pub fn clear_sync_binding(&mut self) {
        self.remote_file_id = None;
        self.synced_vault_id = None;
        self.last_synced_md5 = None;
        self.last_synced_version = None;
        self.last_synced_local_sha256 = None;
    }

    pub fn clear_auth(&mut self) {
        self.access_token = None;
        self.refresh_token = None;
        self.token_expires_at = 0;
        self.folder_id = None;
        self.clear_sync_binding();
        self.last_synced_at = None;
        self.account_email = None;
    }
}

/// Safe public status returned to the frontend (never leaks OAuth tokens or client_secret).
#[derive(Debug, Clone, Serialize)]
pub struct GDriveStatus {
    pub connected: bool,
    pub client_id: String,
    pub has_client_secret: bool,
    pub remote_filename: String,
    pub auto_sync: bool,
    pub account_email: Option<String>,
    pub remote_file_id: Option<String>,
    pub synced_vault_id: Option<String>,
    pub last_synced_at: Option<i64>,
    pub has_pending_oauth: bool,
    pub proxy_url: String,
}

/// Summary returned to the frontend after a Google Drive sync operation.
#[derive(Debug, Clone, Serialize)]
pub struct GDriveSyncResult {
    pub action: String,
    pub merge_summary: Option<MergeSummary>,
    pub last_synced_at: i64,
    pub message: String,
}

/// Short-lived PKCE OAuth state held while waiting for browser callback or manual paste.
/// Persisted briefly (`pending_oauth.json`, 15-min TTL) so Android background process restarts
/// while Chrome is open for Google Sign-In never lose the active PKCE verifier.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingOAuthSession {
    pub code_verifier: String,
    pub state: String,
    pub redirect_uri: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub remote_filename: String,
    #[serde(default)]
    pub proxy_url: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for PendingOAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOAuthSession")
            .field("code_verifier", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("remote_filename", &self.remote_filename)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFileMeta {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub md5_checksum: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub modified_time: Option<String>,
    #[serde(default)]
    pub size: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default = "default_expires_in")]
    expires_in: i64,
}

fn default_expires_in() -> i64 {
    3600
}

#[derive(Deserialize)]
struct GoogleErrorResponse {
    #[serde(default)]
    error: Option<serde_json::Value>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct FileListResponse {
    #[serde(default)]
    files: Vec<RemoteFileMeta>,
}

#[derive(Deserialize)]
struct FolderMetaResponse {
    id: String,
    #[serde(default)]
    trashed: bool,
}

#[derive(Deserialize)]
struct AboutResponse {
    #[serde(default)]
    user: Option<AboutUser>,
}

#[derive(Deserialize)]
struct AboutUser {
    #[serde(rename = "emailAddress", default)]
    email_address: Option<String>,
}

#[cfg(windows)]
mod win_dpapi {
    use std::ffi::c_void;
    use std::ptr;

    use zeroize::{Zeroize, Zeroizing};

    use crate::error::VaultError;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;
    pub const DPAPI_MAGIC: &[u8; 8] = b"VKDPAPI1";

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    pub fn protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        let cb_in = u32::try_from(plaintext.len())
            .map_err(|_| VaultError::Sync("DPAPI input exceeds maximum size".into()))?;
        let cb_ent = u32::try_from(entropy.len())
            .map_err(|_| VaultError::Sync("DPAPI entropy exceeds maximum size".into()))?;

        let data_in = DataBlob {
            cb_data: cb_in,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let ent_blob = DataBlob {
            cb_data: cb_ent,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // SAFETY: Valid input/entropy pointers for synchronous Win32 CryptProtectData call.
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                ptr::null(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return Err(VaultError::Sync(
                "Windows DPAPI encryption failed for sync credentials".into(),
            ));
        }

        let mut out = Vec::with_capacity(DPAPI_MAGIC.len() + data_out.cb_data as usize);
        out.extend_from_slice(DPAPI_MAGIC);
        // SAFETY: `pb_data` is valid for `cb_data` bytes and owned until LocalFree.
        unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            out.extend_from_slice(slice);
            LocalFree(data_out.pb_data as *mut c_void);
        }
        Ok(out)
    }

    pub fn unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let Some(body) = ciphertext.strip_prefix(DPAPI_MAGIC) else {
            return Err(VaultError::Sync("Invalid DPAPI envelope header".into()));
        };
        let cb_in = u32::try_from(body.len())
            .map_err(|_| VaultError::Sync("DPAPI ciphertext exceeds maximum size".into()))?;
        let cb_ent = u32::try_from(entropy.len())
            .map_err(|_| VaultError::Sync("DPAPI entropy exceeds maximum size".into()))?;

        let data_in = DataBlob {
            cb_data: cb_in,
            pb_data: body.as_ptr() as *mut u8,
        };
        let ent_blob = DataBlob {
            cb_data: cb_ent,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // SAFETY: Valid pointers for synchronous Win32 CryptUnprotectData call.
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                ptr::null_mut(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return Err(VaultError::Sync(
                "Windows DPAPI decryption failed for sync credentials".into(),
            ));
        }

        // SAFETY: Copy plaintext, zeroize Win32 heap buffer in-place, then LocalFree.
        let plaintext = unsafe {
            let slice =
                std::slice::from_raw_parts_mut(data_out.pb_data, data_out.cb_data as usize);
            let copied = Zeroizing::new(slice.to_vec());
            slice.zeroize();
            LocalFree(data_out.pb_data as *mut c_void);
            copied
        };
        Ok(plaintext)
    }
}

fn config_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(GDRIVE_CONFIG_FILENAME)
}

pub fn load_gdrive_config(app_data_dir: &Path) -> GDriveConfig {
    let path = config_path(app_data_dir);
    let Ok(raw) = fs::read(&path) else {
        return GDriveConfig::default();
    };
    #[cfg(windows)]
    let (bytes, migrated_from_legacy_plaintext) = if raw.starts_with(win_dpapi::DPAPI_MAGIC) {
        match win_dpapi::unprotect(&raw, DPAPI_ENTROPY_GDRIVE) {
            Ok(pt) => (pt, false),
            Err(_) => return GDriveConfig::default(),
        }
    } else {
        (Zeroizing::new(raw), true)
    };
    #[cfg(not(windows))]
    let bytes = Zeroizing::new(raw);

    let mut cfg: GDriveConfig = serde_json::from_slice(&bytes).unwrap_or_default();
    if cfg.remote_filename.trim().is_empty() {
        cfg.remote_filename = DEFAULT_REMOTE_FILENAME.to_string();
    }

    // Automatically upgrade any pre-DPAPI Windows plaintext sync file on first read.
    #[cfg(windows)]
    if migrated_from_legacy_plaintext && (!cfg.client_id.is_empty() || cfg.is_connected()) {
        let _ = save_gdrive_config(app_data_dir, &cfg);
    }

    cfg
}

fn pending_oauth_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(PENDING_OAUTH_FILENAME)
}

pub fn save_pending_oauth(
    app_data_dir: &Path,
    session: &PendingOAuthSession,
) -> Result<(), VaultError> {
    ensure_private_dir(app_data_dir)?;
    let bytes = Zeroizing::new(
        serde_json::to_vec(session)
            .map_err(|e| VaultError::Sync(format!("Failed to serialize pending OAuth state: {e}")))?,
    );
    #[cfg(windows)]
    {
        let protected = win_dpapi::protect(&bytes, DPAPI_ENTROPY_PENDING_OAUTH)?;
        return atomic_write_file(&pending_oauth_path(app_data_dir), &protected);
    }
    #[cfg(not(windows))]
    atomic_write_file(&pending_oauth_path(app_data_dir), &bytes)
}

pub fn load_pending_oauth(app_data_dir: &Path) -> Option<PendingOAuthSession> {
    let path = pending_oauth_path(app_data_dir);
    let raw = fs::read(&path).ok()?;
    #[cfg(windows)]
    let bytes = if raw.starts_with(win_dpapi::DPAPI_MAGIC) {
        win_dpapi::unprotect(&raw, DPAPI_ENTROPY_PENDING_OAUTH).ok()?
    } else {
        Zeroizing::new(raw)
    };
    #[cfg(not(windows))]
    let bytes = Zeroizing::new(raw);

    let session: PendingOAuthSession = serde_json::from_slice(&bytes).ok()?;
    if now_unix_secs().saturating_sub(session.created_at) > PENDING_OAUTH_TTL_SECS {
        let _ = fs::remove_file(&path);
        return None;
    }
    Some(session)
}

/// Proactively removes any expired or corrupted `pending_oauth.json` left behind on disk
/// from an abandoned OAuth sign-in flow.
pub fn cleanup_expired_pending_oauth(app_data_dir: &Path) {
    let path = pending_oauth_path(app_data_dir);
    if !path.exists() {
        return;
    }
    if load_pending_oauth(app_data_dir).is_none() {
        let _ = fs::remove_file(&path);
    }
}

pub fn delete_pending_oauth(app_data_dir: &Path) {
    let _ = fs::remove_file(pending_oauth_path(app_data_dir));
}

pub fn save_gdrive_config(app_data_dir: &Path, cfg: &GDriveConfig) -> Result<(), VaultError> {
    ensure_private_dir(app_data_dir)?;
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(cfg)
            .map_err(|e| VaultError::Sync(format!("Failed to serialize Google Drive config: {e}")))?,
    );
    #[cfg(windows)]
    {
        let protected = win_dpapi::protect(&bytes, DPAPI_ENTROPY_GDRIVE)?;
        return atomic_write_file(&config_path(app_data_dir), &protected);
    }
    #[cfg(not(windows))]
    atomic_write_file(&config_path(app_data_dir), &bytes)
}

/// Validates and normalizes the remote vault filename (prevents Drive query & path injection).
pub fn validate_remote_filename(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_REMOTE_FILENAME.to_string());
    }
    let normalized = if trimmed.ends_with(".pmvault") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.pmvault")
    };
    if normalized.len() > 64 || normalized.starts_with('.') || normalized.contains("..") {
        return Err(VaultError::InvalidInput(
            "Remote vault filename must be 1-64 safe ASCII characters ending in .pmvault".into(),
        ));
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(VaultError::InvalidInput(
            "Remote vault filename may only contain letters, digits, '-', '_' and '.'".into(),
        ));
    }
    Ok(normalized)
}

pub fn validate_client_id(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(|c| c.is_whitespace()) {
        return Err(VaultError::InvalidInput(
            "Please enter a valid Google OAuth Client ID".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates an optional user-configured proxy URL (HTTP, HTTPS, or SOCKS4/5).
pub fn validate_proxy_url(raw: &str) -> Result<Option<String>, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&normalized).map_err(|e| {
        VaultError::InvalidInput(format!(
            "Invalid proxy URL (expected e.g. http://127.0.0.1:10809 or socks5h://127.0.0.1:10808): {e}"
        ))
    })?;
    if !matches!(
        parsed.scheme(),
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return Err(VaultError::InvalidInput(
            "Proxy URL must use http://, https://, socks5://, or socks5h://".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(VaultError::InvalidInput(
            "Proxy URL must include a valid host and port".into(),
        ));
    }
    Ok(Some(normalized))
}

/// Redacts any embedded password (and userinfo password) in a proxy URL before sending
/// status metadata to the frontend UI (including on the locked screen).
pub fn redact_proxy_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let Ok(mut parsed) = Url::parse(&normalized) else {
        return String::new();
    };
    if parsed.password().is_none() {
        return trimmed.to_string();
    }
    let _ = parsed.set_password(Some("***"));
    let mut rendered: String = parsed.into();
    if !trimmed.ends_with('/') && rendered.ends_with('/') {
        rendered.pop();
    }
    rendered
}

/// Resolves an incoming proxy URL from the UI against the stored value so an unchanged
/// redacted placeholder (`http://user:***@host:port`) preserves the real stored credentials.
pub fn resolve_proxy_url_update(
    incoming_raw: &str,
    existing: Option<&str>,
) -> Result<Option<String>, VaultError> {
    let trimmed = incoming_raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(cur) = existing {
        if redact_proxy_url_credentials(cur) == trimmed {
            return Ok(Some(cur.to_string()));
        }
    }
    validate_proxy_url(trimmed)
}

/// Strips embedded URL credentials (`scheme://user:pass@host`) from diagnostic error strings.
pub fn sanitize_url_secrets_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("://") {
        let after_scheme_start = idx + 3;
        out.push_str(&rest[..after_scheme_start]);
        rest = &rest[after_scheme_start..];

        // Inspect authority portion up to next delimiter
        let auth_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | ')' | '"' | '\''))
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

fn validate_drive_id(id: &str) -> Result<(), VaultError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(VaultError::Sync(
            "Invalid Google Drive resource identifier".into(),
        ));
    }
    Ok(())
}

/// Generates a RFC 7636 PKCE code verifier (43 URL-safe base64 characters).
pub fn generate_pkce_verifier() -> Zeroizing<String> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    bytes.zeroize();
    Zeroizing::new(encoded)
}

/// Computes RFC 7636 S256 PKCE code challenge = BASE64URL(SHA256(verifier)).
pub fn pkce_challenge_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn generate_oauth_state() -> String {
    let mut bytes = [0u8; 24];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn build_auth_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
) -> Result<String, VaultError> {
    let mut url = Url::parse(GOOGLE_AUTH_ENDPOINT)
        .map_err(|e| VaultError::Sync(format!("Invalid Google auth endpoint: {e}")))?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", GOOGLE_DRIVE_SCOPE)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("state", state)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

pub async fn bind_loopback_listener() -> Result<(TcpListener, String), VaultError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| VaultError::Sync(format!("Failed to bind local OAuth callback port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| VaultError::Sync(format!("Failed to inspect local OAuth port: {e}")))?
        .port();
    Ok((listener, format!("http://127.0.0.1:{port}/oauth2callback")))
}

fn http_html_response(status: &str, title: &str, body: &str) -> String {
    let html = format!(
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
        <title>{title}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#09090b;color:#f4f4f5;\
        display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;}}\
        .card{{max-width:420px;background:#18181b;border:1px solid #27272a;border-radius:16px;padding:24px;text-align:center;}}\
        h1{{font-size:18px;margin:0 0 8px;}}p{{font-size:14px;color:#a1a1aa;margin:0;line-height:1.5;}}</style></head>\
        <body><div class='card'><h1>{title}</h1><p>{body}</p></div></body></html>"
    );
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    )
}

/// Waits for Google's OAuth redirect to `127.0.0.1:<port>/oauth2callback`, validating `state`.
pub async fn wait_for_loopback_code(
    listener: TcpListener,
    expected_state: &str,
    timeout_secs: u64,
) -> Result<Zeroizing<String>, LoopbackWaitError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let mut attempts = 0usize;

    loop {
        if attempts >= MAX_LOOPBACK_CONNECTIONS {
            return Err(LoopbackWaitError::Fatal(VaultError::Sync(
                "Too many unexpected connections to local OAuth callback port; please retry."
                    .into(),
            )));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(LoopbackWaitError::TimedOut(VaultError::Sync(
                "Google sign-in timed out. Please try again or paste the callback URL manually."
                    .into(),
            )));
        }
        let remaining = deadline - now;
        let accept_res = tokio::time::timeout(remaining, listener.accept()).await;
        let (mut stream, _) = match accept_res {
            Ok(Ok(pair)) => {
                attempts += 1;
                pair
            }
            Ok(Err(e)) => {
                // On Android, freezing background sockets can raise OS accept errors; treat as
                // TimedOut so pending_oauth stays valid for manual callback URL verification.
                return Err(LoopbackWaitError::TimedOut(VaultError::Sync(format!(
                    "OAuth callback socket interrupted ({e}). Paste the redirected 127.0.0.1 URL below and tap Verify."
                ))))
            }
            Err(_) => {
                return Err(LoopbackWaitError::TimedOut(VaultError::Sync(
                    "Google sign-in timed out. Please try again or paste the callback URL manually."
                        .into(),
                )))
            }
        };

        let mut buf = Zeroizing::new(vec![0u8; 8192]);
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => continue,
        };
        let req_str = String::from_utf8_lossy(&buf[..n]);
        let first_line = req_str.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        if method != "GET" || !target.starts_with("/oauth2callback") {
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            continue;
        }

        let parsed = match Url::parse(&format!("http://127.0.0.1{target}")) {
            Ok(u) => u,
            Err(_) => {
                let resp = http_html_response(
                    "400 Bad Request",
                    "Invalid Callback",
                    "Could not parse Google OAuth redirect parameters.",
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                return Err(LoopbackWaitError::Fatal(VaultError::Sync(
                    "Malformed OAuth callback request".into(),
                )));
            }
        };

        let mut code: Option<Zeroizing<String>> = None;
        let mut state: Option<String> = None;
        let mut error: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(Zeroizing::new(v.into_owned())),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(err_code) = error {
            let resp = http_html_response(
                "400 Bad Request",
                "Google Sign-In Cancelled",
                "Authorization was cancelled or denied. You may return to VaultKey.",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Err(LoopbackWaitError::Fatal(VaultError::Sync(format!(
                "Google authorization failed: {err_code}"
            ))));
        }

        if !state.as_deref().map(|s| ct_eq(s, expected_state)).unwrap_or(false) {
            let resp = http_html_response(
                "400 Bad Request",
                "State Mismatch",
                "OAuth security state verification failed. Please retry from VaultKey.",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Err(LoopbackWaitError::Fatal(VaultError::Sync(
                "OAuth state mismatch; authorization rejected for security".into(),
            )));
        }

        if let Some(auth_code) = code.filter(|c| !c.trim().is_empty()) {
            let resp = http_html_response(
                "200 OK",
                "Connected to Google Drive",
                "VaultKey has received your authorization. You can close this tab and return to the app.",
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return Ok(auth_code);
        }

        let resp = http_html_response(
            "400 Bad Request",
            "Missing Authorization Code",
            "Google did not return an authorization code. Please retry from VaultKey.",
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return Err(LoopbackWaitError::Fatal(VaultError::Sync(
            "OAuth callback did not contain an authorization code".into(),
        )));
    }
}

/// Parses a manually pasted callback URL (or raw authorization code) for environments where
/// the local loopback socket was interrupted in the background.
pub fn extract_code_from_manual_input(
    raw: &str,
    expected_state: &str,
) -> Result<Zeroizing<String>, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidInput(
            "Please paste the redirect URL or authorization code".into(),
        ));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = Url::parse(trimmed)
            .map_err(|e| VaultError::InvalidInput(format!("Invalid callback URL: {e}")))?;
        let mut code: Option<Zeroizing<String>> = None;
        let mut state: Option<String> = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(Zeroizing::new(v.into_owned())),
                "state" => state = Some(v.into_owned()),
                _ => {}
            }
        }
        let Some(s) = state else {
            return Err(VaultError::Sync(
                "Callback URL is missing required OAuth 'state' parameter".into(),
            ));
        };
        if !ct_eq(&s, expected_state) {
            return Err(VaultError::Sync(
                "OAuth state mismatch on pasted callback URL".into(),
            ));
        }
        code.filter(|c| !c.trim().is_empty()).ok_or_else(|| {
            VaultError::InvalidInput("Callback URL does not contain a 'code' parameter".into())
        })
    } else {
        Ok(Zeroizing::new(trimmed.to_string()))
    }
}

/// Parses Windows `ProxyServer` registry values, including both simple (`127.0.0.1:7897`)
/// and per-protocol semicolon (`http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808`) formats.
pub fn parse_windows_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !trimmed.contains('=') {
        if trimmed.contains("://") {
            return Some(trimmed.to_string());
        }
        return Some(format!("http://{trimmed}"));
    }

    let mut https_proxy: Option<String> = None;
    let mut http_proxy: Option<String> = None;
    let mut socks_proxy: Option<String> = None;

    for part in trimmed.split(';') {
        let Some((scheme, addr)) = part.trim().split_once('=') else {
            continue;
        };
        let addr = addr.trim();
        if addr.is_empty() {
            continue;
        }
        match scheme.trim().to_ascii_lowercase().as_str() {
            "https" => {
                https_proxy = Some(if addr.contains("://") {
                    addr.to_string()
                } else {
                    format!("http://{addr}")
                });
            }
            "http" => {
                http_proxy = Some(if addr.contains("://") {
                    addr.to_string()
                } else {
                    format!("http://{addr}")
                });
            }
            "socks" | "socks5" => {
                socks_proxy = Some(if addr.contains("://") {
                    addr.to_string()
                } else {
                    format!("socks5h://{addr}")
                });
            }
            _ => {}
        }
    }

    https_proxy.or(http_proxy).or(socks_proxy)
}

#[cfg(windows)]
fn read_windows_system_proxy_url() -> Option<String> {
    // Respect explicit environment proxy overrides first (reqwest handles those natively)
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if std::env::var(key)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        {
            return None;
        }
    }
    let settings = windows_registry::CURRENT_USER
        .open("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
        .ok()?;
    if settings.get_u32("ProxyEnable").unwrap_or(0) == 0 {
        return None;
    }
    let raw = settings.get_string("ProxyServer").ok()?;
    parse_windows_proxy_server(&raw)
}

fn format_reqwest_error(context: &str, err: &reqwest::Error) -> VaultError {
    use std::error::Error as _;
    let mut detail = err.to_string();
    let mut source = err.source();
    while let Some(s) = source {
        detail.push_str(" | ");
        detail.push_str(&s.to_string());
        source = s.source();
    }
    let safe_detail = sanitize_url_secrets_in_text(&detail);
    VaultError::Sync(format!("{context}: {safe_detail}"))
}

/// Reads the live Android system / VPN HTTP proxy synced by `MainActivity.kt`
/// (`ConnectivityManager.defaultProxy`, `LinkProperties.httpProxy`, or JVM `ProxySelector`).
pub fn read_android_system_proxy_url(app_data_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(app_data_dir.join(ANDROID_SYSTEM_PROXY_FILENAME)).ok()?;
    validate_proxy_url(&raw).ok().flatten()
}

pub fn build_http_client(
    custom_proxy: Option<&str>,
    app_data_dir: Option<&Path>,
) -> Result<Client, VaultError> {
    let mut builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(3))
        .timeout(Duration::from_secs(45))
        .connect_timeout(Duration::from_secs(15))
        .user_agent("VaultKey/0.1");

    let explicit_proxy = match custom_proxy {
        Some(raw) => validate_proxy_url(raw)?,
        None => None,
    };

    if let Some(proxy_url) = explicit_proxy {
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| VaultError::InvalidInput(format!("Invalid proxy configuration: {e}")))?;
        builder = builder.proxy(proxy);
    } else {
        #[cfg(windows)]
        {
            let _ = app_data_dir;
            if let Some(proxy_url) = read_windows_system_proxy_url() {
                if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
                    builder = builder.proxy(proxy);
                }
            }
        }
        #[cfg(target_os = "android")]
        {
            if let Some(dir) = app_data_dir {
                if let Some(proxy_url) = read_android_system_proxy_url(dir) {
                    if let Ok(proxy) = reqwest::Proxy::all(&proxy_url) {
                        builder = builder.proxy(proxy);
                    }
                }
            }
        }
        #[cfg(not(any(windows, target_os = "android")))]
        {
            let _ = app_data_dir;
        }
    }

    builder
        .build()
        .map_err(|e| VaultError::Sync(format!("Failed to initialize HTTP client: {e}")))
}

fn summarize_google_error(status: reqwest::StatusCode, body: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<GoogleErrorResponse>(body) {
        if let Some(desc) = parsed.error_description {
            return format!("HTTP {}: {desc}", status.as_u16());
        }
        if let Some(err_val) = parsed.error {
            if let Some(msg) = err_val.get("message").and_then(|v| v.as_str()) {
                return format!("HTTP {}: {msg}", status.as_u16());
            }
            if let Some(s) = err_val.as_str() {
                return format!("HTTP {}: {s}", status.as_u16());
            }
        }
    }
    format!("HTTP {}", status.as_u16())
}

pub async fn exchange_code_for_tokens(
    client: &Client,
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
) -> Result<(Zeroizing<String>, Option<Zeroizing<String>>, i64), VaultError> {
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
    ];
    if let Some(secret) = client_secret.filter(|s| !s.is_empty()) {
        form.push(("client_secret", secret));
    }

    let resp = client
        .post(GOOGLE_TOKEN_ENDPOINT)
        .form(&form)
        .send()
        .await
        .map_err(|e| format_reqwest_error("Network error exchanging Google token", &e))?;

    let status = resp.status();
    let text = Zeroizing::new(
        resp.text()
            .await
            .map_err(|e| VaultError::Sync(format!("Failed to read token response: {e}")))?,
    );

    if !status.is_success() {
        return Err(VaultError::Sync(format!(
            "Google token exchange failed ({})",
            summarize_google_error(status, &text)
        )));
    }

    let parsed: TokenResponse = serde_json::from_str(&text)
        .map_err(|e| VaultError::Sync(format!("Invalid token JSON from Google: {e}")))?;

    let expires_at = now_unix_secs().saturating_add(parsed.expires_in.max(60));
    Ok((
        Zeroizing::new(parsed.access_token.clone()),
        parsed
            .refresh_token
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.clone())),
        expires_at,
    ))
}

/// Ensures `cfg` holds a fresh access token, refreshing via `refresh_token` if needed.
/// Returns `(access_token, config_was_updated)`.
pub async fn ensure_valid_access_token(
    client: &Client,
    cfg: &mut GDriveConfig,
) -> Result<(Zeroizing<String>, bool), VaultError> {
    let now = now_unix_secs();
    if let Some(ref token) = cfg.access_token {
        if !token.is_empty() && cfg.token_expires_at > now + 60 {
            return Ok((Zeroizing::new(token.clone()), false));
        }
    }

    let refresh_token = cfg
        .refresh_token
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VaultError::Sync("Google Drive is not connected. Please sign in again.".into())
        })?;

    if cfg.client_id.trim().is_empty() {
        return Err(VaultError::Sync(
            "Google OAuth Client ID is missing in sync settings.".into(),
        ));
    }

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.as_str()),
        ("client_id", cfg.client_id.as_str()),
    ];
    if let Some(secret) = cfg.client_secret.as_deref().filter(|s| !s.is_empty()) {
        form.push(("client_secret", secret));
    }

    let resp = client
        .post(GOOGLE_TOKEN_ENDPOINT)
        .form(&form)
        .send()
        .await
        .map_err(|e| format_reqwest_error("Network error refreshing Google token", &e))?;

    let status = resp.status();
    let text = Zeroizing::new(
        resp.text()
            .await
            .map_err(|e| VaultError::Sync(format!("Failed to read token refresh response: {e}")))?,
    );

    if !status.is_success() {
        return Err(VaultError::Sync(format!(
            "Google session expired; please reconnect ({})",
            summarize_google_error(status, &text)
        )));
    }

    let parsed: TokenResponse = serde_json::from_str(&text)
        .map_err(|e| VaultError::Sync(format!("Invalid refresh token JSON: {e}")))?;

    let access_token = Zeroizing::new(parsed.access_token.clone());
    cfg.access_token = Some((*access_token).clone());
    if let Some(ref new_refresh) = parsed.refresh_token {
        if !new_refresh.is_empty() {
            cfg.refresh_token = Some(new_refresh.clone());
        }
    }
    cfg.token_expires_at = now_unix_secs().saturating_add(parsed.expires_in.max(60));

    Ok((access_token, true))
}

/// Best-effort fetch of the signed-in Google account email for display in Settings.
pub async fn fetch_user_email(client: &Client, access_token: &str) -> Option<String> {
    let url = format!("{GOOGLE_DRIVE_API_BASE}/about?fields=user(emailAddress)");
    let resp = client.get(&url).bearer_auth(access_token).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let parsed: AboutResponse = resp.json().await.ok()?;
    parsed.user.and_then(|u| u.email_address)
}

/// Ensures the `VaultKey` folder exists in the user's Google Drive (`drive.file` scope).
pub async fn ensure_vaultkey_folder(
    client: &Client,
    access_token: &str,
    cached_folder_id: Option<&str>,
) -> Result<String, VaultError> {
    if let Some(fid) = cached_folder_id.filter(|id| validate_drive_id(id).is_ok()) {
        let check_url = format!("{GOOGLE_DRIVE_API_BASE}/files/{fid}?fields=id,trashed");
        if let Ok(resp) = client.get(&check_url).bearer_auth(access_token).send().await {
            if resp.status().is_success() {
                if let Ok(meta) = resp.json::<FolderMetaResponse>().await {
                    if !meta.trashed && !meta.id.is_empty() {
                        return Ok(meta.id);
                    }
                }
            }
        }
    }

    let query = format!(
        "mimeType='application/vnd.google-apps.folder' and name='{VAULTKEY_DRIVE_FOLDER_NAME}' and trashed=false"
    );
    let mut search_url = Url::parse(&format!("{GOOGLE_DRIVE_API_BASE}/files"))
        .map_err(|e| VaultError::Sync(format!("URL error: {e}")))?;
    search_url
        .query_pairs_mut()
        .append_pair("q", &query)
        .append_pair("spaces", "drive")
        .append_pair("fields", "files(id,name)")
        .append_pair("pageSize", "5");

    let resp = client
        .get(search_url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| format_reqwest_error("Failed to query Google Drive folder", &e))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| VaultError::Sync(format!("Failed to read folder search response: {e}")))?;

    if !status.is_success() {
        return Err(VaultError::Sync(format!(
            "Google Drive folder lookup failed ({})",
            summarize_google_error(status, &text)
        )));
    }

    let list: FileListResponse = serde_json::from_str(&text)
        .map_err(|e| VaultError::Sync(format!("Invalid Drive folder search JSON: {e}")))?;

    if let Some(existing) = list.files.into_iter().next() {
        validate_drive_id(&existing.id)?;
        return Ok(existing.id);
    }

    // Create the VaultKey folder
    let create_body = serde_json::json!({
        "name": VAULTKEY_DRIVE_FOLDER_NAME,
        "mimeType": "application/vnd.google-apps.folder"
    });

    let create_resp = client
        .post(format!("{GOOGLE_DRIVE_API_BASE}/files?fields=id"))
        .bearer_auth(access_token)
        .json(&create_body)
        .send()
        .await
        .map_err(|e| format_reqwest_error("Failed to create VaultKey Drive folder", &e))?;

    let c_status = create_resp.status();
    let c_text = create_resp
        .text()
        .await
        .map_err(|e| VaultError::Sync(format!("Failed to read folder create response: {e}")))?;

    if !c_status.is_success() {
        return Err(VaultError::Sync(format!(
            "Failed to create VaultKey folder ({})",
            summarize_google_error(c_status, &c_text)
        )));
    }

    let created: FolderMetaResponse = serde_json::from_str(&c_text)
        .map_err(|e| VaultError::Sync(format!("Invalid created folder JSON: {e}")))?;
    validate_drive_id(&created.id)?;
    Ok(created.id)
}

pub async fn find_remote_vault(
    client: &Client,
    access_token: &str,
    folder_id: &str,
    remote_filename: &str,
) -> Result<Option<RemoteFileMeta>, VaultError> {
    validate_drive_id(folder_id)?;
    let safe_name = validate_remote_filename(remote_filename)?;
    let query = format!("'{folder_id}' in parents and name='{safe_name}' and trashed=false");

    let mut search_url = Url::parse(&format!("{GOOGLE_DRIVE_API_BASE}/files"))
        .map_err(|e| VaultError::Sync(format!("URL error: {e}")))?;
    search_url
        .query_pairs_mut()
        .append_pair("q", &query)
        .append_pair("spaces", "drive")
        .append_pair(
            "fields",
            "files(id,name,md5Checksum,version,modifiedTime,size)",
        )
        .append_pair("orderBy", "modifiedTime desc")
        .append_pair("pageSize", "5");

    let resp = client
        .get(search_url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| format_reqwest_error("Failed to search remote vault file", &e))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| VaultError::Sync(format!("Failed to read remote vault list: {e}")))?;

    if !status.is_success() {
        return Err(VaultError::Sync(format!(
            "Google Drive file lookup failed ({})",
            summarize_google_error(status, &text)
        )));
    }

    let list: FileListResponse = serde_json::from_str(&text)
        .map_err(|e| VaultError::Sync(format!("Invalid Drive file list JSON: {e}")))?;

    if let Some(meta) = list.files.into_iter().next() {
        validate_drive_id(&meta.id)?;
        Ok(Some(meta))
    } else {
        Ok(None)
    }
}

/// Downloads a `.pmvault` file from Google Drive while enforcing `MAX_VAULT_FILE_BYTES`.
pub async fn download_remote_vault(
    client: &Client,
    access_token: &str,
    file_id: &str,
) -> Result<Vec<u8>, VaultError> {
    validate_drive_id(file_id)?;
    let url = format!("{GOOGLE_DRIVE_API_BASE}/files/{file_id}?alt=media");
    let mut resp = client
        .get(&url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| format_reqwest_error("Failed to download remote vault", &e))?;

    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(VaultError::Sync(format!(
            "Google Drive download failed ({})",
            summarize_google_error(status, &text)
        )));
    }

    if let Some(len) = resp.content_length() {
        if len > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::CorruptedVault(
                "Remote vault file exceeds maximum allowed size (50 MiB)".into(),
            ));
        }
    }

    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| VaultError::Sync(format!("Error streaming remote vault: {e}")))?
    {
        if (out.len() as u64).saturating_add(chunk.len() as u64) > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::CorruptedVault(
                "Remote vault file exceeds maximum allowed size (50 MiB)".into(),
            ));
        }
        out.extend_from_slice(&chunk);
    }

    if out.is_empty() {
        return Err(VaultError::CorruptedVault(
            "Remote vault file on Google Drive is empty".into(),
        ));
    }

    Ok(out)
}

/// Uploads encrypted `.pmvault` bytes to Google Drive (updates existing file or creates new).
pub async fn upload_remote_vault(
    client: &Client,
    access_token: &str,
    folder_id: &str,
    existing_file_id: Option<&str>,
    remote_filename: &str,
    bytes: &[u8],
) -> Result<RemoteFileMeta, VaultError> {
    validate_drive_id(folder_id)?;
    let safe_name = validate_remote_filename(remote_filename)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::InvalidInput(
            "Vault file size is outside allowed bounds".into(),
        ));
    }

    let resp = if let Some(fid) = existing_file_id {
        validate_drive_id(fid)?;
        let url = format!(
            "{GOOGLE_DRIVE_UPLOAD_BASE}/files/{fid}?uploadType=media&fields=id,name,md5Checksum,version,modifiedTime,size"
        );
        client
            .patch(&url)
            .bearer_auth(access_token)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| format_reqwest_error("Failed to upload vault update", &e))?
    } else {
        let boundary = format!("vaultkey_{}", Uuid::new_v4().simple());
        let metadata = serde_json::json!({
            "name": safe_name,
            "parents": [folder_id],
        })
        .to_string();

        let mut body = Vec::with_capacity(metadata.len() + bytes.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n\
                --{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let url = format!(
            "{GOOGLE_DRIVE_UPLOAD_BASE}/files?uploadType=multipart&fields=id,name,md5Checksum,version,modifiedTime,size"
        );
        client
            .post(&url)
            .bearer_auth(access_token)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/related; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
            .map_err(|e| format_reqwest_error("Failed to upload new vault", &e))?
    };

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| VaultError::Sync(format!("Failed to read Drive upload response: {e}")))?;

    if !status.is_success() {
        return Err(VaultError::Sync(format!(
            "Google Drive upload failed ({})",
            summarize_google_error(status, &text)
        )));
    }

    let meta: RemoteFileMeta = serde_json::from_str(&text)
        .map_err(|e| VaultError::Sync(format!("Invalid Drive upload metadata JSON: {e}")))?;
    validate_drive_id(&meta.id)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_filename_validation_blocks_injection_and_traversal() {
        assert_eq!(
            validate_remote_filename("personal.pmvault").unwrap(),
            "personal.pmvault"
        );
        assert_eq!(
            validate_remote_filename("work_2026").unwrap(),
            "work_2026.pmvault"
        );
        assert_eq!(
            validate_remote_filename("  ").unwrap(),
            "personal.pmvault"
        );

        assert!(validate_remote_filename("../evil.pmvault").is_err());
        assert!(validate_remote_filename("a' or name='b").is_err());
        assert!(validate_remote_filename("dir/vault.pmvault").is_err());
        assert!(validate_remote_filename(".hidden.pmvault").is_err());
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_s256_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_challenge_s256(verifier), expected);

        let random_v = generate_pkce_verifier();
        assert_eq!(random_v.len(), 43);
    }

    #[test]
    fn gdrive_config_debug_redacts_secrets() {
        let mut cfg = GDriveConfig::default();
        cfg.client_id = "123.apps.googleusercontent.com".into();
        cfg.client_secret = Some("GOCSPX-TOP-SECRET-999".into());
        cfg.access_token = Some("ya29.ACCESS-SECRET-TOKEN".into());
        cfg.refresh_token = Some("1//REFRESH-SECRET-TOKEN".into());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("GOCSPX-TOP-SECRET-999"));
        assert!(!dbg.contains("ACCESS-SECRET-TOKEN"));
        assert!(!dbg.contains("REFRESH-SECRET-TOKEN"));
        assert!(dbg.contains("[REDACTED]"));

        let pending = PendingOAuthSession {
            code_verifier: "VERIFIER-SECRET-XYZ".into(),
            state: "STATE-SECRET-ABC".into(),
            redirect_uri: "http://127.0.0.1:12345/oauth2callback".into(),
            client_id: "123".into(),
            client_secret: Some("GOCSPX-PENDING-SECRET".into()),
            remote_filename: "personal.pmvault".into(),
            proxy_url: None,
            created_at: 100,
        };
        let p_dbg = format!("{pending:?}");
        assert!(!p_dbg.contains("VERIFIER-SECRET-XYZ"));
        assert!(!p_dbg.contains("STATE-SECRET-ABC"));
        assert!(!p_dbg.contains("GOCSPX-PENDING-SECRET"));
    }

    #[test]
    fn manual_callback_parser_validates_state() {
        let code = extract_code_from_manual_input(
            "http://127.0.0.1:54321/oauth2callback?state=goodstate&code=4/0AfJohX",
            "goodstate",
        )
        .unwrap();
        assert_eq!(&*code, "4/0AfJohX");

        // Mismatched state must be rejected
        assert!(extract_code_from_manual_input(
            "http://127.0.0.1:54321/oauth2callback?state=wrong&code=4/0AfJohX",
            "goodstate",
        )
        .is_err());

        // Missing state on a pasted callback URL must ALSO be rejected (CSRF protection)
        assert!(extract_code_from_manual_input(
            "http://127.0.0.1:54321/oauth2callback?code=4/0AfJohX",
            "goodstate",
        )
        .is_err());

        assert_eq!(
            &*extract_code_from_manual_input("4/0DirectCode", "goodstate").unwrap(),
            "4/0DirectCode"
        );
    }

    #[test]
    fn gdrive_sync_binding_and_https_client_hardening() {
        let mut cfg = GDriveConfig::default();
        cfg.synced_vault_id = Some("vault-uuid-1".into());
        cfg.remote_file_id = Some("file-123".into());
        cfg.last_synced_md5 = Some("abc".into());
        assert_eq!(cfg.to_status().synced_vault_id.as_deref(), Some("vault-uuid-1"));

        cfg.clear_sync_binding();
        assert!(cfg.synced_vault_id.is_none());
        assert!(cfg.remote_file_id.is_none());
        assert!(cfg.last_synced_md5.is_none());

        // HTTPS-only client initializes cleanly (direct & with custom proxy)
        assert!(build_http_client(None, None).is_ok());
        assert!(build_http_client(Some("http://127.0.0.1:10809"), None).is_ok());
        assert!(build_http_client(Some("socks5h://127.0.0.1:10808"), None).is_ok());
        assert!(validate_proxy_url("ftp://bad.proxy:21").is_err());

        // Android system proxy bridge file reader
        let dir = tempfile::TempDir::new().unwrap();
        assert_eq!(read_android_system_proxy_url(dir.path()), None);
        fs::write(
            dir.path().join(ANDROID_SYSTEM_PROXY_FILENAME),
            "http://127.0.0.1:10809\n",
        )
        .unwrap();
        assert_eq!(
            read_android_system_proxy_url(dir.path()).as_deref(),
            Some("http://127.0.0.1:10809")
        );
        fs::write(dir.path().join(ANDROID_SYSTEM_PROXY_FILENAME), "").unwrap();
        assert_eq!(read_android_system_proxy_url(dir.path()), None);
    }

    #[test]
    fn pending_oauth_persists_across_restarts_and_expires_after_ttl() {
        let dir = tempfile::TempDir::new().unwrap();
        let fresh = PendingOAuthSession {
            code_verifier: "verifier-123".into(),
            state: "state-xyz".into(),
            redirect_uri: "http://127.0.0.1:45678/oauth2callback".into(),
            client_id: "cid".into(),
            client_secret: Some("csec".into()),
            remote_filename: "personal.pmvault".into(),
            proxy_url: Some("http://127.0.0.1:10809".into()),
            created_at: now_unix_secs(),
        };
        save_pending_oauth(dir.path(), &fresh).unwrap();
        let loaded = load_pending_oauth(dir.path()).expect("fresh session must reload from disk");
        assert_eq!(loaded.state, "state-xyz");
        assert_eq!(loaded.code_verifier, "verifier-123");

        delete_pending_oauth(dir.path());
        assert!(load_pending_oauth(dir.path()).is_none());

        // Expired session must be rejected and auto-deleted
        let mut expired = fresh.clone();
        expired.created_at = now_unix_secs() - PENDING_OAUTH_TTL_SECS - 10;
        save_pending_oauth(dir.path(), &expired).unwrap();
        assert!(load_pending_oauth(dir.path()).is_none());
        assert!(!pending_oauth_path(dir.path()).exists());
    }

    #[test]
    fn windows_proxy_server_parser_handles_clash_v2ray_and_socks() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7897").as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:10809;https=127.0.0.1:10810").as_deref(),
            Some("http://127.0.0.1:10810")
        );
        assert_eq!(
            parse_windows_proxy_server("socks=127.0.0.1:10808").as_deref(),
            Some("socks5h://127.0.0.1:10808")
        );
        assert_eq!(parse_windows_proxy_server("   "), None);
    }

    #[test]
    fn proxy_url_credentials_are_redacted_in_status_and_error_chains() {
        let mut cfg = GDriveConfig::default();
        cfg.proxy_url = Some("http://alice:TopSecretPass99@127.0.0.1:8080".into());

        let status = cfg.to_status();
        assert!(!status.proxy_url.contains("TopSecretPass99"));
        assert_eq!(status.proxy_url, "http://alice:***@127.0.0.1:8080");

        // Resubmitting the unchanged redacted string preserves the real stored credentials
        let preserved = resolve_proxy_url_update(&status.proxy_url, cfg.proxy_url.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(preserved, "http://alice:TopSecretPass99@127.0.0.1:8080");

        // Plain proxy without credentials passes through unchanged
        assert_eq!(
            redact_proxy_url_credentials("socks5h://127.0.0.1:10808"),
            "socks5h://127.0.0.1:10808"
        );

        // Error text sanitizer strips embedded proxy credentials
        let err_msg = "error connecting via proxy (http://alice:TopSecretPass99@127.0.0.1:8080): connection refused";
        let sanitized = sanitize_url_secrets_in_text(err_msg);
        assert!(!sanitized.contains("TopSecretPass99"));
        assert!(!sanitized.contains("alice:"));
        assert!(sanitized.contains("http://[REDACTED]@127.0.0.1:8080"));
    }

    #[test]
    fn cleanup_expired_pending_oauth_removes_stale_and_preserves_fresh() {
        let dir = tempfile::TempDir::new().unwrap();
        let fresh = PendingOAuthSession {
            code_verifier: "v".into(),
            state: "s".into(),
            redirect_uri: "http://127.0.0.1:12345/oauth2callback".into(),
            client_id: "cid".into(),
            client_secret: None,
            remote_filename: "personal.pmvault".into(),
            proxy_url: None,
            created_at: now_unix_secs(),
        };
        save_pending_oauth(dir.path(), &fresh).unwrap();
        cleanup_expired_pending_oauth(dir.path());
        assert!(pending_oauth_path(dir.path()).exists());

        let mut expired = fresh.clone();
        expired.created_at = now_unix_secs() - PENDING_OAUTH_TTL_SECS - 30;
        save_pending_oauth(dir.path(), &expired).unwrap();
        cleanup_expired_pending_oauth(dir.path());
        assert!(!pending_oauth_path(dir.path()).exists());

        // Corrupted file is also cleaned up
        fs::write(pending_oauth_path(dir.path()), b"corrupt-json").unwrap();
        cleanup_expired_pending_oauth(dir.path());
        assert!(!pending_oauth_path(dir.path()).exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_dpapi_encrypts_sync_config_and_migrates_legacy_plaintext() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut cfg = GDriveConfig::default();
        cfg.client_id = "test-client.apps.googleusercontent.com".into();
        cfg.client_secret = Some("GOCSPX-DPAPI-SECRET-XYZ".into());
        cfg.refresh_token = Some("1//DPAPI-REFRESH-TOKEN-999".into());

        save_gdrive_config(dir.path(), &cfg).unwrap();
        let raw = fs::read(config_path(dir.path())).unwrap();
        assert!(raw.starts_with(win_dpapi::DPAPI_MAGIC));
        let raw_lossy = String::from_utf8_lossy(&raw);
        assert!(!raw_lossy.contains("GOCSPX-DPAPI-SECRET-XYZ"));
        assert!(!raw_lossy.contains("DPAPI-REFRESH-TOKEN-999"));

        // Wrong entropy domain must fail closed
        assert!(win_dpapi::unprotect(&raw, DPAPI_ENTROPY_PENDING_OAUTH).is_err());

        // Round-trip decrypts faithfully
        let loaded = load_gdrive_config(dir.path());
        assert_eq!(loaded.client_secret.as_deref(), Some("GOCSPX-DPAPI-SECRET-XYZ"));
        assert_eq!(loaded.refresh_token.as_deref(), Some("1//DPAPI-REFRESH-TOKEN-999"));

        // Legacy plaintext JSON auto-migrates to DPAPI on first load
        let legacy_json = serde_json::to_vec_pretty(&cfg).unwrap();
        fs::write(config_path(dir.path()), &legacy_json).unwrap();
        let migrated = load_gdrive_config(dir.path());
        assert_eq!(migrated.refresh_token.as_deref(), Some("1//DPAPI-REFRESH-TOKEN-999"));
        let upgraded_raw = fs::read(config_path(dir.path())).unwrap();
        assert!(upgraded_raw.starts_with(win_dpapi::DPAPI_MAGIC));
    }
}
