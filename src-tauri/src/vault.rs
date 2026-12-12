use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{
    create_envelope, decrypt_payload_with_dek, prepare_key_rotation, reseal_payload, sha256_hex,
    unlock_envelope, validate_vault_id, verify_master_password, KdfConfig, PreparedKeyRotation,
    SecretKey, VaultEnvelope,
};
use crate::error::VaultError;

pub const PAYLOAD_SCHEMA_VERSION: u32 = 1;
pub const MAX_ROLLING_BACKUPS: usize = 5;
pub const MAX_TOMBSTONES: usize = 2_000;
/// Safety cap against memory exhaustion when opening untrusted/corrupted files (50 MiB).
pub const MAX_VAULT_FILE_BYTES: u64 = 50 * 1024 * 1024;

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    Login,
    Note,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret: String,
    #[serde(default = "default_totp_digits")]
    pub digits: u32,
    #[serde(default = "default_totp_period")]
    pub period: u64,
    #[serde(default = "default_totp_algorithm")]
    pub algorithm: String,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

fn default_totp_digits() -> u32 {
    6
}
fn default_totp_period() -> u64 {
    30
}
fn default_totp_algorithm() -> String {
    "SHA1".to_string()
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LoginData {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub totp: Option<TotpConfig>,
}

impl fmt::Debug for LoginData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginData")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("urls_count", &self.urls.len())
            .field("has_totp", &self.totp.is_some())
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub label: String,
    pub value: String,
    #[serde(default)]
    pub concealed: bool,
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("label", &self.label)
            .field("value", &"[REDACTED]")
            .field("concealed", &self.concealed)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultItem {
    pub id: String,
    #[zeroize(skip)]
    pub item_type: ItemType,
    pub title: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default)]
    pub login: Option<LoginData>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("item_type", &self.item_type)
            .field("title", &self.title)
            .field("category", &self.category)
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("notes", &"[REDACTED]")
            .field("custom_fields_count", &self.custom_fields.len())
            .field("has_login", &self.login.is_some())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Metadata-only projection sent to the list view (never includes raw passwords).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: String,
    pub item_type: ItemType,
    pub title: String,
    pub username: Option<String>,
    pub primary_url: Option<String>,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub updated_at: i64,
}

impl From<&VaultItem> for ItemSummary {
    fn from(item: &VaultItem) -> Self {
        let (username, primary_url, has_totp) = match &item.login {
            Some(login) => (
                Some(login.username.clone()),
                login.urls.first().cloned(),
                login.totp.is_some(),
            ),
            None => (None, None, false),
        };
        Self {
            id: item.id.clone(),
            item_type: item.item_type.clone(),
            title: item.title.clone(),
            username,
            primary_url,
            category: item.category.clone(),
            tags: item.tags.clone(),
            favorite: item.favorite,
            has_totp,
            updated_at: item.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultSettings {
    #[serde(default = "default_auto_lock_seconds")]
    pub auto_lock_seconds: u64,
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u64,
}

fn default_auto_lock_seconds() -> u64 {
    300
}

fn default_clipboard_clear_seconds() -> u64 {
    30
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_seconds: default_auto_lock_seconds(),
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DeletedItem {
    pub id: String,
    pub deleted_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergeSummary {
    pub added_from_remote: usize,
    pub updated_from_remote: usize,
    pub deleted_from_remote: usize,
    pub kept_local: usize,
    pub total_items: usize,
    pub changed_local: bool,
    pub needs_upload: bool,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    pub schema_version: u32,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    #[zeroize(skip)]
    pub settings: VaultSettings,
    #[serde(default)]
    pub items: Vec<VaultItem>,
    #[serde(default)]
    pub deleted_items: Vec<DeletedItem>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("schema_version", &self.schema_version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("settings", &self.settings)
            .field("item_count", &self.items.len())
            .field("deleted_count", &self.deleted_items.len())
            .finish()
    }
}

impl VaultPayload {
    pub fn new_empty() -> Self {
        let now = now_unix_secs();
        Self {
            schema_version: PAYLOAD_SCHEMA_VERSION,
            created_at: now,
            updated_at: now,
            settings: VaultSettings::default(),
            items: Vec::new(),
            deleted_items: Vec::new(),
        }
    }
}

/// Deterministic canonical item hash used as a strict total-order tie-breaker when
/// two devices edit the same item within the exact same Unix second.
fn item_tie_hash(item: &VaultItem) -> String {
    let bytes = Zeroizing::new(serde_json::to_vec(item).unwrap_or_default());
    sha256_hex(&bytes)
}

/// Deterministic item-level merge combining local and remote vault payloads using
/// per-item `id`, `updated_at` timestamps, and deletion tombstones (`deleted_items`).
pub fn merge_payloads(local: &VaultPayload, remote: &VaultPayload) -> (VaultPayload, MergeSummary) {
    let mut local_items: HashMap<&str, &VaultItem> = HashMap::with_capacity(local.items.len());
    for item in &local.items {
        local_items.insert(item.id.as_str(), item);
    }

    let mut remote_items: HashMap<&str, &VaultItem> = HashMap::with_capacity(remote.items.len());
    for item in &remote.items {
        remote_items.insert(item.id.as_str(), item);
    }

    // Merge tombstones, keeping the newest deletion timestamp per id.
    let mut tombstones: BTreeMap<String, i64> = BTreeMap::new();
    for d in local.deleted_items.iter().chain(remote.deleted_items.iter()) {
        tombstones
            .entry(d.id.clone())
            .and_modify(|ts| {
                if d.deleted_at > *ts {
                    *ts = d.deleted_at;
                }
            })
            .or_insert(d.deleted_at);
    }

    let mut all_ids: BTreeMap<String, ()> = BTreeMap::new();
    for id in local_items.keys().chain(remote_items.keys()) {
        all_ids.insert((*id).to_string(), ());
    }

    let mut merged_items: Vec<VaultItem> = Vec::with_capacity(all_ids.len());
    let mut active_tombstones: Vec<DeletedItem> = Vec::new();
    let mut added_from_remote = 0usize;
    let mut updated_from_remote = 0usize;
    let mut deleted_from_remote = 0usize;
    let mut kept_local = 0usize;
    let mut changed_local = false;
    let mut needs_upload = false;

    for id in all_ids.keys() {
        let l = local_items.get(id.as_str()).copied();
        let r = remote_items.get(id.as_str()).copied();
        let del_ts = tombstones.get(id).copied();

        match (l, r) {
            (Some(li), Some(ri)) => {
                // Determine winning item by updated_at (strictly commutative SHA-256 tie-break)
                let remote_wins = ri.updated_at > li.updated_at
                    || (ri.updated_at == li.updated_at
                        && ri != li
                        && item_tie_hash(ri) > item_tie_hash(li));
                let winner = if remote_wins { ri } else { li };

                if let Some(dt) = del_ts {
                    if dt >= winner.updated_at {
                        active_tombstones.push(DeletedItem {
                            id: id.clone(),
                            deleted_at: dt,
                        });
                        deleted_from_remote += 1;
                        changed_local = true;
                        needs_upload = true;
                        continue;
                    }
                }

                merged_items.push(winner.clone());
                if remote_wins {
                    updated_from_remote += 1;
                    changed_local = true;
                } else {
                    kept_local += 1;
                    if li != ri {
                        needs_upload = true;
                    }
                }
            }
            (Some(li), None) => {
                if let Some(dt) = del_ts {
                    if dt >= li.updated_at {
                        active_tombstones.push(DeletedItem {
                            id: id.clone(),
                            deleted_at: dt,
                        });
                        deleted_from_remote += 1;
                        changed_local = true;
                        continue;
                    }
                }
                merged_items.push(li.clone());
                kept_local += 1;
                needs_upload = true;
            }
            (None, Some(ri)) => {
                if let Some(dt) = del_ts {
                    if dt >= ri.updated_at {
                        active_tombstones.push(DeletedItem {
                            id: id.clone(),
                            deleted_at: dt,
                        });
                        needs_upload = true;
                        continue;
                    }
                }
                merged_items.push(ri.clone());
                added_from_remote += 1;
                changed_local = true;
            }
            (None, None) => {}
        }
    }

    // Preserve tombstones for items deleted on both sides (so a 3rd offline device learns of them)
    let remote_tombstones: HashMap<&str, i64> = remote
        .deleted_items
        .iter()
        .map(|d| (d.id.as_str(), d.deleted_at))
        .collect();
    let local_tombstones: HashMap<&str, i64> = local
        .deleted_items
        .iter()
        .map(|d| (d.id.as_str(), d.deleted_at))
        .collect();
    for (id, dt) in tombstones {
        if !all_ids.contains_key(&id) {
            if remote_tombstones.get(id.as_str()).copied().unwrap_or(-1) < dt {
                needs_upload = true;
            }
            if local_tombstones.get(id.as_str()).copied().unwrap_or(-1) < dt {
                changed_local = true;
            }
            active_tombstones.push(DeletedItem { id, deleted_at: dt });
        }
    }
    if active_tombstones.len() > MAX_TOMBSTONES {
        active_tombstones.sort_by_key(|d| std::cmp::Reverse(d.deleted_at));
        active_tombstones.truncate(MAX_TOMBSTONES);
    }

    let remote_settings_win = if remote.settings == local.settings {
        false
    } else if remote.updated_at != local.updated_at {
        remote.updated_at > local.updated_at
    } else {
        (
            remote.settings.auto_lock_seconds,
            remote.settings.clipboard_clear_seconds,
        ) > (
            local.settings.auto_lock_seconds,
            local.settings.clipboard_clear_seconds,
        )
    };
    let settings = if remote_settings_win {
        changed_local = true;
        remote.settings.clone()
    } else {
        if remote.settings != local.settings {
            needs_upload = true;
        }
        local.settings.clone()
    };

    let merged = VaultPayload {
        schema_version: local.schema_version.max(remote.schema_version),
        created_at: match (local.created_at, remote.created_at) {
            (0, r) => r,
            (l, 0) => l,
            (l, r) => l.min(r),
        },
        updated_at: if changed_local || needs_upload {
            local.updated_at.max(remote.updated_at).max(now_unix_secs())
        } else {
            local.updated_at.max(remote.updated_at)
        },
        settings,
        items: merged_items,
        deleted_items: active_tombstones,
    };

    let summary = MergeSummary {
        added_from_remote,
        updated_from_remote,
        deleted_from_remote,
        kept_local,
        total_items: merged.items.len(),
        changed_local,
        needs_upload,
    };
    (merged, summary)
}

/// In-memory unlocked vault session. Dropping this struct automatically zeroizes `dek`.
pub struct UnlockedVault {
    pub path: PathBuf,
    pub envelope: VaultEnvelope,
    dek: SecretKey,
    pub payload: VaultPayload,
    pub disk_sha256: String,
}

/// Reads a `.pmvault` file from disk while enforcing non-empty and `MAX_VAULT_FILE_BYTES` bounds.
pub fn read_bounded_vault_bytes(path: &Path) -> Result<Vec<u8>, VaultError> {
    let meta = fs::metadata(path)?;
    if meta.len() == 0 {
        return Err(VaultError::CorruptedVault("Vault file is empty".into()));
    }
    if meta.len() > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::CorruptedVault(
            "Vault file exceeds maximum allowed size (50 MiB)".into(),
        ));
    }
    Ok(fs::read(path)?)
}

/// Ensures `dir` exists and restricts its permissions to owner-only (`0700`) on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes bytes to `target_path` by creating a sibling `.tmp` file with
/// owner-only (`0600`) permissions on Unix (avoiding umask TOCTOU), syncing to disk,
/// and renaming over the destination.
pub fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = target_path.parent().ok_or_else(|| {
        VaultError::InvalidInput("Vault path must have a valid parent directory".into())
    })?;
    fs::create_dir_all(parent)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.pmvault");
    let tmp_path = parent.join(format!("{}.tmp.{}", file_name, Uuid::new_v4()));

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
    }

    let mut rename_err = None;
    let max_attempts = if cfg!(windows) { 6 } else { 1 };
    for attempt in 0..max_attempts {
        match fs::rename(&tmp_path, target_path) {
            Ok(()) => {
                rename_err = None;
                break;
            }
            Err(err) => {
                let retryable = cfg!(windows)
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WouldBlock
                    );
                rename_err = Some(err);
                if retryable && attempt + 1 < max_attempts {
                    std::thread::sleep(std::time::Duration::from_millis(15 * (attempt as u64 + 1)));
                    continue;
                }
                break;
            }
        }
    }

    if let Some(err) = rename_err {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    Ok(())
}

/// Stores up to `max_backups` rolling encrypted snapshots in `backup_dir/<vault_id>/`.
pub fn write_rolling_backup(
    backup_dir: &Path,
    vault_id: &str,
    existing_bytes: &[u8],
    max_backups: usize,
) -> Result<(), VaultError> {
    if max_backups == 0 {
        return Ok(());
    }
    validate_vault_id(vault_id)?;
    let vault_backup_dir = backup_dir.join(vault_id);
    if vault_backup_dir.parent() != Some(backup_dir) {
        return Err(VaultError::CorruptedVault(
            "Invalid backup directory derived from vault_id".into(),
        ));
    }
    ensure_private_dir(backup_dir)?;
    ensure_private_dir(&vault_backup_dir)?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let backup_file = vault_backup_dir.join(format!("{nanos}.pmvault.bak"));
    atomic_write_file(&backup_file, existing_bytes)?;

    let mut entries: Vec<(u128, PathBuf)> = fs::read_dir(&vault_backup_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("bak"))
        .map(|p| {
            let ts = p
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|s| s.strip_suffix(".pmvault.bak"))
                .and_then(|num| num.parse::<u128>().ok())
                .unwrap_or(0);
            (ts, p)
        })
        .collect();

    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    if entries.len() > max_backups {
        let to_remove = entries.len() - max_backups;
        for (_, old) in entries.into_iter().take(to_remove) {
            let _ = fs::remove_file(old);
        }
    }

    Ok(())
}

impl UnlockedVault {
    /// Creates a brand new `.pmvault` file on disk and returns the unlocked session.
    pub fn create(
        path: PathBuf,
        master_password: &[u8],
        kdf_config: KdfConfig,
        overwrite: bool,
    ) -> Result<Self, VaultError> {
        if path.exists() && !overwrite {
            return Err(VaultError::VaultAlreadyExists);
        }

        let vault_id = Uuid::new_v4().to_string();
        let payload = VaultPayload::new_empty();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| VaultError::Crypto(format!("Serialize payload failed: {e}")))?,
        );

        let (envelope, dek) = create_envelope(master_password, &vault_id, kdf_config, &plaintext)?;
        let file_bytes = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| VaultError::Crypto(format!("Serialize envelope failed: {e}")))?;

        atomic_write_file(&path, &file_bytes)?;
        let disk_sha256 = sha256_hex(&file_bytes);

        Ok(Self {
            path,
            envelope,
            dek,
            payload,
            disk_sha256,
        })
    }

    /// Opens and decrypts an existing `.pmvault` file from disk.
    pub fn open(path: PathBuf, master_password: &[u8]) -> Result<Self, VaultError> {
        let file_bytes = read_bounded_vault_bytes(&path)?;
        let disk_sha256 = sha256_hex(&file_bytes);

        let envelope: VaultEnvelope = serde_json::from_slice(&file_bytes).map_err(|e| {
            VaultError::CorruptedVault(format!("Invalid vault JSON structure: {e}"))
        })?;

        let (plaintext, dek) = unlock_envelope(master_password, &envelope)?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext).map_err(|e| {
            VaultError::CorruptedVault(format!("Invalid decrypted payload JSON: {e}"))
        })?;

        Ok(Self {
            path,
            envelope,
            dek,
            payload,
            disk_sha256,
        })
    }

    /// Persists the current vault state atomically, checking for external cloud-sync changes.
    pub fn save(&mut self, backup_dir: Option<&Path>, force: bool) -> Result<(), VaultError> {
        let existing_bytes = if self.path.exists() {
            Some(read_bounded_vault_bytes(&self.path)?)
        } else {
            None
        };

        if !force {
            if let Some(ref disk_bytes) = existing_bytes {
                let current_hash = sha256_hex(disk_bytes);
                if current_hash != self.disk_sha256 {
                    return Err(VaultError::ExternalModification);
                }
            }
        }

        if let (Some(dir), Some(ref disk_bytes)) = (backup_dir, &existing_bytes) {
            write_rolling_backup(dir, &self.envelope.vault_id, disk_bytes, MAX_ROLLING_BACKUPS)?;
        }

        self.payload.updated_at = now_unix_secs();
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.payload)
                .map_err(|e| VaultError::Crypto(format!("Serialize payload failed: {e}")))?,
        );

        let new_envelope = reseal_payload(&self.envelope, &self.dek, &plaintext)?;
        let file_bytes = serde_json::to_vec_pretty(&new_envelope)
            .map_err(|e| VaultError::Crypto(format!("Serialize envelope failed: {e}")))?;

        atomic_write_file(&self.path, &file_bytes)?;
        self.envelope = new_envelope;
        self.disk_sha256 = sha256_hex(&file_bytes);

        Ok(())
    }

    /// Applies a prepared key rotation (new KDF, new wrapped DEK, new DEK), re-encrypts
    /// the latest payload under the new DEK, and rolls back in-memory state if disk save fails.
    pub fn apply_key_rotation(
        &mut self,
        rotation: PreparedKeyRotation,
        backup_dir: Option<&Path>,
        force: bool,
    ) -> Result<(), VaultError> {
        let prev_envelope = self.envelope.clone();
        let prev_dek = self.dek.clone();

        self.envelope.kdf = rotation.kdf;
        self.envelope.wrapped_dek = rotation.wrapped_dek;
        self.dek = rotation.new_dek;

        if let Err(err) = self.save(backup_dir, force) {
            self.envelope = prev_envelope;
            self.dek = prev_dek;
            return Err(err);
        }
        Ok(())
    }

    /// Changes the master password by verifying the current password, generating a fresh DEK,
    /// wrapping it under the new KEK, and re-encrypting the vault payload atomically.
    pub fn change_master_password(
        &mut self,
        current_password: &[u8],
        new_password: &[u8],
        new_kdf: KdfConfig,
        backup_dir: Option<&Path>,
    ) -> Result<(), VaultError> {
        verify_master_password(current_password, &self.envelope)?;
        let rotation = prepare_key_rotation(&self.envelope, new_password, new_kdf)?;
        self.apply_key_rotation(rotation, backup_dir, false)
    }

    #[cfg(test)]
    pub fn dek_copy_for_test(&self) -> [u8; 32] {
        *self.dek
    }

    pub fn list_summaries(&self) -> Vec<ItemSummary> {
        self.payload.items.iter().map(ItemSummary::from).collect()
    }

    pub fn get_item(&self, id: &str) -> Result<&VaultItem, VaultError> {
        self.payload
            .items
            .iter()
            .find(|item| item.id == id)
            .ok_or_else(|| VaultError::ItemNotFound(id.to_string()))
    }

    pub fn upsert_item(&mut self, mut item: VaultItem) -> VaultItem {
        let now = now_unix_secs();
        if item.id.trim().is_empty() {
            item.id = Uuid::new_v4().to_string();
            item.created_at = now;
        }
        item.updated_at = now;
        self.payload.deleted_items.retain(|d| d.id != item.id);

        if let Some(existing) = self.payload.items.iter_mut().find(|i| i.id == item.id) {
            item.created_at = existing.created_at;
            *existing = item.clone();
        } else {
            if item.created_at == 0 {
                item.created_at = now;
            }
            self.payload.items.push(item.clone());
        }
        item
    }

    pub fn delete_item(&mut self, id: &str) -> Result<(), VaultError> {
        let before = self.payload.items.len();
        self.payload.items.retain(|i| i.id != id);
        if self.payload.items.len() == before {
            return Err(VaultError::ItemNotFound(id.to_string()));
        }
        let now = now_unix_secs();
        self.payload.deleted_items.retain(|d| d.id != id);
        self.payload.deleted_items.push(DeletedItem {
            id: id.to_string(),
            deleted_at: now,
        });
        if self.payload.deleted_items.len() > MAX_TOMBSTONES {
            self.payload
                .deleted_items
                .sort_by_key(|d| std::cmp::Reverse(d.deleted_at));
            self.payload.deleted_items.truncate(MAX_TOMBSTONES);
        }
        Ok(())
    }

    /// Attempts fast-path decryption of a remote envelope using this vault's current DEK.
    pub fn try_decrypt_remote_with_current_dek(
        &self,
        remote_envelope: &VaultEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        decrypt_payload_with_dek(remote_envelope, &self.dek)
    }

    /// Applies an already-decrypted remote vault payload to this unlocked session,
    /// persisting changes atomically and rolling back on save failure.
    pub fn apply_decrypted_remote(
        &mut self,
        remote_bytes: &[u8],
        remote_envelope: VaultEnvelope,
        remote_plaintext: &[u8],
        rotated_dek: Option<SecretKey>,
        backup_dir: Option<&Path>,
    ) -> Result<MergeSummary, VaultError> {
        let remote_payload: VaultPayload = serde_json::from_slice(remote_plaintext).map_err(|e| {
            VaultError::CorruptedVault(format!("Invalid remote decrypted payload: {e}"))
        })?;

        let (merged_payload, mut summary) = merge_payloads(&self.payload, &remote_payload);

        let prev_payload = self.payload.clone();
        let prev_envelope = self.envelope.clone();
        let prev_dek = self.dek.clone();
        let prev_sha256 = self.disk_sha256.clone();

        if let Some(new_dek) = rotated_dek {
            self.envelope = remote_envelope.clone();
            self.dek = new_dek;
            summary.changed_local = true;
        }

        if summary.changed_local && !summary.needs_upload {
            // Remote is a strict superset of local: adopt remote encrypted bytes directly
            // so local disk and Google Drive stay byte-identical without a redundant re-upload.
            if let (Some(dir), Ok(existing)) = (backup_dir, read_bounded_vault_bytes(&self.path)) {
                write_rolling_backup(dir, &prev_envelope.vault_id, &existing, MAX_ROLLING_BACKUPS)?;
            }
            if let Err(err) = atomic_write_file(&self.path, remote_bytes) {
                self.payload = prev_payload;
                self.envelope = prev_envelope;
                self.dek = prev_dek;
                self.disk_sha256 = prev_sha256;
                return Err(err);
            }
            self.envelope = remote_envelope;
            self.payload = remote_payload;
            self.disk_sha256 = sha256_hex(remote_bytes);
        } else if summary.changed_local {
            // True bidirectional merge: re-seal merged payload locally, then caller uploads it.
            self.payload = merged_payload;
            if let Err(err) = self.save(backup_dir, true) {
                self.payload = prev_payload;
                self.envelope = prev_envelope;
                self.dek = prev_dek;
                self.disk_sha256 = prev_sha256;
                return Err(err);
            }
        }

        Ok(summary)
    }

    /// Decrypts a remote `.pmvault` blob, merges items & tombstones with this session,
    /// and saves the merged encrypted vault to local disk atomically.
    pub fn merge_remote_bytes(
        &mut self,
        remote_bytes: &[u8],
        master_password: Option<&[u8]>,
        backup_dir: Option<&Path>,
    ) -> Result<MergeSummary, VaultError> {
        if remote_bytes.is_empty() || remote_bytes.len() as u64 > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::CorruptedVault(
                "Remote vault file size is invalid".into(),
            ));
        }

        let remote_envelope: VaultEnvelope = serde_json::from_slice(remote_bytes).map_err(|e| {
            VaultError::CorruptedVault(format!("Invalid remote vault JSON: {e}"))
        })?;

        let (remote_plaintext, rotated_dek) =
            match self.try_decrypt_remote_with_current_dek(&remote_envelope) {
                Ok(pt) => (pt, None),
                Err(_) => {
                    let Some(pw) = master_password else {
                        return Err(VaultError::SyncPasswordRequired);
                    };
                    let (pt, new_dek) = unlock_envelope(pw, &remote_envelope)?;
                    (pt, Some(new_dek))
                }
            };

        self.apply_decrypted_remote(
            remote_bytes,
            remote_envelope,
            &remote_plaintext,
            rotated_dek,
            backup_dir,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn fast_kdf() -> KdfConfig {
        KdfConfig {
            mem_cost_kib: 4_096,
            time_cost: 1,
            parallelism: 1,
        }
    }

    fn sample_login(title: &str) -> VaultItem {
        VaultItem {
            id: String::new(),
            item_type: ItemType::Login,
            title: title.to_string(),
            category: Some("Work".to_string()),
            tags: vec!["dev".to_string()],
            favorite: true,
            notes: "SSH key also configured".to_string(),
            custom_fields: vec![CustomField {
                label: "Recovery PIN".to_string(),
                value: "948271".to_string(),
                concealed: true,
            }],
            login: Some(LoginData {
                username: "ferry@example.com".to_string(),
                password: "Sup3r$tr0ngPassword!".to_string(),
                urls: vec!["https://github.com".to_string()],
                totp: Some(TotpConfig {
                    secret: "JBSWY3DPEHPK3PXP".to_string(),
                    digits: 6,
                    period: 30,
                    algorithm: "SHA1".to_string(),
                }),
            }),
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn create_crud_save_and_reopen_vault() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("personal.pmvault");
        let backup_dir = dir.path().join("backups");

        let mut vault =
            UnlockedVault::create(vault_path.clone(), b"my-master-key", fast_kdf(), false).unwrap();

        let saved_item = vault.upsert_item(sample_login("GitHub"));
        vault.save(Some(&backup_dir), false).unwrap();

        // Summaries must never contain passwords, only metadata
        let summaries = vault.list_summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].title, "GitHub");
        assert!(summaries[0].has_totp);

        // Reopen from disk and verify full fidelity
        let reopened = UnlockedVault::open(vault_path, b"my-master-key").unwrap();
        let loaded = reopened.get_item(&saved_item.id).unwrap();
        assert_eq!(loaded.title, "GitHub");
        assert_eq!(
            loaded.login.as_ref().unwrap().password,
            "Sup3r$tr0ngPassword!"
        );
    }

    #[test]
    fn detects_external_cloud_sync_modification() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("synced.pmvault");

        let mut device_a =
            UnlockedVault::create(vault_path.clone(), b"sync-pass", fast_kdf(), false).unwrap();
        let mut device_b = UnlockedVault::open(vault_path.clone(), b"sync-pass").unwrap();

        // Device B saves an update (simulating OneDrive sync from another OS)
        device_b.upsert_item(sample_login("From Mac"));
        device_b.save(None, false).unwrap();

        // Device A tries to save without force -> must be blocked to prevent data loss
        device_a.upsert_item(sample_login("From Windows"));
        let err = device_a.save(None, false).unwrap_err();
        assert!(matches!(err, VaultError::ExternalModification));

        // Explicit force save succeeds
        device_a.save(None, true).unwrap();
    }

    #[test]
    fn rolling_backups_respect_max_limit() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("backed_up.pmvault");
        let backup_dir = dir.path().join("backups");

        let mut vault =
            UnlockedVault::create(vault_path.clone(), b"backup-pass", fast_kdf(), false).unwrap();
        let vault_id = vault.envelope.vault_id.clone();

        for i in 0..8 {
            vault.upsert_item(sample_login(&format!("Entry {i}")));
            vault.save(Some(&backup_dir), false).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        let backup_files: Vec<_> = fs::read_dir(backup_dir.join(vault_id))
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(backup_files.len(), MAX_ROLLING_BACKUPS);
    }

    #[test]
    fn change_master_password_preserves_items_and_rejects_old() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("rotate.pmvault");

        let mut vault =
            UnlockedVault::create(vault_path.clone(), b"old-pass", fast_kdf(), false).unwrap();
        let item = vault.upsert_item(sample_login("Cloudflare"));
        vault.save(None, false).unwrap();

        // Wrong current password must fail
        assert!(matches!(
            vault.change_master_password(b"wrong-current", b"new-pass", fast_kdf(), None),
            Err(VaultError::WrongPassword)
        ));

        // Correct current password rotates cleanly
        vault
            .change_master_password(b"old-pass", b"new-pass", fast_kdf(), None)
            .unwrap();

        assert!(matches!(
            UnlockedVault::open(vault_path.clone(), b"old-pass"),
            Err(VaultError::WrongPassword)
        ));

        let reopened = UnlockedVault::open(vault_path, b"new-pass").unwrap();
        assert_eq!(reopened.get_item(&item.id).unwrap().title, "Cloudflare");
    }

    #[test]
    fn change_master_password_rotates_dek_and_rolls_back_on_save_failure() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("rollback.pmvault");

        let mut device_a =
            UnlockedVault::create(vault_path.clone(), b"old-pass-123", fast_kdf(), false).unwrap();
        let mut device_b = UnlockedVault::open(vault_path.clone(), b"old-pass-123").unwrap();

        let original_dek = device_a.dek_copy_for_test();
        let original_wrapped = device_a.envelope.wrapped_dek.clone();

        // Simulate external cloud-sync modification by device B
        device_b.upsert_item(sample_login("Synced Item"));
        device_b.save(None, false).unwrap();

        // Device A attempts master password change -> save must fail with ExternalModification
        let err = device_a
            .change_master_password(b"old-pass-123", b"new-pass-456", fast_kdf(), None)
            .unwrap_err();
        assert!(matches!(err, VaultError::ExternalModification));

        // Crucially: in-memory envelope and DEK must be rolled back to the old key!
        assert_eq!(device_a.dek_copy_for_test(), original_dek);
        assert_eq!(device_a.envelope.wrapped_dek, original_wrapped);
        assert!(verify_master_password(b"old-pass-123", &device_a.envelope).is_ok());

        // Subsequent force save must still use old-pass-123 (never silently locking with failed new password)
        device_a.upsert_item(sample_login("Local Item"));
        device_a.save(None, true).unwrap();
        assert!(UnlockedVault::open(vault_path.clone(), b"old-pass-123").is_ok());
        assert!(matches!(
            UnlockedVault::open(vault_path.clone(), b"new-pass-456"),
            Err(VaultError::WrongPassword)
        ));

        // Now perform a clean master password change and verify full DEK rotation
        device_a
            .change_master_password(b"old-pass-123", b"new-pass-456", fast_kdf(), None)
            .unwrap();
        assert_ne!(device_a.dek_copy_for_test(), original_dek);
        assert!(UnlockedVault::open(vault_path, b"new-pass-456").is_ok());
    }

    #[test]
    fn write_rolling_backup_rejects_traversal_vault_id() {
        let dir = TempDir::new().unwrap();
        let backup_root = dir.path().join("backups");
        let outside_dir = dir.path().join("outside");
        fs::create_dir_all(&outside_dir).unwrap();

        assert!(matches!(
            write_rolling_backup(&backup_root, "../outside", b"data", 5),
            Err(VaultError::CorruptedVault(_))
        ));
        assert!(matches!(
            write_rolling_backup(
                &backup_root,
                outside_dir.to_string_lossy().as_ref(),
                b"data",
                5
            ),
            Err(VaultError::CorruptedVault(_))
        ));

        // Verify nothing was written into outside_dir
        assert_eq!(fs::read_dir(&outside_dir).unwrap().count(), 0);
    }

    #[test]
    fn item_level_merge_combines_concurrent_edits_and_tombstones() {
        let mut local = VaultPayload::new_empty();
        let mut remote = VaultPayload::new_empty();

        // Shared item edited later on remote -> remote wins
        let mut shared_local = sample_login("GitHub Old");
        shared_local.id = "shared-1".into();
        shared_local.updated_at = 100;
        let mut shared_remote = sample_login("GitHub New");
        shared_remote.id = "shared-1".into();
        shared_remote.updated_at = 200;

        // Item only on local -> kept & triggers upload
        let mut pc_only = sample_login("PC Only");
        pc_only.id = "pc-only".into();
        pc_only.updated_at = 150;

        // Item only on remote -> pulled to local
        let mut phone_only = sample_login("Phone Only");
        phone_only.id = "phone-only".into();
        phone_only.updated_at = 160;

        // Item deleted on remote at t=250 (local last edited at t=120) -> deleted on local
        let mut deleted_item = sample_login("Old Account");
        deleted_item.id = "deleted-1".into();
        deleted_item.updated_at = 120;

        // Item deleted on remote at t=110, but resurrected/edited on local at t=300 -> local wins
        let mut revived_item = sample_login("Revived Account");
        revived_item.id = "revived-1".into();
        revived_item.updated_at = 300;

        local.items = vec![shared_local, pc_only, deleted_item, revived_item];
        remote.items = vec![shared_remote, phone_only];
        remote.deleted_items = vec![
            DeletedItem {
                id: "deleted-1".into(),
                deleted_at: 250,
            },
            DeletedItem {
                id: "revived-1".into(),
                deleted_at: 110,
            },
        ];

        let (merged_lr, summary_lr) = merge_payloads(&local, &remote);
        assert_eq!(summary_lr.added_from_remote, 1);
        assert_eq!(summary_lr.updated_from_remote, 1);
        assert_eq!(summary_lr.deleted_from_remote, 1);
        assert!(summary_lr.changed_local);
        assert!(summary_lr.needs_upload);
        assert_eq!(merged_lr.items.len(), 4);

        let by_id: HashMap<&str, &VaultItem> = merged_lr
            .items
            .iter()
            .map(|i| (i.id.as_str(), i))
            .collect();
        assert_eq!(by_id["shared-1"].title, "GitHub New");
        assert_eq!(by_id["pc-only"].title, "PC Only");
        assert_eq!(by_id["phone-only"].title, "Phone Only");
        assert_eq!(by_id["revived-1"].title, "Revived Account");
        assert!(!by_id.contains_key("deleted-1"));
        assert!(merged_lr
            .deleted_items
            .iter()
            .any(|d| d.id == "deleted-1" && d.deleted_at == 250));

        // Convergence: merging in reverse order produces the exact same item set
        let (merged_rl, _) = merge_payloads(&remote, &local);
        assert_eq!(merged_lr.items, merged_rl.items);
        assert_eq!(merged_lr.deleted_items, merged_rl.deleted_items);
    }

    #[test]
    fn merge_remote_bytes_fast_path_and_rotated_dek_recovery() {
        let dir = TempDir::new().unwrap();
        let pc_path = dir.path().join("pc.pmvault");
        let phone_path = dir.path().join("phone.pmvault");
        let backup_dir = dir.path().join("backups");

        // Initial shared vault on PC -> copied to Phone
        let mut pc =
            UnlockedVault::create(pc_path.clone(), b"initial-pass-123", fast_kdf(), false).unwrap();
        pc.upsert_item(sample_login("Shared Base"));
        pc.save(None, false).unwrap();
        fs::copy(&pc_path, &phone_path).unwrap();

        let mut phone = UnlockedVault::open(phone_path.clone(), b"initial-pass-123").unwrap();

        // Both devices edit concurrently offline
        pc.upsert_item(sample_login("Added on PC"));
        pc.save(None, false).unwrap();

        phone.upsert_item(sample_login("Added on Android"));
        phone.save(None, false).unwrap();

        // Android merges PC's remote bytes with NO master password (fast-path same DEK!)
        let pc_bytes = fs::read(&pc_path).unwrap();
        let summary = phone
            .merge_remote_bytes(&pc_bytes, None, Some(&backup_dir))
            .unwrap();
        assert_eq!(summary.added_from_remote, 1);
        assert!(summary.changed_local);
        assert!(summary.needs_upload);
        assert_eq!(phone.payload.items.len(), 3);

        // PC merges Android's merged bytes -> strict remote superset, adopts exact remote bytes!
        let phone_bytes = fs::read(&phone_path).unwrap();
        let pc_summary = pc
            .merge_remote_bytes(&phone_bytes, None, Some(&backup_dir))
            .unwrap();
        assert_eq!(pc_summary.added_from_remote, 1);
        assert!(pc_summary.changed_local);
        assert!(!pc_summary.needs_upload);
        assert_eq!(pc.disk_sha256, phone.disk_sha256);

        // Now PC rotates master password (brand new DEK) and adds another item
        pc.change_master_password(b"initial-pass-123", b"rotated-pass-456", fast_kdf(), None)
            .unwrap();
        pc.upsert_item(sample_login("After Password Rotation"));
        pc.save(None, false).unwrap();

        let rotated_bytes = fs::read(&pc_path).unwrap();
        // Without master password, Android must report SyncPasswordRequired
        assert!(matches!(
            phone.merge_remote_bytes(&rotated_bytes, None, Some(&backup_dir)),
            Err(VaultError::SyncPasswordRequired)
        ));

        // With the new master password, Android unlocks, merges, and adopts the rotated DEK
        let rot_summary = phone
            .merge_remote_bytes(&rotated_bytes, Some(b"rotated-pass-456"), Some(&backup_dir))
            .unwrap();
        assert!(rot_summary.changed_local);
        assert_eq!(phone.payload.items.len(), 4);
        assert!(UnlockedVault::open(phone_path, b"rotated-pass-456").is_ok());
    }

    #[test]
    fn item_level_merge_same_second_tie_break_is_strictly_commutative() {
        let mut a = VaultPayload::new_empty();
        let mut b = VaultPayload::new_empty();
        a.updated_at = 500;
        b.updated_at = 500;

        // Same item, same title, exact same updated_at second, but different passwords!
        let mut item_a = sample_login("Bank");
        item_a.id = "same-sec-1".into();
        item_a.updated_at = 500;
        item_a.login.as_mut().unwrap().password = "Password-From-PC-AAA".into();

        let mut item_b = sample_login("Bank");
        item_b.id = "same-sec-1".into();
        item_b.updated_at = 500;
        item_b.login.as_mut().unwrap().password = "Password-From-Android-ZZZ".into();

        // Item present on both sides with a same-second tombstone (dt == updated_at) -> deleted consistently
        let mut del_both_a = sample_login("Ephemeral");
        del_both_a.id = "same-sec-del".into();
        del_both_a.updated_at = 500;
        let del_both_b = del_both_a.clone();

        a.items = vec![item_a, del_both_a];
        b.items = vec![item_b, del_both_b];
        b.deleted_items = vec![DeletedItem {
            id: "same-sec-del".into(),
            deleted_at: 500,
        }];

        // Different settings at exact same payload updated_at
        a.settings = VaultSettings {
            auto_lock_seconds: 60,
            clipboard_clear_seconds: 15,
        };
        b.settings = VaultSettings {
            auto_lock_seconds: 900,
            clipboard_clear_seconds: 60,
        };

        let (ab, _) = merge_payloads(&a, &b);
        let (ba, _) = merge_payloads(&b, &a);

        // Must converge to the exact same item, tombstones, and settings in both directions
        assert_eq!(ab.items.len(), 1);
        assert_eq!(ab.items, ba.items);
        assert_eq!(ab.deleted_items, ba.deleted_items);
        assert_eq!(ab.settings, ba.settings);
    }

    #[test]
    fn atomic_write_and_private_dir_create_files_securely() {
        let dir = TempDir::new().unwrap();
        let priv_dir = dir.path().join("private_vaults");
        ensure_private_dir(&priv_dir).unwrap();
        assert!(priv_dir.is_dir());

        let target = priv_dir.join("secret.pmvault");
        atomic_write_file(&target, b"encrypted-payload").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"encrypted-payload");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }
}
