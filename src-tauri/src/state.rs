use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;

use crate::clipboard::ClipboardGuard;
use crate::error::VaultError;
use crate::gdrive::PendingOAuthSession;
use crate::vault::{now_unix_secs, UnlockedVault, VaultSettings};

fn normalize_path_for_compare(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn paths_same(a: &Path, b: &Path) -> bool {
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    if cfg!(windows) {
        na.to_string_lossy()
            .eq_ignore_ascii_case(&nb.to_string_lossy())
    } else {
        na == nb
    }
}

/// RAII permit guaranteeing at most one Argon2id KDF operation executes at a time
/// (prevents concurrent 64 MiB OOM DoS and overlapping unlock/create races).
pub struct KdfPermit<'a> {
    flag: &'a AtomicBool,
}

impl Drop for KdfPermit<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// RAII permit guaranteeing at most one cloud sync executes at a time.
pub struct SyncPermit<'a> {
    flag: &'a AtomicBool,
}

impl Drop for SyncPermit<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// RAII permit guaranteeing at most one interactive OAuth loopback flow executes at a time.
pub struct OAuthPermit<'a> {
    flag: &'a AtomicBool,
}

impl Drop for OAuthPermit<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

pub struct AppState {
    pub session: Mutex<Option<UnlockedVault>>,
    pub session_epoch: AtomicU64,
    started_at: Instant,
    last_activity_mono_secs: AtomicU64,
    last_activity_wall_secs: AtomicI64,
    kdf_in_flight: AtomicBool,
    sync_in_flight: AtomicBool,
    oauth_in_flight: AtomicBool,
    pub clipboard: ClipboardGuard,
    pub minimize_to_tray: AtomicBool,
    pub lock_on_minimize_to_tray: AtomicBool,
    authorized_csv_path: Mutex<Option<PathBuf>>,
    pending_oauth: Mutex<Option<PendingOAuthSession>>,
}

#[derive(Debug, Serialize)]
pub struct VaultStatus {
    pub unlocked: bool,
    pub vault_path: Option<String>,
    pub item_count: usize,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
            session_epoch: AtomicU64::new(0),
            started_at: Instant::now(),
            last_activity_mono_secs: AtomicU64::new(0),
            last_activity_wall_secs: AtomicI64::new(now_unix_secs()),
            kdf_in_flight: AtomicBool::new(false),
            sync_in_flight: AtomicBool::new(false),
            oauth_in_flight: AtomicBool::new(false),
            clipboard: ClipboardGuard::new(),
            minimize_to_tray: AtomicBool::new(true),
            lock_on_minimize_to_tray: AtomicBool::new(true),
            authorized_csv_path: Mutex::new(None),
            pending_oauth: Mutex::new(None),
        }
    }

    /// Acquires exclusive permission to run a Google Drive sync operation.
    pub fn try_acquire_sync(&self) -> Result<SyncPermit<'_>, VaultError> {
        if self
            .sync_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(VaultError::Sync(
                "A Google Drive sync is already in progress".into(),
            ));
        }
        Ok(SyncPermit {
            flag: &self.sync_in_flight,
        })
    }

    /// Acquires exclusive permission to run an interactive OAuth loopback sign-in flow.
    pub fn try_acquire_oauth(&self) -> Result<OAuthPermit<'_>, VaultError> {
        if self
            .oauth_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(VaultError::Sync(
                "A Google sign-in flow is already waiting in the browser".into(),
            ));
        }
        Ok(OAuthPermit {
            flag: &self.oauth_in_flight,
        })
    }

    pub fn set_pending_oauth(&self, session: PendingOAuthSession) {
        if let Ok(mut guard) = self.pending_oauth.lock() {
            *guard = Some(session);
        }
    }

    pub fn get_pending_oauth(&self) -> Option<PendingOAuthSession> {
        self.pending_oauth.lock().ok().and_then(|g| g.clone())
    }

    pub fn clear_pending_oauth(&self) {
        if let Ok(mut guard) = self.pending_oauth.lock() {
            *guard = None;
        }
    }

    /// Acquires exclusive permission to run an Argon2id KDF operation.
    pub fn try_acquire_kdf(&self) -> Result<KdfPermit<'_>, VaultError> {
        if self
            .kdf_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(VaultError::InvalidInput(
                "Another cryptographic operation is already in progress; please wait".into(),
            ));
        }
        Ok(KdfPermit {
            flag: &self.kdf_in_flight,
        })
    }

    /// Registers a CSV file path selected via the native OS file picker.
    pub fn authorize_csv_path(&self, path: PathBuf) {
        if let Ok(mut guard) = self.authorized_csv_path.lock() {
            *guard = Some(normalize_path_for_compare(&path));
        }
    }

    /// Verifies that `requested` matches the path previously approved via the native CSV picker.
    pub fn verify_authorized_csv_path(&self, requested: &str) -> Result<PathBuf, VaultError> {
        let req = PathBuf::from(requested.trim());
        if req.as_os_str().is_empty() {
            return Err(VaultError::InvalidInput("CSV path is required".into()));
        }
        let guard = self
            .authorized_csv_path
            .lock()
            .map_err(|_| VaultError::Crypto("CSV path lock poisoned".into()))?;
        let Some(ref approved) = *guard else {
            return Err(VaultError::InvalidInput(
                "CSV file must be selected through the native file picker".into(),
            ));
        };
        if !paths_same(approved, &req) {
            return Err(VaultError::InvalidInput(
                "CSV path does not match the file selected via the native file picker".into(),
            ));
        }
        Ok(approved.clone())
    }

    pub fn clear_authorized_csv_path(&self) {
        if let Ok(mut guard) = self.authorized_csv_path.lock() {
            *guard = None;
        }
    }

    pub fn epoch(&self) -> u64 {
        self.session_epoch.load(Ordering::SeqCst)
    }

    pub fn bump_epoch(&self) -> u64 {
        self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Replaces the active session and advances `session_epoch` atomically under the session mutex.
    pub fn install_session(&self, vault: UnlockedVault) -> Result<u64, VaultError> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        *guard = Some(vault);
        Ok(self.bump_epoch())
    }

    /// Replaces the active session only if `session_epoch` still matches `expected_epoch`
    /// and a session is currently unlocked (prevents async reload/unlock races after lock).
    pub fn replace_session_if_epoch(
        &self,
        expected_epoch: u64,
        vault: UnlockedVault,
    ) -> Result<u64, VaultError> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| VaultError::Crypto("Session lock poisoned".into()))?;
        if self.epoch() != expected_epoch || guard.is_none() {
            return Err(VaultError::NotUnlocked);
        }
        *guard = Some(vault);
        Ok(self.bump_epoch())
    }

    pub fn touch(&self) {
        self.last_activity_mono_secs
            .store(self.started_at.elapsed().as_secs(), Ordering::Relaxed);
        self.last_activity_wall_secs
            .store(now_unix_secs(), Ordering::Relaxed);
    }

    /// Returns elapsed idle seconds using the max of monotonic clock and wall-clock delta:
    /// - Monotonic clock prevents bypassing auto-lock by rolling the system clock backwards.
    /// - Wall-clock delta ensures Android/OS deep sleep (where `CLOCK_MONOTONIC` pauses)
    ///   still counts toward the inactivity auto-lock timeout on resume.
    pub fn idle_secs(&self) -> u64 {
        let mono_idle = self
            .started_at
            .elapsed()
            .as_secs()
            .saturating_sub(self.last_activity_mono_secs.load(Ordering::Relaxed));
        let wall_idle = now_unix_secs()
            .saturating_sub(self.last_activity_wall_secs.load(Ordering::Relaxed))
            .max(0) as u64;
        mono_idle.max(wall_idle)
    }

    #[cfg(test)]
    pub fn backdate_wall_activity_for_test(&self, delta_secs: i64) {
        self.last_activity_wall_secs
            .store(now_unix_secs().saturating_sub(delta_secs), Ordering::Relaxed);
    }

    /// Drops the active `UnlockedVault`, automatically zeroizing the DEK in memory,
    /// clears any authorized CSV import path, and bumps `session_epoch`.
    pub fn lock(&self) {
        if let Ok(mut guard) = self.session.lock() {
            *guard = None;
            self.bump_epoch();
        }
        self.clear_authorized_csv_path();
    }

    pub fn current_settings(&self) -> Option<VaultSettings> {
        self.session
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|v| v.payload.settings.clone()))
    }

    pub fn clipboard_clear_seconds(&self) -> u64 {
        self.current_settings()
            .map(|s| s.clipboard_clear_seconds)
            .unwrap_or(30)
    }

    pub fn status(&self) -> VaultStatus {
        match self.session.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(vault) => VaultStatus {
                    unlocked: true,
                    vault_path: Some(vault.path.to_string_lossy().into_owned()),
                    item_count: vault.payload.items.len(),
                },
                None => VaultStatus {
                    unlocked: false,
                    vault_path: None,
                    item_count: 0,
                },
            },
            Err(_) => VaultStatus {
                unlocked: false,
                vault_path: None,
                item_count: 0,
            },
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_secs_accounts_for_wall_clock_sleep_and_resists_backwards_clock() {
        let state = AppState::new();
        state.touch();
        assert!(state.idle_secs() <= 1);

        // Simulate 10-minute Android/OS deep sleep where CLOCK_MONOTONIC paused
        state.backdate_wall_activity_for_test(600);
        assert!(state.idle_secs() >= 599);

        // Simulate wall clock jumped backwards 1 hour -> must not underflow
        state.touch();
        state.backdate_wall_activity_for_test(-3600);
        assert!(state.idle_secs() <= 1);
    }
}
