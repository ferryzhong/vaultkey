use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::VaultError;
use crate::vault::atomic_write_file;

const PREFS_FILE_NAME: &str = "preferences.json";
pub const DEFAULT_GLOBAL_SHORTCUT: &str = "CommandOrControl+Shift+Space";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppPreferences {
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub lock_on_minimize_to_tray: bool,
    #[serde(default)]
    pub content_protected: bool,
    #[serde(default = "default_shortcut")]
    pub global_shortcut: String,
}

fn default_true() -> bool {
    true
}

fn default_shortcut() -> String {
    DEFAULT_GLOBAL_SHORTCUT.to_string()
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            minimize_to_tray: true,
            lock_on_minimize_to_tray: true,
            content_protected: false,
            global_shortcut: default_shortcut(),
        }
    }
}

fn prefs_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PREFS_FILE_NAME)
}

pub fn load_preferences(data_dir: &Path) -> AppPreferences {
    let Ok(bytes) = fs::read(prefs_path(data_dir)) else {
        return AppPreferences::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_preferences(data_dir: &Path, prefs: &AppPreferences) -> Result<(), VaultError> {
    let bytes = serde_json::to_vec_pretty(prefs)
        .map_err(|e| VaultError::Crypto(format!("Serialize preferences failed: {e}")))?;
    atomic_write_file(&prefs_path(data_dir), &bytes)
}
