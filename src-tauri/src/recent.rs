use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::VaultError;
use crate::vault::{atomic_write_file, now_unix_secs};

const RECENT_FILE_NAME: &str = "recent_vaults.json";
const MAX_RECENT_VAULTS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentVault {
    pub path: String,
    pub name: String,
    pub last_opened: i64,
    #[serde(default)]
    pub exists: bool,
}

fn recent_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RECENT_FILE_NAME)
}

fn paths_equal(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

pub fn load_recent_vaults(data_dir: &Path) -> Vec<RecentVault> {
    let path = recent_file_path(data_dir);
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut items: Vec<RecentVault> = serde_json::from_slice(&bytes).unwrap_or_default();
    for item in &mut items {
        item.exists = Path::new(&item.path).exists();
    }
    items
}

pub fn record_recent_vault(data_dir: &Path, vault_path: &Path) -> Result<(), VaultError> {
    let mut items = load_recent_vaults(data_dir);
    let path_str = vault_path.to_string_lossy().into_owned();
    let name = vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.pmvault")
        .to_string();

    items.retain(|i| !paths_equal(&i.path, &path_str));
    items.insert(
        0,
        RecentVault {
            path: path_str,
            name,
            last_opened: now_unix_secs(),
            exists: true,
        },
    );
    items.truncate(MAX_RECENT_VAULTS);

    let bytes = serde_json::to_vec_pretty(&items)
        .map_err(|e| VaultError::Crypto(format!("Serialize recent vaults failed: {e}")))?;
    atomic_write_file(&recent_file_path(data_dir), &bytes)
}

pub fn remove_recent_vault(data_dir: &Path, vault_path: &str) -> Result<Vec<RecentVault>, VaultError> {
    let mut items = load_recent_vaults(data_dir);
    items.retain(|i| !paths_equal(&i.path, vault_path));
    let bytes = serde_json::to_vec_pretty(&items)
        .map_err(|e| VaultError::Crypto(format!("Serialize recent vaults failed: {e}")))?;
    atomic_write_file(&recent_file_path(data_dir), &bytes)?;
    Ok(items)
}
