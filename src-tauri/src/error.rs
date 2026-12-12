use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Incorrect master password")]
    WrongPassword,

    #[error("Vault file is corrupted or has been tampered with: {0}")]
    CorruptedVault(String),

    #[error("Unsupported vault format or version: {0}")]
    UnsupportedFormat(String),

    #[error("Vault file was modified externally (e.g. via cloud sync). Reload or confirm overwrite.")]
    ExternalModification,

    #[error("Vault is currently locked")]
    NotUnlocked,

    #[error("Vault file already exists at the specified path")]
    VaultAlreadyExists,

    #[error("Item not found: {0}")]
    ItemNotFound(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Remote vault key changed (e.g. master password was updated on another device). Enter your master password to sync.")]
    SyncPasswordRequired,

    #[error("Cloud sync error: {0}")]
    Sync(String),

    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize)]
pub struct SerializedError {
    pub code: &'static str,
    pub message: String,
}

impl VaultError {
    pub fn code(&self) -> &'static str {
        match self {
            VaultError::WrongPassword => "WRONG_PASSWORD",
            VaultError::CorruptedVault(_) => "CORRUPTED_VAULT",
            VaultError::UnsupportedFormat(_) => "UNSUPPORTED_FORMAT",
            VaultError::ExternalModification => "EXTERNAL_MODIFICATION",
            VaultError::NotUnlocked => "NOT_UNLOCKED",
            VaultError::VaultAlreadyExists => "VAULT_ALREADY_EXISTS",
            VaultError::ItemNotFound(_) => "ITEM_NOT_FOUND",
            VaultError::InvalidInput(_) => "INVALID_INPUT",
            VaultError::SyncPasswordRequired => "SYNC_PASSWORD_REQUIRED",
            VaultError::Sync(_) => "SYNC_ERROR",
            VaultError::Crypto(_) => "CRYPTO_ERROR",
            VaultError::Io(_) => "IO_ERROR",
        }
    }
}

impl Serialize for VaultError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let payload = SerializedError {
            code: self.code(),
            message: self.to_string(),
        };
        payload.serialize(serializer)
    }
}
