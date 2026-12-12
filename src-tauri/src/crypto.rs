use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::VaultError;

pub const VAULT_FORMAT: &str = "vaultkey";
pub const VAULT_VERSION: u32 = 1;
pub const KDF_ALGORITHM: &str = "argon2id";
pub const CIPHER_NAME: &str = "xchacha20poly1305";

pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;

/// Production RFC 9106 Argon2id defaults: 64 MiB memory, 3 iterations, 4 lanes.
pub const DEFAULT_MEM_COST_KIB: u32 = 65_536;
pub const DEFAULT_TIME_COST: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 4;

const MIN_MEM_COST_KIB: u32 = 1_024;
const MAX_MEM_COST_KIB: u32 = 1_048_576; // 1 GiB safety cap
const MIN_TIME_COST: u32 = 1;
const MAX_TIME_COST: u32 = 20;
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 16;

pub const MIN_MASTER_PASSWORD_CHARS: usize = 8;
pub const MAX_VAULT_ID_LEN: usize = 64;

pub type SecretKey = Zeroizing<[u8; KEY_LEN]>;

/// Validates a `vault_id` so it is safe both as an AAD token (no `|` delimiter)
/// and as a single path component under the local backup directory (no traversal).
pub fn validate_vault_id(vault_id: &str) -> Result<(), VaultError> {
    if vault_id.is_empty() || vault_id.len() > MAX_VAULT_ID_LEN {
        return Err(VaultError::CorruptedVault(
            "Invalid vault_id length".into(),
        ));
    }
    if !vault_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VaultError::CorruptedVault(
            "Invalid characters in vault_id".into(),
        ));
    }
    Ok(())
}

/// Validates minimum master password requirements consistently across create and change flows.
pub fn validate_master_password_policy(password: &str) -> Result<(), VaultError> {
    if password.trim().is_empty() {
        return Err(VaultError::InvalidInput(
            "Master password cannot be empty or whitespace only".into(),
        ));
    }
    if password.chars().count() < MIN_MASTER_PASSWORD_CHARS {
        return Err(VaultError::InvalidInput(format!(
            "Master password must be at least {MIN_MASTER_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// Result of preparing a master password change with full DEK rotation.
pub struct PreparedKeyRotation {
    pub kdf: KdfParams,
    pub wrapped_dek: EncryptedBlob,
    pub new_dek: SecretKey,
}

#[derive(Debug, Clone, Copy)]
pub struct KdfConfig {
    pub mem_cost_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl Default for KdfConfig {
    fn default() -> Self {
        Self {
            mem_cost_kib: DEFAULT_MEM_COST_KIB,
            time_cost: DEFAULT_TIME_COST,
            parallelism: DEFAULT_PARALLELISM,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub algorithm: String,
    pub salt_b64: String,
    pub mem_cost_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Portable, platform-independent `.pmvault` v1 envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub format: String,
    pub version: u32,
    pub vault_id: String,
    pub kdf: KdfParams,
    pub cipher: String,
    pub wrapped_dek: EncryptedBlob,
    pub payload: EncryptedBlob,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn random_secret_key() -> SecretKey {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(key.as_mut());
    key
}

fn validate_kdf_params(kdf: &KdfParams) -> Result<Vec<u8>, VaultError> {
    if kdf.algorithm != KDF_ALGORITHM {
        return Err(VaultError::UnsupportedFormat(format!(
            "Unsupported KDF algorithm: {}",
            kdf.algorithm
        )));
    }
    if !(MIN_MEM_COST_KIB..=MAX_MEM_COST_KIB).contains(&kdf.mem_cost_kib)
        || !(MIN_TIME_COST..=MAX_TIME_COST).contains(&kdf.time_cost)
        || !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&kdf.parallelism)
    {
        return Err(VaultError::CorruptedVault(
            "KDF parameters out of allowed bounds".into(),
        ));
    }
    let salt = B64
        .decode(&kdf.salt_b64)
        .map_err(|_| VaultError::CorruptedVault("Invalid Base64 salt".into()))?;
    if salt.len() < SALT_LEN {
        return Err(VaultError::CorruptedVault(
            "Salt shorter than minimum 16 bytes".into(),
        ));
    }
    Ok(salt)
}

pub fn validate_envelope_header(envelope: &VaultEnvelope) -> Result<(), VaultError> {
    if envelope.format != VAULT_FORMAT {
        return Err(VaultError::UnsupportedFormat(format!(
            "Unexpected vault format: {}",
            envelope.format
        )));
    }
    if envelope.version != VAULT_VERSION {
        return Err(VaultError::UnsupportedFormat(format!(
            "Unsupported vault version: {}",
            envelope.version
        )));
    }
    if envelope.cipher != CIPHER_NAME {
        return Err(VaultError::UnsupportedFormat(format!(
            "Unsupported cipher: {}",
            envelope.cipher
        )));
    }
    validate_vault_id(&envelope.vault_id)?;
    let _ = validate_kdf_params(&envelope.kdf)?;
    Ok(())
}

/// Parses and validates the public `.pmvault` envelope header without requiring the master password.
pub fn validate_envelope_bytes(bytes: &[u8]) -> Result<VaultEnvelope, VaultError> {
    let envelope: VaultEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::CorruptedVault(format!("Invalid .pmvault file format: {e}")))?;
    validate_envelope_header(&envelope)?;
    Ok(envelope)
}

/// Derives a 32-byte Key Encryption Key (KEK) from the master password and KDF parameters.
pub fn derive_kek(master_password: &[u8], kdf: &KdfParams) -> Result<SecretKey, VaultError> {
    let salt = validate_kdf_params(kdf)?;
    let params = Params::new(
        kdf.mem_cost_kib,
        kdf.time_cost,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::Crypto(format!("Invalid Argon2id params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(master_password, &salt, kek.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;

    Ok(kek)
}

/// Canonical domain-separated AAD binding the wrapped DEK to vault identity & KDF parameters.
fn build_dek_aad(format: &str, version: u32, vault_id: &str, cipher: &str, kdf: &KdfParams) -> Vec<u8> {
    format!(
        "dek|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        format,
        version,
        vault_id,
        cipher,
        kdf.algorithm,
        kdf.salt_b64,
        kdf.mem_cost_kib,
        kdf.time_cost,
        kdf.parallelism
    )
    .into_bytes()
}

/// Canonical domain-separated AAD binding the payload ciphertext to vault identity & format version.
fn build_payload_aad(format: &str, version: u32, vault_id: &str, cipher: &str) -> Vec<u8> {
    format!("payload|{}|{}|{}|{}", format, version, vault_id, cipher).into_bytes()
}

fn encrypt_aead(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedBlob, VaultError> {
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("AEAD encryption failed: {e}")))?;

    Ok(EncryptedBlob {
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

fn decrypt_aead(
    key: &SecretKey,
    blob: &EncryptedBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ()> {
    let nonce_bytes = B64.decode(&blob.nonce_b64).map_err(|_| ())?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(());
    }
    let ciphertext = B64.decode(&blob.ciphertext_b64).map_err(|_| ())?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| ())?;

    Ok(Zeroizing::new(plaintext))
}

/// Creates a brand new encrypted envelope with a fresh random DEK and Argon2id salt.
pub fn create_envelope(
    master_password: &[u8],
    vault_id: &str,
    kdf_config: KdfConfig,
    plaintext: &[u8],
) -> Result<(VaultEnvelope, SecretKey), VaultError> {
    if master_password.is_empty() {
        return Err(VaultError::InvalidInput(
            "Master password cannot be empty".into(),
        ));
    }
    validate_vault_id(vault_id)?;

    let salt = random_bytes::<SALT_LEN>();
    let kdf = KdfParams {
        algorithm: KDF_ALGORITHM.to_string(),
        salt_b64: B64.encode(salt),
        mem_cost_kib: kdf_config.mem_cost_kib,
        time_cost: kdf_config.time_cost,
        parallelism: kdf_config.parallelism,
    };

    let kek = derive_kek(master_password, &kdf)?;
    let dek: SecretKey = random_secret_key();

    let dek_aad = build_dek_aad(VAULT_FORMAT, VAULT_VERSION, vault_id, CIPHER_NAME, &kdf);
    let wrapped_dek = encrypt_aead(&kek, dek.as_ref(), &dek_aad)?;

    let payload_aad = build_payload_aad(VAULT_FORMAT, VAULT_VERSION, vault_id, CIPHER_NAME);
    let payload = encrypt_aead(&dek, plaintext, &payload_aad)?;

    let envelope = VaultEnvelope {
        format: VAULT_FORMAT.to_string(),
        version: VAULT_VERSION,
        vault_id: vault_id.to_string(),
        kdf,
        cipher: CIPHER_NAME.to_string(),
        wrapped_dek,
        payload,
    };

    Ok((envelope, dek))
}

/// Unlocks an existing envelope using the master password, returning the decrypted payload and DEK.
pub fn unlock_envelope(
    master_password: &[u8],
    envelope: &VaultEnvelope,
) -> Result<(Zeroizing<Vec<u8>>, SecretKey), VaultError> {
    validate_envelope_header(envelope)?;

    let kek = derive_kek(master_password, &envelope.kdf)?;
    let dek_aad = build_dek_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
        &envelope.kdf,
    );

    let raw_dek = decrypt_aead(&kek, &envelope.wrapped_dek, &dek_aad)
        .map_err(|_| VaultError::WrongPassword)?;

    if raw_dek.len() != KEY_LEN {
        return Err(VaultError::CorruptedVault(
            "Unwrapped DEK has invalid length".into(),
        ));
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.as_mut().copy_from_slice(&raw_dek);

    let payload_aad = build_payload_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
    );
    let plaintext = decrypt_aead(&dek, &envelope.payload, &payload_aad).map_err(|_| {
        VaultError::CorruptedVault("Payload authentication failed (corrupted or tampered)".into())
    })?;

    Ok((plaintext, dek))
}

/// Fast-path decryption of a remote envelope payload using an already-unlocked `DEK`
/// (avoids Argon2id and master password prompts during day-to-day multi-device sync).
pub fn decrypt_payload_with_dek(
    envelope: &VaultEnvelope,
    dek: &SecretKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    validate_envelope_header(envelope)?;
    let payload_aad = build_payload_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
    );
    decrypt_aead(dek, &envelope.payload, &payload_aad).map_err(|_| VaultError::SyncPasswordRequired)
}

/// Re-encrypts the vault payload using the existing DEK with a fresh random 24-byte nonce.
pub fn reseal_payload(
    envelope: &VaultEnvelope,
    dek: &SecretKey,
    plaintext: &[u8],
) -> Result<VaultEnvelope, VaultError> {
    validate_envelope_header(envelope)?;
    let payload_aad = build_payload_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
    );
    let new_payload = encrypt_aead(dek, plaintext, &payload_aad)?;

    let mut updated = envelope.clone();
    updated.payload = new_payload;
    Ok(updated)
}

/// Verifies the current master password against the envelope without mutating anything.
pub fn verify_master_password(
    master_password: &[u8],
    envelope: &VaultEnvelope,
) -> Result<(), VaultError> {
    validate_envelope_header(envelope)?;
    let kek = derive_kek(master_password, &envelope.kdf)?;
    let dek_aad = build_dek_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
        &envelope.kdf,
    );
    decrypt_aead(&kek, &envelope.wrapped_dek, &dek_aad).map_err(|_| VaultError::WrongPassword)?;
    Ok(())
}

/// Prepares a master password rotation by deriving a fresh KEK with a new random salt,
/// generating a brand new 256-bit DEK, and wrapping the new DEK under the new KEK.
///
/// Rotating the DEK guarantees that anyone who compromised an older `.pmvault` backup and
/// old master password cannot decrypt any future vault revisions.
pub fn prepare_key_rotation(
    envelope: &VaultEnvelope,
    new_master_password: &[u8],
    new_kdf_config: KdfConfig,
) -> Result<PreparedKeyRotation, VaultError> {
    if new_master_password.is_empty() {
        return Err(VaultError::InvalidInput(
            "New master password cannot be empty".into(),
        ));
    }
    validate_envelope_header(envelope)?;

    let new_salt = random_bytes::<SALT_LEN>();
    let new_kdf = KdfParams {
        algorithm: KDF_ALGORITHM.to_string(),
        salt_b64: B64.encode(new_salt),
        mem_cost_kib: new_kdf_config.mem_cost_kib,
        time_cost: new_kdf_config.time_cost,
        parallelism: new_kdf_config.parallelism,
    };

    let new_kek = derive_kek(new_master_password, &new_kdf)?;
    let new_dek = random_secret_key();
    let new_dek_aad = build_dek_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
        &new_kdf,
    );
    let new_wrapped_dek = encrypt_aead(&new_kek, new_dek.as_ref(), &new_dek_aad)?;

    Ok(PreparedKeyRotation {
        kdf: new_kdf,
        wrapped_dek: new_wrapped_dek,
        new_dek,
    })
}

/// Re-wraps the existing DEK under a new master password and fresh random salt.
/// Note: For full security on password change, prefer `prepare_key_rotation` + `reseal_payload`
/// so the DEK itself is also rotated.
pub fn change_envelope_password(
    envelope: &VaultEnvelope,
    dek: &SecretKey,
    new_master_password: &[u8],
    new_kdf_config: KdfConfig,
) -> Result<VaultEnvelope, VaultError> {
    if new_master_password.is_empty() {
        return Err(VaultError::InvalidInput(
            "New master password cannot be empty".into(),
        ));
    }
    validate_envelope_header(envelope)?;

    let new_salt = random_bytes::<SALT_LEN>();
    let new_kdf = KdfParams {
        algorithm: KDF_ALGORITHM.to_string(),
        salt_b64: B64.encode(new_salt),
        mem_cost_kib: new_kdf_config.mem_cost_kib,
        time_cost: new_kdf_config.time_cost,
        parallelism: new_kdf_config.parallelism,
    };

    let new_kek = derive_kek(new_master_password, &new_kdf)?;
    let new_dek_aad = build_dek_aad(
        &envelope.format,
        envelope.version,
        &envelope.vault_id,
        &envelope.cipher,
        &new_kdf,
    );
    let new_wrapped_dek = encrypt_aead(&new_kek, dek.as_ref(), &new_dek_aad)?;

    let mut updated = envelope.clone();
    updated.kdf = new_kdf;
    updated.wrapped_dek = new_wrapped_dek;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_test_kdf() -> KdfConfig {
        KdfConfig {
            mem_cost_kib: 4_096,
            time_cost: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn round_trip_encrypt_and_decrypt() {
        let plaintext = br#"{"items":[{"title":"GitHub","password":"s3cr3t!"}]}"#;
        let (envelope, _dek) =
            create_envelope(b"correct-horse-battery-staple", "vault-1", fast_test_kdf(), plaintext)
                .expect("create_envelope should succeed");

        let (decrypted, _unlocked_dek) =
            unlock_envelope(b"correct-horse-battery-staple", &envelope)
                .expect("unlock_envelope should succeed");

        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn wrong_password_is_rejected() {
        let (envelope, _dek) =
            create_envelope(b"real-master-password", "vault-2", fast_test_kdf(), b"secret")
                .unwrap();

        let err = unlock_envelope(b"wrong-password", &envelope).unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword));
    }

    #[test]
    fn tampered_payload_ciphertext_is_rejected() {
        let (mut envelope, _dek) =
            create_envelope(b"master-pass", "vault-3", fast_test_kdf(), b"important data")
                .unwrap();

        let mut ct = B64.decode(&envelope.payload.ciphertext_b64).unwrap();
        ct[0] ^= 0xFF;
        envelope.payload.ciphertext_b64 = B64.encode(ct);

        let err = unlock_envelope(b"master-pass", &envelope).unwrap_err();
        assert!(matches!(err, VaultError::CorruptedVault(_)));
    }

    #[test]
    fn tampered_header_aad_is_rejected() {
        let (mut envelope, _dek) =
            create_envelope(b"master-pass", "vault-4", fast_test_kdf(), b"important data")
                .unwrap();

        // Tamper vault_id after sealing — must break AAD authentication on DEK unwrap.
        envelope.vault_id = "vault-evil".to_string();

        let err = unlock_envelope(b"master-pass", &envelope).unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword));
    }

    #[test]
    fn reseal_uses_fresh_nonce_every_time() {
        let (envelope1, dek) =
            create_envelope(b"master-pass", "vault-5", fast_test_kdf(), b"v1").unwrap();
        let envelope2 = reseal_payload(&envelope1, &dek, b"v2").unwrap();

        assert_ne!(envelope1.payload.nonce_b64, envelope2.payload.nonce_b64);

        let (decrypted, _) = unlock_envelope(b"master-pass", &envelope2).unwrap();
        assert_eq!(decrypted.as_slice(), b"v2");
    }

    #[test]
    fn change_master_password_rewraps_dek_cleanly() {
        let payload = b"all my sensitive accounts";
        let (envelope, dek) =
            create_envelope(b"old-password", "vault-6", fast_test_kdf(), payload).unwrap();

        let updated =
            change_envelope_password(&envelope, &dek, b"new-strong-password", fast_test_kdf())
                .unwrap();

        // Old password must fail
        assert!(matches!(
            unlock_envelope(b"old-password", &updated),
            Err(VaultError::WrongPassword)
        ));

        // New password must decrypt original payload cleanly
        let (decrypted, _) = unlock_envelope(b"new-strong-password", &updated).unwrap();
        assert_eq!(decrypted.as_slice(), payload);
    }

    #[test]
    fn rejects_path_traversal_and_illegal_vault_id() {
        for bad in [
            "",
            "..",
            "../escape",
            "dir/sub",
            r"dir\sub",
            r"C:\Windows\Temp",
            "/etc/passwd",
            "vault|injected",
            "has space",
            &"a".repeat(65),
        ] {
            assert!(
                validate_vault_id(bad).is_err(),
                "Expected vault_id '{bad}' to be rejected"
            );
            assert!(create_envelope(b"master-pass", bad, fast_test_kdf(), b"data").is_err());
        }

        assert!(validate_vault_id("550e8400-e29b-41d4-a716-446655440000").is_ok());
        assert!(validate_vault_id("vault_1-prod").is_ok());
    }

    #[test]
    fn master_password_policy_checks_unicode_chars_and_whitespace() {
        // 3 Chinese characters = 9 UTF-8 bytes, still < 8 Unicode chars -> must fail
        assert!(validate_master_password_policy("密码库").is_err());
        // Whitespace-only >= 8 chars -> must fail
        assert!(validate_master_password_policy("        ").is_err());
        // 8 Unicode characters -> must succeed
        assert!(validate_master_password_policy("密码安全库一二三").is_ok());
        assert!(validate_master_password_policy("Abcd1234").is_ok());
    }

    #[test]
    fn key_rotation_generates_fresh_dek_and_invalidates_old_dek() {
        let payload = b"top secret credentials";
        let (envelope, old_dek) =
            create_envelope(b"old-password", "vault-rot", fast_test_kdf(), payload).unwrap();

        let rotation =
            prepare_key_rotation(&envelope, b"new-password-strong", fast_test_kdf()).unwrap();
        assert_ne!(old_dek.as_slice(), rotation.new_dek.as_slice());

        let mut rotated_env = envelope.clone();
        rotated_env.kdf = rotation.kdf;
        rotated_env.wrapped_dek = rotation.wrapped_dek;
        let resealed = reseal_payload(&rotated_env, &rotation.new_dek, payload).unwrap();

        // New password decrypts with new DEK
        let (decrypted, unwrapped_dek) = unlock_envelope(b"new-password-strong", &resealed).unwrap();
        assert_eq!(decrypted.as_slice(), payload);
        assert_ne!(old_dek.as_slice(), unwrapped_dek.as_slice());

        // Old DEK cannot decrypt the newly resealed payload
        let payload_aad = build_payload_aad(
            &resealed.format,
            resealed.version,
            &resealed.vault_id,
            &resealed.cipher,
        );
        assert!(decrypt_aead(&old_dek, &resealed.payload, &payload_aad).is_err());
    }
}
