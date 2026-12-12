use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use tempfile::TempDir;
use vaultkey_lib::crypto::{create_envelope, unlock_envelope, KdfConfig, VaultEnvelope};
use vaultkey_lib::error::VaultError;
use vaultkey_lib::generator::{generate_password, PasswordMode, PasswordOptions};
use vaultkey_lib::import::{build_import_preview, parse_browser_csv, row_to_vault_item};
use vaultkey_lib::state::AppState;
use vaultkey_lib::totp::{generate_totp_now, parse_totp_input};
use vaultkey_lib::vault::{CustomField, ItemType, LoginData, TotpConfig, UnlockedVault, VaultItem};

fn fast_kdf() -> KdfConfig {
    KdfConfig {
        mem_cost_kib: 4_096,
        time_cost: 1,
        parallelism: 1,
    }
}

fn make_item(idx: usize) -> VaultItem {
    VaultItem {
        id: String::new(),
        item_type: if idx % 5 == 0 {
            ItemType::Note
        } else {
            ItemType::Login
        },
        title: format!("Service #{idx} — 测试🔐"),
        category: Some(match idx % 4 {
            0 => "Work",
            1 => "Personal",
            2 => "Finance",
            _ => "Cloud",
        }
        .to_string()),
        tags: vec!["audit".to_string(), format!("batch-{}", idx % 10)],
        favorite: idx % 17 == 0,
        notes: format!("Recovery line 1 for #{idx}\nLine 2 with \"quotes\" & \\slashes\\"),
        custom_fields: vec![CustomField {
            label: "API Token".to_string(),
            value: format!("sk_live_{idx}_secret_token"),
            concealed: true,
        }],
        login: if idx % 5 == 0 {
            None
        } else {
            Some(LoginData {
                username: format!("user{idx}@example.com"),
                password: format!("P@ssw0rd!#{idx}_中文🔑"),
                urls: vec![format!("https://service{idx}.example.com/login")],
                totp: if idx % 3 == 0 {
                    Some(TotpConfig {
                        secret: "JBSWY3DPEHPK3PXP".to_string(),
                        digits: 6,
                        period: 30,
                        algorithm: "SHA1".to_string(),
                    })
                } else {
                    None
                },
            })
        },
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn rejects_malformed_and_adversarial_vault_files() {
    let dir = TempDir::new().unwrap();

    // 1. Empty file
    let empty_path = dir.path().join("empty.pmvault");
    fs::write(&empty_path, b"").unwrap();
    assert!(matches!(
        UnlockedVault::open(empty_path, b"pass"),
        Err(VaultError::CorruptedVault(_))
    ));

    // 2. Random binary garbage
    let garbage_path = dir.path().join("garbage.pmvault");
    fs::write(&garbage_path, [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x13]).unwrap();
    assert!(matches!(
        UnlockedVault::open(garbage_path, b"pass"),
        Err(VaultError::CorruptedVault(_))
    ));

    // 3. Truncated valid vault JSON
    let valid_path = dir.path().join("valid.pmvault");
    UnlockedVault::create(valid_path.clone(), b"master-pass", fast_kdf(), false).unwrap();
    let valid_bytes = fs::read(&valid_path).unwrap();
    let truncated_path = dir.path().join("truncated.pmvault");
    fs::write(&truncated_path, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
    assert!(matches!(
        UnlockedVault::open(truncated_path, b"master-pass"),
        Err(VaultError::CorruptedVault(_))
    ));

    // 4. DoS Argon2id memory parameter (99 GiB) must be rejected instantly before allocation
    let mut env: VaultEnvelope = serde_json::from_slice(&valid_bytes).unwrap();
    env.kdf.mem_cost_kib = 99_999_999;
    assert!(matches!(
        unlock_envelope(b"master-pass", &env),
        Err(VaultError::CorruptedVault(_))
    ));

    // 5. Downgraded KDF memory parameter (below 1 MiB) rejected
    let mut env_low: VaultEnvelope = serde_json::from_slice(&valid_bytes).unwrap();
    env_low.kdf.mem_cost_kib = 64;
    assert!(matches!(
        unlock_envelope(b"master-pass", &env_low),
        Err(VaultError::CorruptedVault(_))
    ));

    // 6. Future vault version / unsupported cipher / unsupported KDF
    let mut env_ver: VaultEnvelope = serde_json::from_slice(&valid_bytes).unwrap();
    env_ver.version = 99;
    assert!(matches!(
        unlock_envelope(b"master-pass", &env_ver),
        Err(VaultError::UnsupportedFormat(_))
    ));

    let mut env_cipher: VaultEnvelope = serde_json::from_slice(&valid_bytes).unwrap();
    env_cipher.cipher = "aes-256-ecb".to_string();
    assert!(matches!(
        unlock_envelope(b"master-pass", &env_cipher),
        Err(VaultError::UnsupportedFormat(_))
    ));

    let mut env_kdf: VaultEnvelope = serde_json::from_slice(&valid_bytes).unwrap();
    env_kdf.kdf.algorithm = "md5".to_string();
    assert!(matches!(
        unlock_envelope(b"master-pass", &env_kdf),
        Err(VaultError::UnsupportedFormat(_))
    ));

    // 7. Short nonce (12 bytes instead of 24 bytes)
    let mut env_nonce: VaultEnvelope = serde_json::from_slice(&valid_bytes).unwrap();
    env_nonce.wrapped_dek.nonce_b64 = B64.encode([1u8; 12]);
    assert!(matches!(
        unlock_envelope(b"master-pass", &env_nonce),
        Err(VaultError::WrongPassword)
    ));
}

#[test]
fn rejects_bit_flips_across_every_envelope_field() {
    let (base, _dek) =
        create_envelope(b"strong-pass", "vault-bitflip", fast_kdf(), b"sensitive payload")
            .unwrap();

    // Flip bit in wrapped_dek ciphertext
    let mut e1 = base.clone();
    let mut dek_ct = B64.decode(&e1.wrapped_dek.ciphertext_b64).unwrap();
    let last_idx = dek_ct.len() - 1;
    dek_ct[last_idx] ^= 0x01;
    e1.wrapped_dek.ciphertext_b64 = B64.encode(dek_ct);
    assert!(unlock_envelope(b"strong-pass", &e1).is_err());

    // Flip bit in wrapped_dek nonce
    let mut e2 = base.clone();
    let mut dek_nonce = B64.decode(&e2.wrapped_dek.nonce_b64).unwrap();
    dek_nonce[0] ^= 0x80;
    e2.wrapped_dek.nonce_b64 = B64.encode(dek_nonce);
    assert!(unlock_envelope(b"strong-pass", &e2).is_err());

    // Flip bit in payload nonce
    let mut e3 = base.clone();
    let mut pay_nonce = B64.decode(&e3.payload.nonce_b64).unwrap();
    pay_nonce[23] ^= 0x04;
    e3.payload.nonce_b64 = B64.encode(pay_nonce);
    assert!(matches!(
        unlock_envelope(b"strong-pass", &e3),
        Err(VaultError::CorruptedVault(_))
    ));

    // Flip bit in KDF salt
    let mut e4 = base.clone();
    let mut salt = B64.decode(&e4.kdf.salt_b64).unwrap();
    salt[7] ^= 0x10;
    e4.kdf.salt_b64 = B64.encode(salt);
    assert!(matches!(
        unlock_envelope(b"strong-pass", &e4),
        Err(VaultError::WrongPassword)
    ));

    // Tamper KDF time_cost (protected by DEK AAD)
    let mut e5 = base.clone();
    e5.kdf.time_cost = 2;
    assert!(matches!(
        unlock_envelope(b"strong-pass", &e5),
        Err(VaultError::WrongPassword)
    ));
}

#[test]
fn handles_unicode_emoji_and_oversized_master_passwords() {
    let dir = TempDir::new().unwrap();

    let passwords = [
        "密码🔑VaultKey!🚀2026".to_string(),
        "مرحبا-שלום-こんにちは-🔐".to_string(),
        "A".repeat(4096) + "!9z",
    ];

    for (idx, pw) in passwords.iter().enumerate() {
        let path = dir.path().join(format!("unicode_{idx}.pmvault"));
        let mut vault =
            UnlockedVault::create(path.clone(), pw.as_bytes(), fast_kdf(), false).unwrap();
        let saved = vault.upsert_item(make_item(idx));
        vault.save(None, false).unwrap();

        let reopened = UnlockedVault::open(path, pw.as_bytes()).unwrap();
        let loaded = reopened.get_item(&saved.id).unwrap();
        assert_eq!(loaded.title, saved.title);
        assert_eq!(loaded.notes, saved.notes);
    }
}

#[test]
fn stress_test_1000_vault_items_atomic_save_and_no_tmp_leak() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("stress_1000.pmvault");
    let backup_dir = dir.path().join("backups");

    let mut vault =
        UnlockedVault::create(vault_path.clone(), b"stress-master-key", fast_kdf(), false)
            .unwrap();

    for i in 0..1000 {
        vault.upsert_item(make_item(i));
    }

    let t0 = Instant::now();
    vault.save(Some(&backup_dir), false).unwrap();
    let save_ms = t0.elapsed().as_millis();

    // Perform 15 rapid sequential saves to verify zero leftover .tmp files
    for i in 0..15 {
        vault.upsert_item(make_item(1000 + i));
        vault.save(Some(&backup_dir), false).unwrap();
    }

    let tmp_files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(tmp_files.is_empty(), "No .tmp files should remain after atomic saves");

    let t1 = Instant::now();
    let reopened = UnlockedVault::open(vault_path, b"stress-master-key").unwrap();
    let open_ms = t1.elapsed().as_millis();

    assert_eq!(reopened.payload.items.len(), 1015);
    assert_eq!(reopened.list_summaries().len(), 1015);

    // Verify random spot-checks including TOTP generation
    let first = &reopened.payload.items[1];
    let totp_cfg = first
        .login
        .as_ref()
        .and_then(|l| l.totp.as_ref());
    if let Some(cfg) = totp_cfg {
        let code = generate_totp_now(cfg).unwrap();
        assert_eq!(code.code.len(), 6);
    }

    println!("1000-item stress benchmark -> save: {save_ms}ms, reopen: {open_ms}ms");
}

#[test]
fn stress_test_production_argon2id_64mib_parameters() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("prod_kdf.pmvault");

    let t0 = Instant::now();
    let mut vault = UnlockedVault::create(
        vault_path.clone(),
        b"Production-Grade-Passphrase!2026",
        KdfConfig::default(), // Real 64 MiB, 3 iterations, 4 lanes
        false,
    )
    .unwrap();
    let create_ms = t0.elapsed().as_millis();

    vault.upsert_item(make_item(1));
    vault.save(None, false).unwrap();

    let t1 = Instant::now();
    let reopened =
        UnlockedVault::open(vault_path, b"Production-Grade-Passphrase!2026").unwrap();
    let unlock_ms = t1.elapsed().as_millis();

    assert_eq!(reopened.payload.items.len(), 1);
    println!("Production Argon2id (64 MiB, t=3, p=4) -> create: {create_ms}ms, unlock: {unlock_ms}ms");
}

#[test]
fn stress_test_1000_row_adversarial_csv_import_and_dedup() {
    let mut existing = Vec::new();
    for i in 0..200 {
        existing.push(row_to_vault_item(
            vaultkey_lib::import::ParsedCsvRow {
                title: format!("Site {i}"),
                url: format!("https://site{i}.example.com/login"),
                username: format!("user{i}@mail.com"),
                password: format!("Pass,{i}\"quote"),
                notes: String::new(),
                totp_raw: None,
            },
            Some("Imported".to_string()),
        ));
    }

    let mut csv = String::from("\u{feff}name,url,username,password,note,totp\r\n");
    for i in 0..1000 {
        let sep = if i % 2 == 0 { "\r\n" } else { "\n" };
        let totp = if i % 10 == 0 {
            "otpauth://totp/Test:u?secret=JBSWY3DPEHPK3PXP&digits=6&period=30"
        } else {
            ""
        };
        csv.push_str(&format!(
            "\"Site {i}\",\"https://site{i}.example.com/login\",\"user{i}@mail.com\",\"Pass,{i}\"\"quote\",\"Note\nLine {i}\",\"{totp}\"{sep}"
        ));
    }
    // Add blank/invalid rows
    csv.push_str(",,,,,\n,,,only-empty,,\n");

    let preview = build_import_preview(&csv, &existing).unwrap();
    assert_eq!(preview.duplicate_count, 200);
    assert_eq!(preview.new_count, 800);

    let (parsed, _skipped) = parse_browser_csv(&csv).unwrap();
    assert_eq!(parsed.len(), 1000);
    // Verify TOTP URI parsed cleanly into normalized Base32
    let sample = row_to_vault_item(parsed[0].clone(), Some("Imported".to_string()));
    assert_eq!(
        sample.login.as_ref().unwrap().totp.as_ref().unwrap().secret,
        "JBSWY3DPEHPK3PXP"
    );
}

#[test]
fn concurrent_app_state_access_and_lock_safety() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("concurrent.pmvault");
    let vault =
        UnlockedVault::create(vault_path, b"thread-safe-pass", fast_kdf(), false).unwrap();

    let state = Arc::new(AppState::new());
    {
        let mut guard = state.session.lock().unwrap();
        *guard = Some(vault);
    }

    let mut handles = Vec::new();
    for t in 0..8 {
        let st = Arc::clone(&state);
        handles.push(thread::spawn(move || {
            for i in 0..100 {
                st.touch();
                let _ = st.status();
                let _ = st.clipboard_clear_seconds();
                if t == 7 && i == 50 {
                    st.lock();
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("Worker thread must not panic");
    }

    assert!(!state.status().unlocked);
}

#[test]
fn password_generator_fuzz_and_totp_edge_cases() {
    for length in [6, 8, 16, 32, 64, 128] {
        let res = generate_password(&PasswordOptions {
            mode: PasswordMode::Random,
            length,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(res.value.len(), length);
    }

    for words in [3, 5, 8, 12] {
        let res = generate_password(&PasswordOptions {
            mode: PasswordMode::Passphrase,
            word_count: words,
            separator: ".".to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(res.value.split('.').count(), words);
    }

    // Valid otpauth URI with padding & lowercase
    assert!(parse_totp_input("otpauth://totp/App:user?secret=jbswy3dpehpk3pxp====").is_ok());
    // Empty / invalid inputs cleanly rejected without panic
    assert!(parse_totp_input("").is_err());
    assert!(parse_totp_input("otpauth://totp/App:user?issuer=Only").is_err());
    assert!(parse_totp_input("otpauth://hotp/App:user?secret=JBSWY3DPEHPK3PXP").is_err());
    assert!(parse_totp_input("!!!@@@###").is_err());
}

#[test]
fn session_epoch_prevents_async_reload_resurrection_after_lock() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("epoch_race.pmvault");
    let vault =
        UnlockedVault::create(vault_path.clone(), b"epoch-master-pass", fast_kdf(), false).unwrap();

    let state = AppState::new();
    let epoch_before_reload = state.install_session(vault).unwrap();
    assert!(state.status().unlocked);

    // Simulate slow background reopen on disk
    let reopened = UnlockedVault::open(vault_path, b"epoch-master-pass").unwrap();

    // User locks vault before background reopen completes
    state.lock();
    assert!(!state.status().unlocked);
    assert_ne!(state.epoch(), epoch_before_reload);

    // Completing reload must be rejected and must NOT resurrect unlocked session
    let res = state.replace_session_if_epoch(epoch_before_reload, reopened);
    assert!(matches!(res, Err(VaultError::NotUnlocked)));
    assert!(!state.status().unlocked);
}

#[test]
fn csv_path_authorization_blocks_arbitrary_file_reads_and_clears_on_lock() {
    let dir = TempDir::new().unwrap();
    let allowed_csv = dir.path().join("picked.csv");
    let other_file = dir.path().join("secret.txt");
    fs::write(&allowed_csv, "name,username,password\nA,u,p\n").unwrap();
    fs::write(&other_file, "sensitive host file").unwrap();

    let state = AppState::new();

    // No path picked yet -> rejected
    assert!(state
        .verify_authorized_csv_path(&other_file.to_string_lossy())
        .is_err());

    // Authorize picked CSV via native dialog simulation
    state.authorize_csv_path(allowed_csv.clone());
    assert!(state
        .verify_authorized_csv_path(&allowed_csv.to_string_lossy())
        .is_ok());

    // Any other path must be rejected
    assert!(state
        .verify_authorized_csv_path(&other_file.to_string_lossy())
        .is_err());

    // Locking the vault must revoke the CSV path authorization
    state.lock();
    assert!(state
        .verify_authorized_csv_path(&allowed_csv.to_string_lossy())
        .is_err());
}

#[test]
fn debug_formatting_redacts_all_plaintext_secrets() {
    let secret_pw = "UltraSecretPassword!98765";
    let secret_totp = "JBSWY3DPEHPK3PXP";
    let secret_cf = "998877-PIN-SECRET";
    let secret_note = "PRIVATE-RECOVERY-SEED-PHRASE";

    let totp_cfg = TotpConfig {
        secret: secret_totp.to_string(),
        digits: 6,
        period: 30,
        algorithm: "SHA1".to_string(),
    };
    let login = LoginData {
        username: "alice@example.com".to_string(),
        password: secret_pw.to_string(),
        urls: vec!["https://example.com".to_string()],
        totp: Some(totp_cfg.clone()),
    };
    let cf = CustomField {
        label: "PIN".to_string(),
        value: secret_cf.to_string(),
        concealed: true,
    };
    let item = VaultItem {
        id: "item-1".to_string(),
        item_type: ItemType::Login,
        title: "Bank".to_string(),
        category: Some("Finance".to_string()),
        tags: vec![],
        favorite: false,
        notes: secret_note.to_string(),
        custom_fields: vec![cf.clone()],
        login: Some(login.clone()),
        created_at: 1,
        updated_at: 2,
    };
    let mut payload = vaultkey_lib::vault::VaultPayload::new_empty();
    payload.items.push(item.clone());

    let csv_row = vaultkey_lib::import::ParsedCsvRow {
        title: "Bank".to_string(),
        url: "https://example.com".to_string(),
        username: "alice@example.com".to_string(),
        password: secret_pw.to_string(),
        notes: secret_note.to_string(),
        totp_raw: Some(secret_totp.to_string()),
    };
    let gen_pw = generate_password(&PasswordOptions::default()).unwrap();
    let totp_code = generate_totp_now(&totp_cfg).unwrap();

    for (label, rendered) in [
        ("TotpConfig", format!("{totp_cfg:?}")),
        ("LoginData", format!("{login:?}")),
        ("CustomField", format!("{cf:?}")),
        ("VaultItem", format!("{item:?}")),
        ("VaultPayload", format!("{payload:?}")),
        ("ParsedCsvRow", format!("{csv_row:?}")),
        ("GeneratedPassword", format!("{gen_pw:?}")),
        ("TotpCode", format!("{totp_code:?}")),
    ] {
        assert!(!rendered.contains(secret_pw), "{label} Debug leaked password");
        assert!(!rendered.contains(secret_totp), "{label} Debug leaked TOTP secret");
        assert!(!rendered.contains(secret_cf), "{label} Debug leaked custom field");
        assert!(!rendered.contains(secret_note), "{label} Debug leaked notes");
        assert!(!rendered.contains(&gen_pw.value), "{label} Debug leaked generated password");
        assert!(!rendered.contains(&totp_code.code), "{label} Debug leaked TOTP code");
    }

    // Legacy preferences JSON without lock_on_minimize_to_tray / content_protected
    let legacy: vaultkey_lib::prefs::AppPreferences =
        serde_json::from_str(r#"{"minimize_to_tray": true}"#).unwrap();
    assert!(legacy.lock_on_minimize_to_tray);
    assert!(!legacy.content_protected);
}

#[test]
fn kdf_permit_serializes_concurrent_kdf_operations() {
    let state = AppState::new();

    {
        let _permit = state.try_acquire_kdf().expect("first KDF permit should succeed");
        assert!(matches!(
            state.try_acquire_kdf(),
            Err(VaultError::InvalidInput(_))
        ));
    }

    // Permit released on drop -> next acquisition succeeds cleanly
    assert!(state.try_acquire_kdf().is_ok());
}

#[test]
fn monotonic_idle_timer_and_bounded_vault_reader() {
    let state = AppState::new();
    state.touch();
    assert!(state.idle_secs() <= 1);

    let dir = TempDir::new().unwrap();
    let empty_file = dir.path().join("empty.pmvault");
    fs::write(&empty_file, b"").unwrap();
    assert!(matches!(
        vaultkey_lib::vault::read_bounded_vault_bytes(&empty_file),
        Err(VaultError::CorruptedVault(_))
    ));
}

#[test]
fn oauth_and_sync_permits_serialize_concurrent_operations() {
    let state = AppState::new();

    {
        let _sync_permit = state
            .try_acquire_sync()
            .expect("first sync permit should succeed");
        assert!(matches!(state.try_acquire_sync(), Err(VaultError::Sync(_))));

        let _oauth_permit = state
            .try_acquire_oauth()
            .expect("first OAuth permit should succeed");
        assert!(matches!(state.try_acquire_oauth(), Err(VaultError::Sync(_))));
    }

    // Both permits must be released cleanly on drop
    assert!(state.try_acquire_sync().is_ok());
    assert!(state.try_acquire_oauth().is_ok());
}
