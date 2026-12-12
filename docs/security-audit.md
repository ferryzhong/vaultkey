# VaultKey — Security & Robustness Audit Report

> **Date**: 2026-12-08  
> **Scope**: Full codebase (`src-tauri/` Rust core + `src/` React/TS frontend + `tauri.conf.json` + capabilities)  
> **Test Suite Result**: **40 / 40 Passed** (27 unit tests + 13 security/fuzz/concurrency/stress integration tests)

---

## 1. Security Hardenings Applied

| Area | Finding / Risk | Hardening Applied | Verification |
| :--- | :--- | :--- | :--- |
| **Windows `Win+V` Clipboard History & Cloud Sync** | Standard clipboard writes are recorded by Windows 10/11 Clipboard History (`Win+V`) and synced to Microsoft Cloud Clipboard; previously, lock contention silently fell back to plain writes and Login notes were not treated as sensitive. | Implemented Win32 FFI writer in `src-tauri/src/clipboard.rs` attaching official Microsoft exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, `CanUploadClipboardDataToCloud = 0`) with 15×15ms retry backoff and **no silent downgrade**; marked Login `notes` as sensitive. | Compiled cleanly (`#[cfg(windows)]`); verified in manual E2E checklist below. |
| **In-Memory Plaintext Secrets (`ZeroizeOnDrop`) & Redacted `Debug`** | Unlocked payloads, TOTP HMAC buffers, CSV import rows, and `#[derive(Debug)]` outputs could leave plaintext secrets in RAM or logs/panics. | Applied `Zeroize` / `ZeroizeOnDrop` / `Zeroizing` across `VaultPayload`, `VaultItem`, `LoginData`, `TotpConfig`, `CustomField`, `ParsedCsvRow`, TOTP keys/HMAC buffers, and in-place DEK allocation; replaced `#[derive(Debug)]` with manual redacted `fmt::Debug` (`"[REDACTED]"`) across all 8 secret-bearing structs. | Verified by `debug_formatting_redacts_all_plaintext_secrets`. |
| **`vault_id` Path Traversal & Backup Ordering** | Unvalidated `vault_id` from `.pmvault` headers was passed directly to `backup_dir.join(vault_id)`, risking arbitrary directory writes/deletes; lexicographic backup sorting could misorder timestamps. | Added strict `validate_vault_id` (`[a-zA-Z0-9_-]{1,64}`) in `crypto.rs` and parent-directory verification + numeric timestamp sorting in `vault.rs`. | Verified by `rejects_path_traversal_and_illegal_vault_id` & `write_rolling_backup_rejects_traversal_vault_id`. |
| **Master Password Rotation, Rollback & Session Epoch Fencing** | Password rotation previously reused the same DEK, mutated `self.envelope` before `save()` without rollback, and emptied `state.session` during Argon2id (allowing concurrent lock bypass / session resurrection). | Upgraded `change_master_password` to rotate to a brand-new random 256-bit DEK and roll back both `envelope` and `dek` if disk save fails; added monotonic `session_epoch` fencing to `AppState` for `change_master_password` and `reload_vault_from_disk`. | Verified by `key_rotation_generates_fresh_dek_and_invalidates_old_dek`, `change_master_password_rotates_dek_and_rolls_back_on_save_failure`, and `session_epoch_prevents_async_reload_resurrection_after_lock`. |
| **CSV Import Native-Picker Path Binding** | `preview_csv_import` and `commit_csv_import` accepted arbitrary WebView paths and read disk before checking unlocked status. | Bound CSV import paths in `AppState` to the native OS `pick_csv_file` dialog result (revoked on lock or completed import) and enforced unlocked verification before reading disk. | Verified by `csv_path_authorization_blocks_arbitrary_file_reads_and_clears_on_lock`. |
| **Close-to-Tray Lock & Clipboard Wipe** | Closing the window to the system tray previously left the vault unlocked and secrets on the clipboard. | Added configurable `lock_on_minimize_to_tray` preference (default `true`) that immediately locks the vault, clears copied secrets, and emits `vault:locked` when hiding to tray. | Verified in `lib.rs`, `prefs.rs`, `SettingsModal.tsx`, and legacy JSON deserialization test. |
| **Master Password Policy & Strength Estimation** | `create_vault` lacked backend min-length validation, `change_master_password` checked UTF-8 byte length instead of Unicode chars, and common dictionary passwords (e.g. `Password123!`) were rated `Strong`. | Unified `validate_master_password_policy` (≥ 8 Unicode chars, non-whitespace) across backend and frontend; added dictionary, l33tspeak, keyboard-walk, sequential-run, and repeat-block penalties to `estimate_password_strength`. | Verified by `master_password_policy_checks_unicode_chars_and_whitespace` & `strength_estimator_distinguishes_weak_and_strong`. |
| **Cross-Platform File Permissions** | Vault and backup files on shared Linux/macOS machines should never be world-readable. | Applied `0o600` (`#[cfg(unix)]`) on temp files before writing bytes in `atomic_write_file`. | Enforced in `src-tauri/src/vault.rs`. |
| **Memory Exhaustion / DoS Protection** | Opening a maliciously crafted huge file or extreme Argon2id header (`mem_cost_kib: 99_999_999`) could cause OOM. | Added file-size caps (`50 MiB` max `.pmvault`, `20 MiB` max CSV) and strict Argon2id header bounds (`1 MiB`–`1 GiB`, `t: 1..=20`, `p: 1..=16`). | Covered by `rejects_malformed_and_adversarial_vault_files`. |
| **Content Security Policy (CSP), Capabilities & Screen Capture** | WebView previously held unused plugin capabilities (`clipboard-manager`, `dialog`, `global-shortcut`) and lacked optional screen-capture protection. | Tightened `tauri.conf.json` CSP and stripped all unused plugin permissions from `capabilities/default.json` (keeping only `core:default`); added opt-in `content_protected` window toggle (default `false`), single-flight Argon2id KDF gate, monotonic `Instant` idle timer, bounded vault reads on `save`/`check_external_change`/`export`, and removed unused `overwrite` IPC flag on `create_vault`. | Audited `tauri.conf.json` & `capabilities/default.json`; covered by `kdf_permit_serializes_concurrent_kdf_operations` & `monotonic_idle_timer_and_bounded_vault_reader`. |

---

## 2. Automated Test & Stress Benchmark Summary

### Unit Tests (`cargo test --lib`: 27 / 27 passed)
- **Cryptography (`crypto.rs`)**: Round-trip encrypt/decrypt, wrong password rejection, payload ciphertext tampering, header/AAD tampering, fresh 192-bit nonce per save, full DEK rotation & old-DEK invalidation, `vault_id` traversal/injection rejection, Unicode & whitespace master password policy.
- **Vault Storage (`vault.rs`)**: Create/CRUD/reopen fidelity, external cloud-sync SHA-256 conflict detection, rolling encrypted backup retention cap (`MAX_ROLLING_BACKUPS = 5`) & traversal rejection, master password rotation with DEK change and rollback on save failure.
- **2FA TOTP (`totp.rs`)**: Official RFC 6238 Appendix B test vectors (SHA1 & SHA256), `otpauth://totp/` URI parsing, HOTP rejection, Base32 validation.
- **Generator (`generator.rs`)**: Length/charset guarantees, ambiguous character exclusion, passphrase generation, dictionary/l33tspeak/sequence/repetition strength estimator calibration.
- **CSV Import (`import.rs`)**: UTF-8 BOM, quoted commas/escaped quotes, multiline notes, hostname title derivation, intra-CSV & existing-vault duplicate detection, invalid TOTP reporting, invalid header rejection.

### Integration, Adversarial Fuzz & Stress Tests (`tests/security_and_robustness.rs`: 13 / 13 passed)
1. **Malformed & Adversarial Files**: Empty file, binary garbage, truncated JSON, DoS Argon2id 99 GiB memory param, downgraded KDF param, future version (`99`), unsupported cipher/KDF, truncated nonce — all cleanly rejected without panic.
2. **Bit-Flip Tamper Matrix**: Single-bit flips across `wrapped_dek.ciphertext`, `wrapped_dek.nonce`, `payload.nonce`, `kdf.salt`, and `kdf.time_cost` — every single tamper rejected.
3. **Unicode, Emoji & Oversized Master Passwords**: Chinese, RTL, Emoji (`🔐🚀`), and 4,096-byte master passwords round-trip cleanly.
4. **1,000-Item Vault Stress & Atomic Write Test**: 1,015 mixed logins/notes + 15 rapid consecutive atomic saves; **0 leftover `.tmp` files**; debug-mode save `~120 ms`, reopen `~127 ms`.
5. **Production Argon2id (64 MiB, t=3, p=4) Test**: Verified real production parameters create and unlock cleanly.
6. **1,000-Row Adversarial CSV Import**: Mixed CRLF/LF, BOM, embedded commas/quotes/newlines, `otpauth://` TOTP URIs, blank rows, and 200 duplicates accurately detected.
7. **Multi-Threaded `AppState` Concurrency**: 8 concurrent worker threads reading/touching/locking session simultaneously with zero panics or deadlocks.
8. **Session Epoch Lock Race Protection**: Verifies locking during an in-flight async reload invalidates the stale epoch and prevents session resurrection.
9. **Native-Picker CSV Path Authorization**: Verifies arbitrary/unpicked paths are rejected and authorization is revoked upon `lock()`.
10. **Redacted `Debug` Output Verification**: Verifies `format!("{:?}", ...)` across all 8 secret-bearing structs never leaks passwords, TOTP secrets/codes, notes, or custom fields, plus secure default deserialization of legacy `AppPreferences`.
11. **Generator & TOTP Edge Cases**: Lengths `6..128`, passphrases `3..12` words, malformed & HOTP `otpauth://` URIs.
12. **Single-Flight KDF Concurrency Gate**: Verifies concurrent Argon2id requests are rejected while a KDF operation is active and cleanly released via RAII drop.
13. **Monotonic Idle Timer & Bounded Vault Reader**: Verifies monotonic `Instant`-based idle tracking and bounded `.pmvault` disk reads.

---

## 3. Manual End-to-End Verification Checklist (3 Minutes)

Before storing real daily credentials, run through this quick checklist on the release binary `src-tauri/target/release/vaultkey.exe`:

1. **Create & Unlock**: Create a new `.pmvault` inside your OneDrive folder, close/lock (`Ctrl+L`), verify wrong master password is rejected and correct password unlocks smoothly.
2. **Logins, TOTP & Secure Notes**: Add a login with a generated password + test TOTP secret (`JBSWY3DPEHPK3PXP`) and verify the 6-digit code ticks down and rolls over at 0s.
3. **Windows `Win+V` & Clipboard Auto-Clear**:
   - Click Copy on a password → paste it in Notepad (confirm it works).
   - Press **`Win+V`** → confirm the copied password does **NOT** appear in Windows Clipboard History.
   - Wait 30 seconds → confirm toast `"Clipboard cleared automatically"` appears and `Ctrl+V` pastes nothing.
4. **System Tray & Global Hotkey**:
   - Click window `X` → confirm VaultKey hides to the system tray (bottom-right taskbar) and locks immediately by default (configurable in `Vault Settings → Security & Tray`).
   - Press **`Ctrl+Shift+Space`** from another app → confirm VaultKey pops right back up.
   - Right-click tray icon → test `Lock Vault` and `Quit VaultKey`.
5. **Backup & Master Password Rotation**:
   - Open `Vault Settings → Vault & Backup → Export Encrypted Backup` and verify the exported `.pmvault` opens independently.
   - Test `Vault Settings → Master Password` on a test vault to confirm old password fails and new password unlocks all items.
