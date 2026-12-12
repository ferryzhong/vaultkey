# Personal Password Manager — Architecture & Design Document

> **Project**: `personal-password-manager` (Working Name: **VaultKey**)  
> **Stack**: Tauri v2 + Rust (Core & Security) + React / TypeScript / Tailwind CSS (UI)  
> **Paradigm**: Local-First, Zero-Knowledge, Cross-Platform (Windows / macOS / Linux)  
> **UI Language**: English (Modern Minimalist, Light / Dark / System Theme)

---

## 1. Product Goals & Feature Scope

Build a lightweight, trustworthy, cross-platform personal password manager where the user has 100% ownership of their encrypted data in a single portable file—no cloud account, no telemetry, and seamless multi-device sync via user-chosen cloud folders (OneDrive, iCloud Drive, Syncthing, Dropbox).

### Core Features
1. **Login Credentials**
   - Title, username/email, password (masked with toggle), multiple URLs, category, tags, favorite flag, notes, and extensible custom fields.
2. **2FA TOTP Authenticator (RFC 6238)**
   - Optional TOTP secret (`Base32` or `otpauth://totp/...` URI) attached to any login item.
   - Offline 6-digit code generation with a live 30-second countdown indicator and one-click copy.
3. **Secure Notes & Sensitive Records**
   - Store recovery codes, API keys, SSH snippets, software licenses, and card/ID notes with full-text search and custom key-value fields.
4. **Browser Password Import**
   - Import passwords exported from Chrome / Edge (standard CSV format: `name,url,username,password,note`) with pre-import preview and duplicate detection.
5. **Portable Single-File Vault & Cloud-Sync Friendly**
   - User selects where the `.pmvault` file lives (e.g., inside OneDrive).
   - Atomic file writes (`write .tmp -> fsync -> rename`) + automatic conflict/external-modification detection + rolling local backups.
6. **Runtime Security & Everyday UX**
   - **Auto-clear clipboard & history protection**: Copying any secret (passwords, TOTP codes, concealed custom fields, and notes) marks it concealed on Windows (excluding `Win+V` history & cloud clipboard without silent downgrade) and schedules a 30s (configurable) hash-verified auto-clear timer.
   - **Inactivity & close-to-tray auto-lock**: Automatically wipes decrypted session state from memory after 5 minutes (configurable) of inactivity, and locks + clears clipboard by default when closing to the system tray (configurable via `lock_on_minimize_to_tray`).
   - **Password generator & strength meter**: Configurable length, uppercase/lowercase/digits/symbols, ambiguous character exclusion, passphrase mode, and strength estimator with dictionary/l33tspeak/sequence penalties.
   - **System tray & global shortcut**: Minimize to tray instead of quitting, plus global hotkey (default `Ctrl+Shift+Space` / `Cmd+Shift+Space`) with automatic rollback if a new shortcut conflicts.
7. **Heterogeneous / Cross-Platform Compatibility**
   - Identical vault file format across **Windows, macOS, and Linux** (x86_64 and ARM64).
   - Zero OS-proprietary encryption lock-in for the vault file (no Windows DPAPI-only encryption on the vault itself).

---

## 2. Cryptographic & Security Architecture

All cryptography runs strictly inside the **Rust backend**. Master passwords, derived keys, and raw decryption keys never cross the IPC boundary to the WebView frontend.

### 2.1 Primitives
| Component | Algorithm | Parameters / Notes |
| :--- | :--- | :--- |
| **KDF** | **Argon2id** (RFC 9106) | `m = 65536 KiB (64 MiB)`, `t = 3 iterations`, `p = 4 lanes`, 16-byte CSPRNG salt, 32-byte output (`KEK`). Parameters are saved in the vault header for future upgrades. |
| **AEAD Cipher** | **XChaCha20-Poly1305** | 256-bit key, 192-bit (24-byte) random nonce, Poly1305 authentication tag. Fast & constant-time across x86_64 and ARM CPUs without requiring AES-NI; 192-bit random nonces prevent catastrophic nonce-reuse across multi-device syncs. |
| **Randomness** | OS CSPRNG (`getrandom` / `OsRng`) | Used for salts, DEKs, nonces, and password generation. |
| **Memory Hygiene** | `zeroize` (`Zeroizing<T>`) + Redacted `Debug` | `KEK`, `DEK`, master password buffers, TOTP HMAC buffers, CSV import rows, and unlocked vault session structs (`VaultPayload`, `VaultItem`, `LoginData`, `TotpConfig`, `CustomField`) are zeroized on lock/drop. All secret-bearing structs implement custom redacted `fmt::Debug` (`"[REDACTED]"`). |

### 2.2 Envelope Encryption Flow

```text
Master Password + Random Salt (16B)
        │
        ▼  Argon2id (m=64MiB, t=3, p=4)
  Master Key / KEK (32B)
        │
        ├──► Encrypt/Decrypt ──► Random DEK (32B)  [XChaCha20-Poly1305 + 24B nonce + AAD]
                                       │
                                       ▼
                        Encrypt/Decrypt Vault Payload JSON
                          [XChaCha20-Poly1305 + fresh 24B nonce + AAD]
```

**Why Envelope Encryption + Full DEK Rotation on Password Change?**
- Envelope encryption cleanly separates key derivation (`KEK`) from payload encryption (`DEK`), leaving room for future unlock wrappers (e.g., key-file or OS biometric unlock).
- When the user changes their master password, VaultKey derives a new `KEK` (with a fresh random salt), **rotates to a brand-new random 256-bit `DEK`**, re-encrypts the latest payload atomically, and rolls back in-memory state if disk save fails. Rotating the `DEK` ensures that compromising an older `.pmvault` backup and old master password can never decrypt future vault revisions.
- **Associated Data (AAD)** binds the vault format version, validated `vault_id` (`[a-zA-Z0-9_-]{1,64}` to prevent both AAD delimiter injection and backup path traversal), cipher name, and KDF parameters to the ciphertext, preventing header tampering and parameter-downgrade attacks.

### 2.3 Portable `.pmvault` File Format (v1)

Stored as UTF-8 JSON (strictly platform-independent, human-inspectable header, zero binary endian issues):

```json
{
  "format": "vaultkey",
  "version": 1,
  "vault_id": "550e8400-e29b-41d4-a716-446655440000",
  "kdf": {
    "algorithm": "argon2id",
    "salt_b64": "...",
    "mem_cost_kib": 65536,
    "time_cost": 3,
    "parallelism": 4
  },
  "cipher": "xchacha20poly1305",
  "wrapped_dek": {
    "nonce_b64": "...",
    "ciphertext_b64": "..."
  },
  "payload": {
    "nonce_b64": "...",
    "ciphertext_b64": "..."
  }
}
```

### 2.4 Cloud-Sync & Atomic Write Safety
When saving a vault stored in OneDrive / iCloud / Syncthing:
1. Check if the file on disk has changed (comparing `SHA-256` hash captured on unlock/last save). If modified externally, warn the user before overwriting so changes from another device are never silently lost.
2. Write the new encrypted file to `<vault_path>.tmp.<rand>`, flush & `sync_all()`.
3. Create/rotate a local backup (e.g., in app local data dir, keeping last 5 encrypted snapshots).
4. Atomically replace `<vault_path>` with the temp file.

---

## 3. Vault Data Model (Encrypted Payload Schema v1)

```rust
pub struct VaultPayload {
    pub schema_version: u32, // 1
    pub created_at: i64,     // Unix timestamp (UTC seconds)
    pub updated_at: i64,
    pub settings: VaultSettings,
    pub items: Vec<VaultItem>,
}

pub struct VaultSettings {
    pub auto_lock_seconds: u64,        // default: 300 (5 min)
    pub clipboard_clear_seconds: u64,  // default: 30
}

pub struct VaultItem {
    pub id: String,                    // UUID v4
    pub item_type: ItemType,           // "login" | "note"
    pub title: String,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub notes: String,
    pub custom_fields: Vec<CustomField>,
    pub login: Option<LoginData>,      // populated when item_type == Login
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct LoginData {
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    pub totp: Option<TotpConfig>,
}

pub struct TotpConfig {
    pub secret: String,                // Base32 secret
    pub digits: u32,                   // default: 6
    pub period: u64,                   // default: 30
    pub algorithm: String,             // "SHA1" | "SHA256" | "SHA512"
}

pub struct CustomField {
    pub label: String,
    pub value: String,
    pub concealed: bool,               // mask in UI like a password
}
```

---

## 4. Tauri IPC Boundary (Rust ↔ React/TS)

To minimize exposure of secrets inside the WebView and harden the IPC boundary:
- `list_items` returns **lightweight metadata summaries** (`id`, `item_type`, `title`, `username`, `primary_url`, `category`, `tags`, `favorite`, `has_totp`, `updated_at`)—**never** returning all passwords in bulk.
- `get_item(id)` returns the full item only when selected.
- `copy_item_secret(id, field)` and `copy_totp_code(id)` copy secrets **directly from Rust to the OS clipboard** with Windows privacy exclusion formats and start the hash-verified auto-clear countdown.
- **Native-picker path binding**: `preview_csv_import` and `commit_csv_import` verify the vault is unlocked and only read a path previously authorized by the native `pick_csv_file` OS dialog (revoked automatically on lock or after import).
- **Session epoch fencing**: `AppState` tracks a monotonic `session_epoch` bumped on every lock/unlock so slow async operations (`change_master_password`, `reload_vault_from_disk`) can never resurrect an unlocked session after a concurrent lock.

### Command List
| Group | Commands |
| :--- | :--- |
| **Vault Lifecycle** | `get_vault_status`, `touch_activity`, `list_recent_vaults`, `delete_recent_vault`, `pick_open_vault_path`, `pick_create_vault_path`, `create_vault`, `unlock_vault`, `lock_vault`, `change_master_password`, `check_external_change`, `reload_vault_from_disk` |
| **Items CRUD** | `list_items`, `get_item`, `save_item`, `delete_item`, `toggle_favorite` |
| **Secrets & TOTP** | `copy_to_clipboard`, `copy_item_secret`, `get_totp_code`, `copy_totp_code`, `generate_password`, `check_password_strength` |
| **Import / Export** | `pick_csv_file`, `preview_csv_import`, `commit_csv_import`, `export_encrypted_backup` |
| **Settings & Desktop** | `get_vault_settings`, `update_vault_settings`, `get_app_preferences`, `update_app_preferences` |

**Backend → Frontend Events**:
- `vault:locked` (`reason`: `"manual"` | `"inactivity"` | `"minimize_to_tray"` → frontend immediately clears in-memory React state and navigates to Unlock screen).
- `clipboard:copied` / `clipboard:cleared` (status toast feedback for timed clipboard auto-clear).

---

## 5. UI / UX Design (English, Modern Minimalist)

### Visual Direction
- Clean, calm, high-contrast desktop aesthetic inspired by Linear / 1Password / Raycast.
- **Theme Support**: Light, Dark, and System (follows OS preference), powered by Tailwind CSS semantic design tokens.
- **Typography**: Clean system UI sans-serif for interface + monospace font for passwords, TOTP digits, recovery codes, and API keys (with distinct visual styling for digits vs letters vs symbols).

### Screen & Layout Structure
1. **Unlock / Onboarding View**
   - Centered card showing current vault filename & path (with "Switch Vault" / "Create New Vault" actions).
   - Master password input with Caps Lock warning, instant Enter-to-unlock, and Argon2id progress spinner.
2. **Main 3-Pane Workspace**
   - **Left Navigation Rail (~220px)**:
     - Views: `All Items`, `Favorites`, `Logins`, `Secure Notes`
     - Dynamic `Categories` / `Tags` list
     - Bottom actions: `Password Generator`, `Import CSV`, `Settings`, `Lock Vault` (`Ctrl+L` / `Cmd+L`)
   - **Middle Item List (~280px)**:
     - Top search input (`Ctrl+K` / `Cmd+K`) + `+ New` button
     - Compact scrollable list with item badge/initial, title, username/tag subtitle, favorite star, and hover quick-copy action.
   - **Right Detail / Editor Pane (Flexible)**:
     - Read mode: clean field cards, one-click Copy buttons with visual checkmark, password visibility toggle, live **6-digit TOTP card** with 30s countdown ring, clickable URLs, custom fields, and notes.
     - Edit mode: inline form with integrated "Generate Password" popover and TOTP `otpauth://` / Base32 paste helper.
3. **System Tray & Global Hotkey**
   - Closing the window (`X`) minimizes to tray (configurable) and, by default (`lock_on_minimize_to_tray = true`), immediately locks the vault and clears any copied secret from the clipboard (users who prefer copying and closing immediately can disable this toggle in Settings).
   - Tray menu: `Show / Hide VaultKey`, `Lock Vault`, `Quit VaultKey`.
   - Global shortcut (default `Ctrl+Shift+Space` on Windows/Linux, `Cmd+Shift+Space` on macOS) toggles window visibility, with automatic fallback restoration if updating to a conflicting shortcut fails.

---

## 6. Project Directory Structure

```text
personal-password-manager/
├── docs/
│   ├── design.md                  # Architecture & cryptographic design document
│   └── security-audit.md          # Security audit & test benchmark report
├── src/                           # React + TypeScript + Tailwind frontend
│   ├── components/                # Reusable UI primitives (PasswordDisplay, Toast)
│   ├── features/
│   │   ├── unlock/                # Create & Unlock vault screens
│   │   ├── vault/                 # 3-pane layout, sidebar, item list, detail & editor
│   │   ├── totp/                  # Live 6-digit TOTP display & countdown
│   │   ├── generator/             # Strong password & passphrase generator
│   │   ├── import/                # Chrome/Edge/Brave/Bitwarden CSV import wizard
│   │   └── settings/              # Auto-lock, clipboard timer, tray/hotkey, master password, sync
│   ├── lib/                       # Typed Tauri IPC wrappers, types & theme hook
│   └── styles/                    # Tailwind CSS & Light/Dark theme tokens
├── src-tauri/                     # Rust backend
│   ├── Cargo.toml
│   ├── tauri.conf.json
│   ├── capabilities/
│   │   └── default.json           # Least-privilege Tauri v2 capability grants
│   ├── tests/
│   │   └── security_and_robustness.rs  # Security, fuzz, concurrency & stress integration tests
│   └── src/
│       ├── main.rs
│       ├── lib.rs                 # App setup, tray, global shortcut, background lock timer
│       ├── crypto.rs              # Argon2id + XChaCha20-Poly1305, DEK rotation, password & vault_id policy
│       ├── vault.rs               # Vault schema (redacted Debug + Zeroize), atomic save, backups
│       ├── totp.rs                # RFC 6238 TOTP generator + otpauth://totp/ parser
│       ├── generator.rs           # CSPRNG password/passphrase generator + pattern-aware strength meter
│       ├── import.rs              # RFC 4180 CSV parser, intra-CSV deduplication & TOTP validation
│       ├── clipboard.rs           # Concealed clipboard write (Win32 privacy formats) + hash-verified auto-clear
│       ├── state.rs               # Thread-safe AppState with session_epoch & native CSV path authorization
│       ├── tray.rs                # System tray menu & global shortcut registration with conflict rollback
│       ├── prefs.rs               # Desktop preferences persistence (tray, lock-on-hide, hotkey)
│       ├── recent.rs              # Recent vaults metadata persistence
│       ├── error.rs               # Structured VaultError serialization
│       └── commands.rs            # Tauri IPC command handlers
├── package.json
└── tsconfig.json
```

---

## 7. Phased Implementation Plan

| Phase | Milestone | Key Deliverables |
| :--- | :--- | :--- |
| **Phase 1** | **Project Scaffold & Rust Security Core** | Tauri v2 + React/TS/Tailwind skeleton; `crypto.rs` (Argon2id + XChaCha20-Poly1305 + `zeroize`); `vault.rs` (atomic I/O + schema v1); comprehensive `cargo test` suite. |
| **Phase 2** | **Core Vault MVP (UI + CRUD)** | Unlock / Create Vault flow; 3-pane English minimalist UI with Light/Dark theme; Logins & Secure Notes CRUD; instant search, categories, favorites; password generator. |
| **Phase 3** | **TOTP, Clipboard & Auto-Lock** | `totp.rs` + live 30s UI countdown; hash-verified 30s clipboard auto-clear; backend inactivity auto-lock timer; change master password; external file-change warning. |
| **Phase 4** | **CSV Import, System Tray & Global Hotkey** | Chrome/Edge CSV import preview & merge; system tray icon & menu; configurable global shortcut; cross-platform build verification & Windows installer (`.msi` / `.exe`). |

---

## 8. Cross-Platform Notes (Heterogeneous OS Support)

- **Windows**: WebView2 runtime, `.msi` / NSIS `.exe` installer, `Ctrl+Shift+Space` default hotkey.
- **macOS**: Native WKWebView, `.dmg` / `.app` bundle, `Cmd+Shift+Space` default hotkey, standard macOS menu bar & tray behavior.
- **Linux**: WebKitGTK, `.AppImage` / `.deb` bundle, Wayland/X11 clipboard and tray graceful fallback.
- **Single Vault Portability**: Because `.pmvault` uses pure Argon2id + XChaCha20-Poly1305 + UTF-8 JSON with standard Unix timestamps, a vault file created on Windows works identically on macOS and Linux with zero conversion.
