# VaultKey — Personal Password Manager

A lightweight, local-first, cross-platform personal password manager built with **Tauri v2**, **Rust**, **React**, **TypeScript**, and **Tailwind CSS**.

## Highlights

- **Zero-Knowledge Envelope Encryption (Rust Core)**
  - **Argon2id** (RFC 9106: 64 MiB memory, 3 iterations, 4 lanes, 16-byte CSPRNG salt) derives the Key Encryption Key (`KEK`).
  - **XChaCha20-Poly1305** wraps a random 256-bit Data Encryption Key (`DEK`) and encrypts vault payloads with fresh 192-bit random nonces and domain-separated AAD; changing the master password rotates to a brand-new `DEK` atomically.
  - All keys, secret structs, and master password buffers use `zeroize::Zeroizing` / `ZeroizeOnDrop` with redacted `Debug` formatting.
- **Portable, Cloud-Sync-Friendly `.pmvault` File & Cross-Platform Sync**
  - Single UTF-8 JSON envelope file with zero OS-proprietary encryption lock-in—sync seamlessly across **Windows, macOS, Linux, and Android**.
  - **Built-in Google Drive Zero-Knowledge Auto-Sync + Item-Level Merge**: uses OAuth 2.0 + PKCE (`drive.file` minimal scope) to sync your encrypted `.pmvault` inside `Google Drive / VaultKey/`. Automatically syncs on unlock and after edits, merging concurrent PC & Android changes per item (`id` + `updated_at` + deletion tombstones) without overwriting.
  - **Android SAF Import & Export**: import/export `.pmvault` files directly via Android's native Storage Access Framework (`content://`) on both Unlock Screen and Settings.
  - Atomic saves (`.tmp` → `fsync` → rename), external cloud-sync modification conflict detection (SHA-256), and rolling encrypted snapshots (last 5 copies).
- **Everyday Security & Productivity**
  - **Logins & Secure Notes** with custom fields, categories, tags, favorites, and instant search (`Ctrl+K` / `Cmd+K`).
  - **Offline 2FA TOTP Authenticator (RFC 6238)** with live 6-digit codes, circular 30s countdown, and `otpauth://` URI support.
  - **Hash-Verified Clipboard Auto-Clear & History Exclusion**: marks copied secrets (passwords, TOTP codes, notes, concealed fields) concealed from Windows `Win+V` history & cloud clipboard, and clears them after 30s *only if* the clipboard still holds that secret.
  - **Inactivity & Close-to-Tray Auto-Lock**: automatically locks the vault and wipes RAM keys after configurable idle time or when hiding to the system tray (configurable, enabled by default).
  - **CSPRNG Password & Passphrase Generator** with pattern-aware strength meter.
  - **Chrome / Edge / Brave / Bitwarden CSV Importer** with native-picker path binding, preview, invalid-2FA warnings, and deduplication.
  - **System Tray & Global Hotkey** (default `Ctrl+Shift+Space` / `Cmd+Shift+Space`, close-to-tray with conflict-safe shortcut rollback).

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+Shift+Space` / `Cmd+Shift+Space` | Global quick-summon / hide window (configurable) |
| `Ctrl+K` / `Cmd+K` | Focus search |
| `Ctrl+N` / `Cmd+N` | Create new login |
| `Ctrl+L` / `Cmd+L` | Lock vault immediately |

## Google Drive Sync Setup (Personal OAuth Client)

VaultKey talks directly from your PC / Android device to your own Google Drive using the minimal `drive.file` scope (no third-party sync server):

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a personal project (e.g. `VaultKey Sync`).
2. Enable **Google Drive API** under *APIs & Services → Library*.
3. Configure *OAuth consent screen* (External → add your own Google email under *Test users*, or publish to Production if you want refresh tokens that do not expire after 7 days).
4. Under *APIs & Services → Credentials*, click **Create Credentials → OAuth client ID → Desktop app**.
5. Copy the **Client ID** and **Client Secret** into VaultKey (*Settings → Vault & Backup → Google Drive Auto-Sync*, or *Unlock Screen → Pull from Google Drive* on a new device) and click **Connect Google Drive**.

## Development & Build

### Prerequisites
- Node.js 22+
- Rust stable toolchain (`rustc` / `cargo`)
- Platform build tools:
  - **Windows**: Visual Studio 2022 C++ Build Tools (MSVC + Windows SDK) & WebView2
  - **macOS**: Xcode Command Line Tools
  - **Linux**: WebKitGTK & GTK3 dev libraries (`libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`)
  - **Android**: JDK 17, Android SDK (`android-36`, `build-tools 36`), Android NDK r27d, and Rust target `aarch64-linux-android`

### Commands
```bash
# Install frontend dependencies
npm install

# Run Rust security, merge, OAuth & integration tests
cd src-tauri && cargo test

# Start desktop dev server with hot-reload
npm run tauri dev

# Build production frontend + Windows/Desktop standalone release binary
npm run build
cd src-tauri && cargo build --release --features tauri/custom-protocol

# Build signed Android Release APK (arm64-v8a)
npm run tauri android build -- --apk --target aarch64
```

See [docs/design.md](docs/design.md) for the complete architecture and cryptographic specification, and [docs/security-audit.md](docs/security-audit.md) for the security audit & test report.
