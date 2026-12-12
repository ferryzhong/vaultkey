use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tauri_plugin_clipboard_manager::ClipboardExt;
use zeroize::Zeroizing;

use crate::crypto::sha256_hex;
use crate::error::VaultError;

#[derive(Debug, Clone, Serialize)]
pub struct ClipboardEventPayload {
    pub clear_in_seconds: u64,
}

/// Manages clipboard writes with hash-verified timed auto-clearing and
/// OS-level clipboard history exclusion (prevents secrets from entering Windows Win+V history
/// or cloud clipboard sync).
#[derive(Clone)]
pub struct ClipboardGuard {
    generation: Arc<AtomicU64>,
    last_hash: Arc<Mutex<Option<String>>>,
}

impl ClipboardGuard {
    pub fn new() -> Self {
        Self {
            generation: Arc::new(AtomicU64::new(0)),
            last_hash: Arc::new(Mutex::new(None)),
        }
    }

    /// Copies a secret to the clipboard (marking it concealed on Windows so Win+V history
    /// and cloud clipboard ignore it) and schedules hash-verified clearing after `clear_after_secs`.
    pub fn copy_secret(
        &self,
        app: &AppHandle,
        secret: Zeroizing<String>,
        clear_after_secs: u64,
    ) -> Result<(), VaultError> {
        let hash = sha256_hex(secret.as_bytes());
        write_concealed_clipboard(app, secret.as_str())?;

        let my_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut guard) = self.last_hash.lock() {
            *guard = Some(hash.clone());
        }

        if clear_after_secs > 0 {
            let _ = app.emit(
                "clipboard:copied",
                ClipboardEventPayload {
                    clear_in_seconds: clear_after_secs,
                },
            );

            let app_clone = app.clone();
            let gen_ref = Arc::clone(&self.generation);
            let hash_ref = Arc::clone(&self.last_hash);

            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(clear_after_secs)).await;
                if gen_ref.load(Ordering::SeqCst) != my_gen {
                    return;
                }
                clear_if_hash_matches(&app_clone, &hash);
                if let Ok(mut guard) = hash_ref.lock() {
                    if guard.as_deref() == Some(hash.as_str()) {
                        *guard = None;
                    }
                }
            });
        }

        Ok(())
    }

    /// Immediately clears the OS clipboard if it still holds the last secret copied by VaultKey.
    pub fn clear_if_holding_secret(&self, app: &AppHandle) {
        let expected = {
            let Ok(mut guard) = self.last_hash.lock() else {
                return;
            };
            guard.take()
        };
        if let Some(hash) = expected {
            self.generation.fetch_add(1, Ordering::SeqCst);
            clear_if_hash_matches(app, &hash);
        }
    }
}

impl Default for ClipboardGuard {
    fn default() -> Self {
        Self::new()
    }
}

fn clear_if_hash_matches(app: &AppHandle, expected_hash: &str) {
    if let Ok(current) = app.clipboard().read_text() {
        let current = Zeroizing::new(current);
        if sha256_hex(current.as_bytes()) == expected_hash {
            let _ = app.clipboard().clear();
            let _ = app.emit("clipboard:cleared", ());
        }
    }
}

/// Writes secret text to the OS clipboard.
/// - On Windows: attaches the 3 official Microsoft clipboard privacy formats (fail-closed).
/// - On mobile (Android / iOS): uses `write_secret`, which flags `ClipDescription.EXTRA_IS_SENSITIVE`
///   on Android (hiding the secret from system clipboard previews and keyboard history) and
///   local-only pasteboard on iOS.
fn write_concealed_clipboard(app: &AppHandle, text: &str) -> Result<(), VaultError> {
    #[cfg(windows)]
    {
        let _ = app;
        return win_clipboard::write_secret_excluding_history(text).map_err(|()| {
            VaultError::InvalidInput(
                "Windows clipboard is busy; copy aborted to avoid exposing secret in Clipboard History"
                    .into(),
            )
        });
    }
    #[cfg(mobile)]
    {
        return app
            .clipboard()
            .write_secret(text)
            .map_err(|e| VaultError::InvalidInput(format!("Clipboard write failed: {e}")));
    }
    #[cfg(all(not(windows), not(mobile)))]
    {
        app.clipboard()
            .write_text(text.to_string())
            .map_err(|e| VaultError::InvalidInput(format!("Clipboard write failed: {e}")))
    }
}

#[cfg(windows)]
mod win_clipboard {
    use std::ffi::c_void;
    use std::ptr;
    use std::thread;
    use std::time::Duration;

    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn RegisterClipboardFormatW(lpsz_format: *const u16) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    fn wide_null(s: &str) -> Zeroizing<Vec<u16>> {
        Zeroizing::new(s.encode_utf16().chain(std::iter::once(0)).collect())
    }

    unsafe fn set_bytes_format(format: u32, bytes: &[u8]) -> Result<(), ()> {
        let h_mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if h_mem.is_null() {
            return Err(());
        }
        let ptr_mem = GlobalLock(h_mem) as *mut u8;
        if ptr_mem.is_null() {
            GlobalFree(h_mem);
            return Err(());
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), ptr_mem, bytes.len());
        GlobalUnlock(h_mem);

        if SetClipboardData(format, h_mem).is_null() {
            GlobalFree(h_mem);
            return Err(());
        }
        Ok(())
    }

    /// Opens the Windows clipboard, writes UTF-16LE text, and sets the 3 official Windows
    /// clipboard privacy formats (`ExcludeClipboardContentFromMonitorProcessing`,
    /// `CanIncludeInClipboardHistory = 0`, `CanUploadClipboardDataToCloud = 0`).
    pub fn write_secret_excluding_history(text: &str) -> Result<(), ()> {
        let mut opened = false;
        for _ in 0..15 {
            // SAFETY: Standard Win32 clipboard lock with null HWND owner.
            if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if !opened {
            return Err(());
        }

        let result = (|| unsafe {
            if EmptyClipboard() == 0 {
                return Err(());
            }

            let utf16 = wide_null(text);
            let byte_slice =
                std::slice::from_raw_parts(utf16.as_ptr() as *const u8, utf16.len() * 2);
            set_bytes_format(CF_UNICODETEXT, byte_slice)?;

            let zero_dword = 0u32.to_le_bytes();
            for fmt_name in [
                "ExcludeClipboardContentFromMonitorProcessing",
                "CanIncludeInClipboardHistory",
                "CanUploadClipboardDataToCloud",
            ] {
                let wide_name = wide_null(fmt_name);
                let fmt_id = RegisterClipboardFormatW(wide_name.as_ptr());
                if fmt_id == 0 || set_bytes_format(fmt_id, &zero_dword).is_err() {
                    // Fail closed: clear the plaintext already placed on the clipboard
                    // rather than leaving it unprotected in Win+V / cloud history.
                    let _ = EmptyClipboard();
                    return Err(());
                }
            }
            Ok(())
        })();

        // SAFETY: Clipboard was successfully opened above.
        unsafe {
            CloseClipboard();
        }
        result
    }
}
