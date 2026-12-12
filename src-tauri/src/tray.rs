#[cfg(desktop)]
mod desktop_impl {
    use tauri::{
        menu::{Menu, MenuItem, PredefinedMenuItem},
        tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
        AppHandle, Emitter, Manager,
    };
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

    use crate::commands::VaultLockedEvent;
    use crate::error::VaultError;
    use crate::state::AppState;

    pub fn toggle_main_window(app: &AppHandle) {
        let Some(window) = app.get_webview_window("main") else {
            return;
        };
        let visible = window.is_visible().unwrap_or(false);
        let focused = window.is_focused().unwrap_or(false);
        let minimized = window.is_minimized().unwrap_or(false);

        if visible && focused && !minimized {
            let _ = window.hide();
        } else {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }

    pub fn show_main_window(app: &AppHandle) {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }

    pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
        let toggle_item =
            MenuItem::with_id(app, "tray_toggle", "Show / Hide VaultKey", true, None::<&str>)?;
        let lock_item = MenuItem::with_id(app, "tray_lock", "Lock Vault", true, None::<&str>)?;
        let sep = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "tray_quit", "Quit VaultKey", true, None::<&str>)?;

        let menu = Menu::with_items(app, &[&toggle_item, &lock_item, &sep, &quit_item])?;

        let mut builder = TrayIconBuilder::with_id("vaultkey-tray")
            .menu(&menu)
            .tooltip("VaultKey — Password Manager")
            .show_menu_on_left_click(false)
            .on_menu_event(|app, event| match event.id.as_ref() {
                "tray_toggle" => toggle_main_window(app),
                "tray_lock" => {
                    let state = app.state::<AppState>();
                    state.lock();
                    state.clipboard.clear_if_holding_secret(app);
                    let _ = app.emit(
                        "vault:locked",
                        VaultLockedEvent {
                            reason: "manual".to_string(),
                        },
                    );
                }
                "tray_quit" => {
                    let state = app.state::<AppState>();
                    state.lock();
                    state.clipboard.clear_if_holding_secret(app);
                    app.exit(0);
                }
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    toggle_main_window(tray.app_handle());
                }
            });

        if let Some(icon) = app.default_window_icon().cloned() {
            builder = builder.icon(icon);
        }

        builder.build(app)?;
        Ok(())
    }

    /// Unregisters any previous global shortcut and registers `shortcut_str` (if non-empty).
    pub fn apply_global_shortcut(app: &AppHandle, shortcut_str: &str) -> Result<(), VaultError> {
        apply_global_shortcut_with_fallback(app, shortcut_str, None)
    }

    /// Parses `shortcut_str` before touching active registrations, then swaps shortcuts and
    /// restores `previous_shortcut` if registering the new hotkey fails (e.g. OS conflict).
    pub fn apply_global_shortcut_with_fallback(
        app: &AppHandle,
        shortcut_str: &str,
        previous_shortcut: Option<&str>,
    ) -> Result<(), VaultError> {
        let trimmed = shortcut_str.trim();
        let parsed_new: Option<Shortcut> = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.parse().map_err(|e| {
                VaultError::InvalidInput(format!("Invalid shortcut '{trimmed}': {e}"))
            })?)
        };

        let gs = app.global_shortcut();
        let _ = gs.unregister_all();

        let Some(parsed) = parsed_new else {
            return Ok(());
        };

        if let Err(e) = gs.on_shortcut(parsed, move |app_handle, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                toggle_main_window(app_handle);
            }
        }) {
            // Best-effort rollback so a previously working shortcut isn't lost on conflict
            if let Some(prev) = previous_shortcut.map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(prev_parsed) = prev.parse::<Shortcut>() {
                    let _ = gs.on_shortcut(prev_parsed, move |app_handle, _shortcut, event| {
                        if event.state == ShortcutState::Pressed {
                            toggle_main_window(app_handle);
                        }
                    });
                }
            }
            return Err(VaultError::InvalidInput(format!(
                "Could not register shortcut '{trimmed}' (may already be in use): {e}"
            )));
        }

        Ok(())
    }
}

#[cfg(desktop)]
pub use desktop_impl::*;

#[cfg(mobile)]
mod mobile_stubs {
    use tauri::AppHandle;

    use crate::error::VaultError;

    pub fn toggle_main_window(_app: &AppHandle) {}

    pub fn show_main_window(_app: &AppHandle) {}

    pub fn setup_tray(_app: &AppHandle) -> tauri::Result<()> {
        Ok(())
    }

    pub fn apply_global_shortcut(_app: &AppHandle, _shortcut_str: &str) -> Result<(), VaultError> {
        Ok(())
    }

    pub fn apply_global_shortcut_with_fallback(
        _app: &AppHandle,
        _shortcut_str: &str,
        _previous_shortcut: Option<&str>,
    ) -> Result<(), VaultError> {
        Ok(())
    }
}

#[cfg(mobile)]
pub use mobile_stubs::*;
