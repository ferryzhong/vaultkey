pub mod clipboard;
pub mod commands;
pub mod crypto;
pub mod error;
pub mod gdrive;
pub mod generator;
pub mod import;
pub mod prefs;
pub mod recent;
pub mod state;
pub mod totp;
pub mod tray;
pub mod vault;

use std::sync::atomic::Ordering;
use std::time::Duration;

use commands::VaultLockedEvent;
use prefs::load_preferences;
use state::AppState;
use tauri::{Emitter, Manager};
#[cfg(desktop)]
use tauri::WindowEvent;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[allow(unused_mut)]
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_opener::init());

    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_global_shortcut::Builder::new().build());
    }

    builder = builder
        .manage(AppState::new())
        .setup(|app| {
            // Load desktop preferences (tray, lock-on-hide, screen-capture protection & hotkey)
            // and proactively clean up any expired abandoned pending_oauth.json from disk.
            let prefs = app
                .path()
                .app_local_data_dir()
                .map(|d| {
                    let _ = vault::ensure_private_dir(&d);
                    gdrive::cleanup_expired_pending_oauth(&d);
                    load_preferences(&d)
                })
                .unwrap_or_default();

            let state = app.state::<AppState>();
            state
                .minimize_to_tray
                .store(prefs.minimize_to_tray, Ordering::Relaxed);
            state
                .lock_on_minimize_to_tray
                .store(prefs.lock_on_minimize_to_tray, Ordering::Relaxed);

            // Desktop-only: system tray, global hotkey, and optional screen-capture protection
            #[cfg(desktop)]
            {
                let _ = tray::setup_tray(app.handle());
                let _ = tray::apply_global_shortcut(app.handle(), &prefs.global_shortcut);
                #[cfg(any(target_os = "windows", target_os = "macos"))]
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_content_protected(prefs.content_protected);
                }
                tray::show_main_window(app.handle());
            }

            // Background inactivity auto-lock watcher (monotonic clock, checks every 5 seconds)
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(5));
                loop {
                    ticker.tick().await;
                    let state = app_handle.state::<AppState>();
                    let Some(settings) = state.current_settings() else {
                        continue;
                    };
                    if settings.auto_lock_seconds == 0 {
                        continue;
                    }
                    if state.idle_secs() >= settings.auto_lock_seconds {
                        state.lock();
                        state.clipboard.clear_if_holding_secret(&app_handle);
                        let _ = app_handle.emit(
                            "vault:locked",
                            VaultLockedEvent {
                                reason: "inactivity".to_string(),
                            },
                        );
                    }
                }
            });

            Ok(())
        });

    #[cfg(desktop)]
    {
        builder = builder.on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if state.minimize_to_tray.load(Ordering::Relaxed) {
                    api.prevent_close();
                    if state.lock_on_minimize_to_tray.load(Ordering::Relaxed) {
                        state.lock();
                        state.clipboard.clear_if_holding_secret(window.app_handle());
                        let _ = window.app_handle().emit(
                            "vault:locked",
                            VaultLockedEvent {
                                reason: "minimize_to_tray".to_string(),
                            },
                        );
                    }
                    let _ = window.hide();
                } else {
                    state.lock();
                    state.clipboard.clear_if_holding_secret(window.app_handle());
                }
            }
        });
    }

    builder
        .invoke_handler(tauri::generate_handler![
            commands::get_platform_info,
            commands::get_vault_status,
            commands::touch_activity,
            commands::check_auto_lock,
            commands::list_recent_vaults,
            commands::delete_recent_vault,
            commands::pick_open_vault_path,
            commands::pick_create_vault_path,
            commands::pick_csv_file,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::list_items,
            commands::get_item,
            commands::save_item,
            commands::delete_item,
            commands::toggle_favorite,
            commands::copy_to_clipboard,
            commands::copy_item_secret,
            commands::get_totp_code,
            commands::copy_totp_code,
            commands::get_vault_settings,
            commands::update_vault_settings,
            commands::change_master_password,
            commands::check_external_change,
            commands::reload_vault_from_disk,
            commands::preview_csv_import,
            commands::commit_csv_import,
            commands::import_vault_file,
            commands::export_encrypted_backup,
            commands::get_gdrive_status,
            commands::save_gdrive_settings,
            commands::start_gdrive_auth,
            commands::complete_gdrive_auth_manual,
            commands::disconnect_gdrive,
            commands::pull_vault_from_gdrive,
            commands::sync_gdrive_now,
            commands::get_app_preferences,
            commands::update_app_preferences,
            commands::generate_password,
            commands::check_password_strength,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VaultKey");
}
