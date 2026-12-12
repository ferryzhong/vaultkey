import { invoke } from "@tauri-apps/api/core";
import type {
  AppPreferences,
  ExternalChangeStatus,
  GDriveStatus,
  GDriveSyncResult,
  GeneratedPassword,
  ImportPreview,
  ImportResult,
  ItemSummary,
  PasswordOptions,
  PlatformInfo,
  RecentVault,
  SerializedVaultError,
  StrengthReport,
  TotpCode,
  VaultItem,
  VaultSettings,
  VaultStatus,
} from "./types";

export function parseVaultError(err: unknown): SerializedVaultError {
  if (err && typeof err === "object" && "code" in err && "message" in err) {
    return err as SerializedVaultError;
  }
  if (typeof err === "string") {
    try {
      const parsed = JSON.parse(err);
      if (parsed && typeof parsed.code === "string" && typeof parsed.message === "string") {
        return parsed;
      }
    } catch {
      // plain string error
    }
    return { code: "UNKNOWN", message: err };
  }
  if (err instanceof Error) {
    return { code: "UNKNOWN", message: err.message };
  }
  return { code: "UNKNOWN", message: "An unexpected error occurred" };
}

export const api = {
  getPlatformInfo: () => invoke<PlatformInfo>("get_platform_info"),
  getVaultStatus: () => invoke<VaultStatus>("get_vault_status"),
  touchActivity: () => invoke<void>("touch_activity"),
  checkAutoLock: () => invoke<boolean>("check_auto_lock"),

  listRecentVaults: () => invoke<RecentVault[]>("list_recent_vaults"),
  deleteRecentVault: (path: string) => invoke<RecentVault[]>("delete_recent_vault", { path }),

  pickOpenVaultPath: () => invoke<string | null>("pick_open_vault_path"),
  pickCreateVaultPath: () => invoke<string | null>("pick_create_vault_path"),
  pickCsvFile: () => invoke<string | null>("pick_csv_file"),

  createVault: (path: string, masterPassword: string) =>
    invoke<VaultStatus>("create_vault", {
      path,
      masterPassword,
    }),

  unlockVault: (path: string, masterPassword: string) =>
    invoke<VaultStatus>("unlock_vault", {
      path,
      masterPassword,
    }),

  lockVault: () => invoke<VaultStatus>("lock_vault"),

  listItems: () => invoke<ItemSummary[]>("list_items"),
  getItem: (id: string) => invoke<VaultItem>("get_item", { id }),
  saveItem: (item: VaultItem, force = false) =>
    invoke<VaultItem>("save_item", { item, force }),
  deleteItem: (id: string, force = false) =>
    invoke<void>("delete_item", { id, force }),
  toggleFavorite: (id: string, force = false) =>
    invoke<VaultItem>("toggle_favorite", { id, force }),

  copyToClipboard: (text: string, sensitive = true) =>
    invoke<number>("copy_to_clipboard", { text, sensitive }),
  copyItemSecret: (id: string, field: string) =>
    invoke<number>("copy_item_secret", { id, field }),

  getTotpCode: (id: string) => invoke<TotpCode>("get_totp_code", { id }),
  copyTotpCode: (id: string) => invoke<[TotpCode, number]>("copy_totp_code", { id }),

  getVaultSettings: () => invoke<VaultSettings>("get_vault_settings"),
  updateVaultSettings: (settings: VaultSettings, force = false) =>
    invoke<VaultSettings>("update_vault_settings", { settings, force }),

  changeMasterPassword: (currentPassword: string, newPassword: string) =>
    invoke<void>("change_master_password", { currentPassword, newPassword }),

  checkExternalChange: () => invoke<ExternalChangeStatus>("check_external_change"),
  reloadVaultFromDisk: (masterPassword: string) =>
    invoke<VaultStatus>("reload_vault_from_disk", { masterPassword }),

  previewCsvImport: (path: string) =>
    invoke<ImportPreview>("preview_csv_import", { path }),
  commitCsvImport: (
    path: string,
    skipDuplicates: boolean,
    category: string | null,
    force = false,
  ) =>
    invoke<ImportResult>("commit_csv_import", {
      path,
      skipDuplicates,
      category,
      force,
    }),

  importVaultFile: () => invoke<string | null>("import_vault_file"),

  exportEncryptedBackup: () =>
    invoke<string | null>("export_encrypted_backup"),

  getGDriveStatus: () => invoke<GDriveStatus>("get_gdrive_status"),
  saveGDriveSettings: (
    clientId: string,
    clientSecret: string | null,
    remoteFilename: string,
    autoSync: boolean,
    proxyUrl: string | null = null,
  ) =>
    invoke<GDriveStatus>("save_gdrive_settings", {
      clientId,
      clientSecret,
      remoteFilename,
      autoSync,
      proxyUrl,
    }),
  startGDriveAuth: (
    clientId: string,
    clientSecret: string | null,
    remoteFilename: string | null,
    proxyUrl: string | null = null,
  ) =>
    invoke<GDriveStatus>("start_gdrive_auth", {
      clientId,
      clientSecret,
      remoteFilename,
      proxyUrl,
    }),
  completeGDriveAuthManual: (
    callbackInput: string,
    proxyUrl: string | null = null,
  ) =>
    invoke<GDriveStatus>("complete_gdrive_auth_manual", {
      callbackInput,
      proxyUrl,
    }),
  disconnectGDrive: () => invoke<GDriveStatus>("disconnect_gdrive"),
  pullVaultFromGDrive: () => invoke<string>("pull_vault_from_gdrive"),
  syncGDriveNow: (masterPassword: string | null = null) =>
    invoke<GDriveSyncResult>("sync_gdrive_now", { masterPassword }),

  getAppPreferences: () => invoke<AppPreferences>("get_app_preferences"),
  updateAppPreferences: (prefs: AppPreferences) =>
    invoke<AppPreferences>("update_app_preferences", { prefs }),

  generatePassword: (options: PasswordOptions) =>
    invoke<GeneratedPassword>("generate_password", { options }),
  checkPasswordStrength: (password: string) =>
    invoke<StrengthReport>("check_password_strength", { password }),
};
