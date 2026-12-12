export type ItemType = "login" | "note";

export interface TotpConfig {
  secret: string;
  digits: number;
  period: number;
  algorithm: string;
}

export interface LoginData {
  username: string;
  password: string;
  urls: string[];
  totp: TotpConfig | null;
}

export interface CustomField {
  label: string;
  value: string;
  concealed: boolean;
}

export interface VaultItem {
  id: string;
  item_type: ItemType;
  title: string;
  category: string | null;
  tags: string[];
  favorite: boolean;
  notes: string;
  custom_fields: CustomField[];
  login: LoginData | null;
  created_at: number;
  updated_at: number;
}

export interface ItemSummary {
  id: string;
  item_type: ItemType;
  title: string;
  username: string | null;
  primary_url: string | null;
  category: string | null;
  tags: string[];
  favorite: boolean;
  has_totp: boolean;
  updated_at: number;
}

export interface PlatformInfo {
  is_mobile: boolean;
  os: string;
  supports_content_protection: boolean;
  supports_clipboard_history_exclusion: boolean;
  default_vault_dir: string | null;
}

export interface VaultStatus {
  unlocked: boolean;
  vault_path: string | null;
  item_count: number;
}

export interface RecentVault {
  path: string;
  name: string;
  last_opened: number;
  exists: boolean;
}

export type PasswordMode = "random" | "passphrase";

export interface PasswordOptions {
  mode: PasswordMode;
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  exclude_ambiguous: boolean;
  word_count: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
}

export interface StrengthReport {
  entropy_bits: number;
  score: number; // 0..4
  label: string;
}

export interface GeneratedPassword {
  value: string;
  strength: StrengthReport;
}

export interface TotpCode {
  code: string;
  remaining_seconds: number;
  period: number;
}

export interface VaultSettings {
  auto_lock_seconds: number;
  clipboard_clear_seconds: number;
}

export interface ExternalChangeStatus {
  modified: boolean;
  vault_path: string;
}

export interface VaultLockedEvent {
  reason: string;
}

export interface ClipboardEventPayload {
  clear_in_seconds: number;
}

export interface ImportPreviewRow {
  title: string;
  username: string;
  url: string;
  has_password: boolean;
  has_totp: boolean;
  totp_invalid: boolean;
  duplicate: boolean;
}

export interface ImportPreview {
  total_rows: number;
  new_count: number;
  duplicate_count: number;
  skipped_count: number;
  invalid_totp_count: number;
  rows: ImportPreviewRow[];
}

export interface ImportResult {
  imported: number;
  skipped_duplicates: number;
  skipped_invalid: number;
}

export interface AppPreferences {
  minimize_to_tray: boolean;
  lock_on_minimize_to_tray: boolean;
  content_protected: boolean;
  global_shortcut: string;
}

export interface MergeSummary {
  added_from_remote: number;
  updated_from_remote: number;
  deleted_from_remote: number;
  kept_local: number;
  total_items: number;
  changed_local: boolean;
  needs_upload: boolean;
}

export interface GDriveStatus {
  connected: boolean;
  client_id: string;
  has_client_secret: boolean;
  remote_filename: string;
  auto_sync: boolean;
  account_email: string | null;
  remote_file_id: string | null;
  synced_vault_id: string | null;
  last_synced_at: number | null;
  has_pending_oauth: boolean;
  proxy_url: string;
}

export interface GDriveSyncResult {
  action: "up_to_date" | "uploaded" | "downloaded" | "merged" | string;
  merge_summary: MergeSummary | null;
  last_synced_at: number;
  message: string;
}

export interface SerializedVaultError {
  code: string;
  message: string;
}
