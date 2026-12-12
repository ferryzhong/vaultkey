import { useEffect, useState } from "react";
import {
  Settings,
  X,
  Shield,
  KeyRound,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Eye,
  EyeOff,
  Download,
  Keyboard,
  Cloud,
  Unlink,
} from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type {
  AppPreferences,
  ExternalChangeStatus,
  GDriveStatus,
  StrengthReport,
  VaultSettings,
} from "../../lib/types";
import { StrengthMeter } from "../../components/PasswordDisplay";

interface SettingsModalProps {
  open: boolean;
  isMobile?: boolean;
  supportsContentProtection?: boolean;
  supportsClipboardExclusion?: boolean;
  initialTab?: "security" | "password" | "sync";
  vaultPath: string | null;
  onClose: () => void;
  onReloaded: () => Promise<void>;
  onVaultMutated?: () => void;
  onGDriveStatusChanged?: (status: GDriveStatus) => void;
  onNotify: (text: string, tone?: "success" | "error" | "info") => void;
}

const AUTO_LOCK_OPTIONS = [
  { label: "1 minute", value: 60 },
  { label: "5 minutes (Recommended)", value: 300 },
  { label: "15 minutes", value: 900 },
  { label: "30 minutes", value: 1800 },
  { label: "Never", value: 0 },
];

const CLIPBOARD_OPTIONS = [
  { label: "15 seconds", value: 15 },
  { label: "30 seconds (Recommended)", value: 30 },
  { label: "60 seconds", value: 60 },
  { label: "Never", value: 0 },
];

const SHORTCUT_OPTIONS = [
  { label: "Ctrl+Shift+Space / Cmd+Shift+Space (Default)", value: "CommandOrControl+Shift+Space" },
  { label: "Ctrl+Alt+P / Cmd+Alt+P", value: "CommandOrControl+Alt+P" },
  { label: "Alt+Shift+V", value: "Alt+Shift+V" },
  { label: "Disabled", value: "" },
];

export function SettingsModal({
  open,
  isMobile = false,
  supportsContentProtection = true,
  supportsClipboardExclusion = true,
  initialTab = "security",
  vaultPath,
  onClose,
  onReloaded,
  onVaultMutated,
  onGDriveStatusChanged,
  onNotify,
}: SettingsModalProps) {
  const [tab, setTab] = useState<"security" | "password" | "sync">(initialTab);

  // Timers & Desktop prefs
  const [settings, setSettings] = useState<VaultSettings>({
    auto_lock_seconds: 300,
    clipboard_clear_seconds: 30,
  });
  const [prefs, setPrefs] = useState<AppPreferences>({
    minimize_to_tray: true,
    lock_on_minimize_to_tray: true,
    content_protected: false,
    global_shortcut: "CommandOrControl+Shift+Space",
  });
  const [savingSettings, setSavingSettings] = useState(false);
  const [settingsConflict, setSettingsConflict] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  // Change master password
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [strength, setStrength] = useState<StrengthReport | null>(null);
  const [changingPw, setChangingPw] = useState(false);
  const [pwError, setPwError] = useState<string | null>(null);

  // Cloud sync & backup
  const [syncStatus, setSyncStatus] = useState<ExternalChangeStatus | null>(null);
  const [checkingSync, setCheckingSync] = useState(false);
  const [reloadPw, setReloadPw] = useState("");
  const [reloading, setReloading] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  // Google Drive sync
  const [gdrive, setGdrive] = useState<GDriveStatus | null>(null);
  const [gdClientId, setGdClientId] = useState("");
  const [gdClientSecret, setGdClientSecret] = useState("");
  const [gdFilename, setGdFilename] = useState("personal.pmvault");
  const [gdProxyUrl, setGdProxyUrl] = useState("");
  const [gdAutoSync, setGdAutoSync] = useState(true);
  const [gdSaving, setGdSaving] = useState(false);
  const [gdConnecting, setGdConnecting] = useState(false);
  const [gdVerifyingManual, setGdVerifyingManual] = useState(false);
  const [gdSyncing, setGdSyncing] = useState(false);
  const [gdError, setGdError] = useState<string | null>(null);
  const [gdNeedsPassword, setGdNeedsPassword] = useState(false);
  const [gdSyncPw, setGdSyncPw] = useState("");
  const [gdShowManual, setGdShowManual] = useState(false);
  const [gdManualInput, setGdManualInput] = useState("");

  useEffect(() => {
    if (!open) {
      // Wipe sensitive password buffers & transient errors whenever the modal closes
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setReloadPw("");
      setGdClientSecret("");
      setGdSyncPw("");
      setGdManualInput("");
      setShowPw(false);
      setStrength(null);
      setPwError(null);
      setSyncError(null);
      setGdError(null);
      setGdNeedsPassword(false);
      setGdShowManual(false);
      setSettingsError(null);
      setSettingsConflict(false);
      return;
    }
    setTab(initialTab);
    api
      .getVaultSettings()
      .then(setSettings)
      .catch(() => {});
    api
      .getAppPreferences()
      .then(setPrefs)
      .catch(() => {});
    api
      .checkExternalChange()
      .then(setSyncStatus)
      .catch(() => {});
    api
      .getGDriveStatus()
      .then((st) => {
        setGdrive(st);
        setGdClientId(st.client_id);
        setGdFilename(st.remote_filename || "personal.pmvault");
        setGdProxyUrl(st.proxy_url || "");
        setGdAutoSync(st.auto_sync);
        if (st.has_pending_oauth && !st.connected) {
          setGdShowManual(true);
        }
      })
      .catch(() => {});
  }, [open, initialTab]);

  useEffect(() => {
    if (!newPassword) {
      setStrength(null);
      return;
    }
    let active = true;
    api
      .checkPasswordStrength(newPassword)
      .then((rep) => {
        if (active) setStrength(rep);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [newPassword]);

  if (!open) return null;

  const handleSaveSettings = async (force = false) => {
    setSavingSettings(true);
    setSettingsError(null);
    setSettingsConflict(false);

    let vaultSaved = false;
    try {
      const updatedSettings = await api.updateVaultSettings(settings, force);
      setSettings(updatedSettings);
      vaultSaved = true;
      onVaultMutated?.();
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "EXTERNAL_MODIFICATION") {
        setSettingsConflict(true);
      }
      setSettingsError(parsed.message);
      setSavingSettings(false);
      return;
    }

    if (isMobile) {
      onNotify("Security settings saved");
      setSavingSettings(false);
      return;
    }

    try {
      const updatedPrefs = await api.updateAppPreferences(prefs);
      setPrefs(updatedPrefs);
      onNotify("Security & desktop settings saved");
    } catch (err) {
      const parsed = parseVaultError(err);
      // Re-sync displayed preferences from disk so UI matches active shortcut/tray state
      api
        .getAppPreferences()
        .then(setPrefs)
        .catch(() => {});
      setSettingsError(
        vaultSaved
          ? `Vault security timers were saved, but desktop preferences failed: ${parsed.message}`
          : parsed.message,
      );
    } finally {
      setSavingSettings(false);
    }
  };

  const handleChangeMasterPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError(null);
    if (!currentPassword) {
      setPwError("Enter your current master password.");
      return;
    }
    if (!newPassword.trim()) {
      setPwError("New master password cannot be whitespace only.");
      return;
    }
    if (Array.from(newPassword).length < 8) {
      setPwError("New master password must be at least 8 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwError("New passwords do not match.");
      return;
    }

    setChangingPw(true);
    try {
      await api.changeMasterPassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      onVaultMutated?.();
      onNotify("Master password updated & vault key rotated");
    } catch (err) {
      setPwError(parseVaultError(err).message);
    } finally {
      setChangingPw(false);
    }
  };

  const handleCheckSync = async () => {
    setCheckingSync(true);
    setSyncError(null);
    try {
      const st = await api.checkExternalChange();
      setSyncStatus(st);
    } catch (err) {
      setSyncError(parseVaultError(err).message);
    } finally {
      setCheckingSync(false);
    }
  };

  const handleReloadFromDisk = async (e: React.FormEvent) => {
    e.preventDefault();
    setSyncError(null);
    if (!reloadPw) {
      setSyncError("Enter master password to decrypt the updated vault file.");
      return;
    }
    setReloading(true);
    try {
      await api.reloadVaultFromDisk(reloadPw);
      setReloadPw("");
      await onReloaded();
      await handleCheckSync();
      onNotify("Reloaded latest vault from disk");
    } catch (err) {
      setSyncError(parseVaultError(err).message);
    } finally {
      setReloading(false);
    }
  };

  const handleExportBackup = async () => {
    setExporting(true);
    try {
      const savedPath = await api.exportEncryptedBackup();
      if (savedPath) {
        const displayName = savedPath.startsWith("content://")
          ? "selected location"
          : savedPath.split(/[\\/]/).pop() ?? savedPath;
        onNotify(`Encrypted backup exported to ${displayName}`);
      }
    } catch (err) {
      onNotify(parseVaultError(err).message, "error");
    } finally {
      setExporting(false);
    }
  };

  const handleSaveGDriveConfig = async () => {
    setGdSaving(true);
    setGdError(null);
    try {
      const st = await api.saveGDriveSettings(
        gdClientId.trim(),
        gdClientSecret.trim() ? gdClientSecret.trim() : null,
        gdFilename.trim() || "personal.pmvault",
        gdAutoSync,
        gdProxyUrl.trim(),
      );
      setGdrive(st);
      setGdClientSecret("");
      onGDriveStatusChanged?.(st);
      onNotify("Google Drive sync settings saved");
    } catch (err) {
      setGdError(parseVaultError(err).message);
    } finally {
      setGdSaving(false);
    }
  };

  const handleConnectGDrive = async () => {
    setGdError(null);
    if (!gdClientId.trim()) {
      setGdError("Enter your Google OAuth Client ID first.");
      return;
    }
    setGdConnecting(true);
    try {
      const st = await api.startGDriveAuth(
        gdClientId.trim(),
        gdClientSecret.trim() ? gdClientSecret.trim() : null,
        gdFilename.trim() || "personal.pmvault",
        gdProxyUrl.trim(),
      );
      setGdrive(st);
      setGdClientSecret("");
      setGdShowManual(false);
      setGdManualInput("");
      onGDriveStatusChanged?.(st);
      onNotify("Connected to Google Drive");
    } catch (err) {
      const latest = await api.getGDriveStatus().catch(() => null);
      if (latest?.connected) {
        setGdrive(latest);
        setGdShowManual(false);
        onGDriveStatusChanged?.(latest);
        onNotify("Connected to Google Drive");
      } else {
        setGdError(parseVaultError(err).message);
        setGdShowManual(true);
      }
    } finally {
      setGdConnecting(false);
    }
  };

  const handleCompleteManualGDrive = async () => {
    setGdError(null);
    setGdVerifyingManual(true);
    try {
      const st = await api.completeGDriveAuthManual(
        gdManualInput,
        gdProxyUrl.trim(),
      );
      setGdrive(st);
      setGdClientSecret("");
      setGdManualInput("");
      setGdShowManual(false);
      setGdConnecting(false);
      onGDriveStatusChanged?.(st);
      onNotify("Connected to Google Drive");
    } catch (err) {
      setGdError(parseVaultError(err).message);
    } finally {
      setGdVerifyingManual(false);
    }
  };

  const handleDisconnectGDrive = async () => {
    setGdError(null);
    try {
      const st = await api.disconnectGDrive();
      setGdrive(st);
      setGdNeedsPassword(false);
      setGdSyncPw("");
      onGDriveStatusChanged?.(st);
      onNotify("Disconnected from Google Drive", "info");
    } catch (err) {
      setGdError(parseVaultError(err).message);
    }
  };

  const handleSyncGDriveNow = async (passwordOverride?: string) => {
    setGdError(null);
    setGdSyncing(true);
    try {
      const res = await api.syncGDriveNow(passwordOverride ?? null);
      setGdNeedsPassword(false);
      setGdSyncPw("");
      const st = await api.getGDriveStatus();
      setGdrive(st);
      onGDriveStatusChanged?.(st);
      if (res.merge_summary?.changed_local) {
        await onReloaded();
      }
      onNotify(res.message);
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "SYNC_PASSWORD_REQUIRED") {
        setGdNeedsPassword(true);
        setGdError(
          "The remote vault on Google Drive was re-keyed (master password changed on another device). Enter your master password once to merge.",
        );
      } else {
        setGdError(parsed.message);
      }
    } finally {
      setGdSyncing(false);
    }
  };

  const formatSyncTime = (unixSecs: number | null | undefined) => {
    if (!unixSecs) return "Never";
    return new Date(unixSecs * 1000).toLocaleString();
  };

  const inputClass =
    "w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500";

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/40 backdrop-blur-[2px] p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex items-center gap-2">
            <Settings className="w-4 h-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">Vault Settings</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Tabs */}
        <div className="grid grid-cols-3 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900 text-xs font-medium">
          {(
            [
              ["security", isMobile ? "Security" : "Security & Tray", Shield],
              ["password", "Master Password", KeyRound],
              ["sync", "Vault & Backup", RefreshCw],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`flex items-center justify-center gap-1.5 py-2.5 transition-colors cursor-pointer ${
                tab === id
                  ? "bg-white dark:bg-zinc-900 text-indigo-600 dark:text-indigo-400 border-b-2 border-indigo-600 dark:border-indigo-400"
                  : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{label}</span>
            </button>
          ))}
        </div>

        {/* Body */}
        <div className="p-5 max-h-[75vh] overflow-y-auto">
          {tab === "security" && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                    Inactivity Auto-Lock
                  </label>
                  <select
                    value={settings.auto_lock_seconds}
                    onChange={(e) =>
                      setSettings((s) => ({
                        ...s,
                        auto_lock_seconds: Number(e.target.value),
                      }))
                    }
                    className={inputClass}
                  >
                    {AUTO_LOCK_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                    Clipboard Auto-Clear
                  </label>
                  <select
                    value={settings.clipboard_clear_seconds}
                    onChange={(e) =>
                      setSettings((s) => ({
                        ...s,
                        clipboard_clear_seconds: Number(e.target.value),
                      }))
                    }
                    className={inputClass}
                  >
                    {CLIPBOARD_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Desktop Tray & Global Hotkey */}
              {!isMobile && (
                <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-3">
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                    <Keyboard className="w-3.5 h-3.5" />
                    <span>System Tray &amp; Global Hotkey</span>
                  </div>

                  <label className="flex items-center justify-between gap-3 p-3 rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/50 cursor-pointer">
                    <div>
                      <div className="text-xs font-medium">Minimize to system tray on close</div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Closing the window hides VaultKey in the tray instead of exiting.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={prefs.minimize_to_tray}
                      onChange={(e) =>
                        setPrefs((p) => ({ ...p, minimize_to_tray: e.target.checked }))
                      }
                      className="w-4 h-4 accent-indigo-600 shrink-0"
                    />
                  </label>

                  <label
                    className={`flex items-center justify-between gap-3 p-3 rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/50 ${
                      prefs.minimize_to_tray ? "cursor-pointer" : "opacity-50 cursor-not-allowed"
                    }`}
                  >
                    <div>
                      <div className="text-xs font-medium">
                        Lock vault &amp; clear clipboard when hiding to tray
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Immediately locks the vault and wipes copied secrets on close (recommended). Turn off if you close the window right after copying a password.
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      disabled={!prefs.minimize_to_tray}
                      checked={prefs.lock_on_minimize_to_tray}
                      onChange={(e) =>
                        setPrefs((p) => ({
                          ...p,
                          lock_on_minimize_to_tray: e.target.checked,
                        }))
                      }
                      className="w-4 h-4 accent-indigo-600 shrink-0"
                    />
                  </label>

                  <label
                    className={`flex items-center justify-between gap-3 p-3 rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/50 ${
                      supportsContentProtection
                        ? "cursor-pointer"
                        : "opacity-60 cursor-not-allowed"
                    }`}
                  >
                    <div>
                      <div className="text-xs font-medium">
                        Protect window from screenshots &amp; screen capture
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        {supportsContentProtection
                          ? "Blocks screenshot tools, screen recorders, and remote capture apps from viewing VaultKey (off by default)."
                          : "Not enforced by Linux X11/Wayland display servers. Screen-capture blocking is supported on Windows, macOS, and Android."}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      disabled={!supportsContentProtection}
                      checked={supportsContentProtection && prefs.content_protected}
                      onChange={(e) =>
                        setPrefs((p) => ({
                          ...p,
                          content_protected: e.target.checked,
                        }))
                      }
                      className="w-4 h-4 accent-indigo-600 shrink-0"
                    />
                  </label>

                  {!supportsClipboardExclusion && (
                    <div className="flex items-start gap-2 p-3 rounded-xl border border-amber-200/80 dark:border-amber-900/60 bg-amber-50/70 dark:bg-amber-950/30 text-[11px] text-amber-800 dark:text-amber-300 leading-relaxed">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>
                        Linux desktop note: OS clipboard history exclusion is not universally enforced across X11/Wayland. If you run a clipboard manager (e.g. Klipper, CopyQ, GPaste), configure it to exclude VaultKey or disable history persistence.
                      </span>
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                      Global Quick-Summon Hotkey
                    </label>
                    <select
                      value={prefs.global_shortcut}
                      onChange={(e) =>
                        setPrefs((p) => ({ ...p, global_shortcut: e.target.value }))
                      }
                      className={inputClass}
                    >
                      {SHORTCUT_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      Press from any app to instantly show or hide VaultKey.
                    </p>
                  </div>
                </div>
              )}

              {settingsError && (
                <div className="rounded-xl border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 p-3 space-y-2 text-xs text-red-700 dark:text-red-300">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{settingsError}</span>
                  </div>
                  {settingsConflict && (
                    <div className="flex items-center gap-2 pl-6">
                      <button
                        type="button"
                        onClick={() => setTab("sync")}
                        className="px-2.5 py-1 rounded-md bg-amber-600 hover:bg-amber-500 text-white font-medium cursor-pointer"
                      >
                        Go to Reload
                      </button>
                      <button
                        type="button"
                        onClick={() => handleSaveSettings(true)}
                        className="px-2.5 py-1 rounded-md bg-red-600 hover:bg-red-500 text-white font-medium cursor-pointer"
                      >
                        Overwrite Disk File Anyway
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end pt-2 border-t border-zinc-200 dark:border-zinc-800">
                <button
                  type="button"
                  onClick={() => handleSaveSettings(false)}
                  disabled={savingSettings}
                  className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-xs font-medium cursor-pointer"
                >
                  {savingSettings ? "Saving..." : "Save Settings"}
                </button>
              </div>
            </div>
          )}

          {tab === "password" && (
            <form onSubmit={handleChangeMasterPassword} className="space-y-3.5">
              <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                Derives a new Argon2id key with a fresh salt, rotates to a brand new 256-bit vault data key (DEK), and re-encrypts the vault atomically.
              </p>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Current Master Password
                </label>
                <div className="relative">
                  <input
                    type={showPw ? "text" : "password"}
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="Enter current master password"
                    className={`${inputClass} pr-9`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 cursor-pointer"
                  >
                    {showPw ? (
                      <EyeOff className="w-3.5 h-3.5" />
                    ) : (
                      <Eye className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  New Master Password
                </label>
                <input
                  type={showPw ? "text" : "password"}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="At least 8 characters"
                  className={inputClass}
                />
                <StrengthMeter report={strength} />
              </div>

              <div className="space-y-1">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Confirm New Master Password
                </label>
                <input
                  type={showPw ? "text" : "password"}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Re-enter new master password"
                  className={inputClass}
                />
              </div>

              {pwError && (
                <div className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-3 py-2 text-xs text-red-700 dark:text-red-300">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{pwError}</span>
                </div>
              )}

              <div className="flex justify-end pt-2 border-t border-zinc-200 dark:border-zinc-800">
                <button
                  type="submit"
                  disabled={changingPw}
                  className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-xs font-medium cursor-pointer"
                >
                  {changingPw && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>
                    {changingPw ? "Re-encrypting..." : "Update Master Password"}
                  </span>
                </button>
              </div>
            </form>
          )}

          {tab === "sync" && (
            <div className="space-y-4">
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-3.5 space-y-2 text-xs">
                <div>
                  <span className="text-[11px] text-zinc-400 uppercase tracking-wider">
                    Vault File Path
                  </span>
                  <p className="font-mono text-[11px] break-all mt-0.5 text-zinc-700 dark:text-zinc-300">
                    {vaultPath ?? "—"}
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-200/70 dark:border-zinc-800">
                  <span className="text-[11px] text-zinc-500">
                    Argon2id (64 MiB) + XChaCha20-Poly1305
                  </span>
                  <button
                    type="button"
                    onClick={handleExportBackup}
                    disabled={exporting}
                    className="flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-[11px] font-medium cursor-pointer"
                  >
                    <Download className="w-3 h-3 text-indigo-500" />
                    {exporting ? "Exporting..." : "Export Encrypted Backup"}
                  </button>
                </div>
              </div>

              {/* Google Drive Zero-Knowledge Auto-Sync */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3.5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Cloud className="w-4 h-4 text-indigo-500 shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold">
                        Google Drive Auto-Sync (Item-Level Merge)
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                        {gdrive?.connected
                          ? `${gdrive.account_email ?? "Connected"} · Last synced: ${formatSyncTime(gdrive.last_synced_at)}`
                          : "Sync encrypted .pmvault automatically across PC & Android"}
                      </div>
                    </div>
                  </div>
                  {gdrive?.connected && (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-emerald-100 dark:bg-emerald-950 text-emerald-700 dark:text-emerald-300 shrink-0">
                      Connected
                    </span>
                  )}
                </div>

                <div className="space-y-2">
                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                      Google OAuth Client ID (Desktop App)
                    </label>
                    <input
                      type="text"
                      value={gdClientId}
                      onChange={(e) => setGdClientId(e.target.value)}
                      placeholder="1234567890-xxxx.apps.googleusercontent.com"
                      className={`${inputClass} font-mono`}
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div className="space-y-1">
                      <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                        Client Secret (Desktop OAuth)
                      </label>
                      <input
                        type="password"
                        value={gdClientSecret}
                        onChange={(e) => setGdClientSecret(e.target.value)}
                        autoComplete="off"
                        placeholder={
                          gdrive?.has_client_secret
                            ? "Saved (leave blank to keep)"
                            : "GOCSPX-..."
                        }
                        className={`${inputClass} font-mono`}
                      />
                    </div>

                    <div className="space-y-1">
                      <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                        Drive Vault Filename
                      </label>
                      <input
                        type="text"
                        value={gdFilename}
                        onChange={(e) => setGdFilename(e.target.value)}
                        placeholder="personal.pmvault"
                        className={`${inputClass} font-mono`}
                      />
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="block text-[11px] font-medium text-zinc-600 dark:text-zinc-400">
                      Proxy URL (optional — e.g. v2rayNG / Clash local HTTP or SOCKS5 port)
                    </label>
                    <input
                      type="text"
                      value={gdProxyUrl}
                      onChange={(e) => setGdProxyUrl(e.target.value)}
                      placeholder="http://127.0.0.1:10809 or socks5h://127.0.0.1:10808 (blank = auto)"
                      className={`${inputClass} font-mono`}
                    />
                  </div>

                  <label className="flex items-center justify-between gap-2 pt-1 cursor-pointer">
                    <span className="text-[11px] text-zinc-600 dark:text-zinc-300">
                      Auto-sync on unlock and after every save/delete
                    </span>
                    <input
                      type="checkbox"
                      checked={gdAutoSync}
                      onChange={(e) => setGdAutoSync(e.target.checked)}
                      className="w-4 h-4 accent-indigo-600 shrink-0"
                    />
                  </label>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={handleSaveGDriveConfig}
                    disabled={gdSaving}
                    className="px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-[11px] font-medium cursor-pointer disabled:opacity-60"
                  >
                    {gdSaving ? "Saving..." : "Save Config"}
                  </button>

                  {gdrive?.connected ? (
                    <>
                      <button
                        type="button"
                        onClick={() => handleSyncGDriveNow()}
                        disabled={gdSyncing}
                        className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-[11px] font-medium cursor-pointer"
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 ${gdSyncing ? "animate-spin" : ""}`}
                        />
                        <span>{gdSyncing ? "Syncing..." : "Sync Now"}</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleDisconnectGDrive}
                        className="ml-auto flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] text-zinc-500 hover:text-red-500 hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
                      >
                        <Unlink className="w-3.5 h-3.5" />
                        <span>Disconnect</span>
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      onClick={handleConnectGDrive}
                      disabled={gdConnecting}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-[11px] font-medium cursor-pointer"
                    >
                      {gdConnecting ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Cloud className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {gdConnecting ? "Waiting for browser..." : "Connect Google Drive"}
                      </span>
                    </button>
                  )}
                </div>

                {(gdShowManual || gdConnecting) && !gdrive?.connected && (
                  <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 space-y-1.5">
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      Browser didn&apos;t return automatically? Paste the redirected <span className="font-mono">127.0.0.1</span> URL or code here:
                    </p>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        value={gdManualInput}
                        onChange={(e) => setGdManualInput(e.target.value)}
                        placeholder="http://127.0.0.1:.../oauth2callback?..."
                        className={`${inputClass} font-mono`}
                      />
                      <button
                        type="button"
                        onClick={handleCompleteManualGDrive}
                        disabled={gdVerifyingManual || !gdManualInput.trim()}
                        className="px-3 py-1.5 rounded-lg bg-zinc-800 dark:bg-zinc-700 disabled:opacity-60 text-white text-xs font-medium shrink-0 cursor-pointer"
                      >
                        {gdVerifyingManual ? "..." : "Verify"}
                      </button>
                    </div>
                  </div>
                )}

                {gdNeedsPassword && (
                  <div className="pt-2 border-t border-zinc-200 dark:border-zinc-800 space-y-2">
                    <p className="text-[11px] text-amber-600 dark:text-amber-400">
                      Enter the remote vault&apos;s master password to decrypt and merge the rotated key:
                    </p>
                    <div className="flex gap-2">
                      <input
                        type="password"
                        value={gdSyncPw}
                        onChange={(e) => setGdSyncPw(e.target.value)}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="Remote master password"
                        className={inputClass}
                      />
                      <button
                        type="button"
                        onClick={() => handleSyncGDriveNow(gdSyncPw)}
                        disabled={gdSyncing || !gdSyncPw}
                        className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-60 text-white text-xs font-medium shrink-0 cursor-pointer"
                      >
                        {gdSyncing ? "Merging..." : "Merge"}
                      </button>
                    </div>
                  </div>
                )}

                {gdError && (
                  <p className="text-[11px] text-red-600 dark:text-red-400">{gdError}</p>
                )}

                <p className="text-[10px] text-zinc-400 dark:text-zinc-500 leading-relaxed">
                  Zero-knowledge: only your locally encrypted <span className="font-mono">.pmvault</span> ciphertext is stored in <span className="font-mono">Google Drive / VaultKey/</span> using minimal <span className="font-mono">drive.file</span> permission.
                </p>
              </div>

              {/* External sync status */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 p-3.5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-medium">
                    {syncStatus?.modified ? (
                      <>
                        <AlertTriangle className="w-4 h-4 text-amber-500" />
                        <span className="text-amber-700 dark:text-amber-400">
                          Disk file was updated externally (e.g. cloud sync)
                        </span>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                        <span>In sync with file on disk</span>
                      </>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={handleCheckSync}
                    disabled={checkingSync}
                    className="flex items-center gap-1 px-2.5 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-[11px] cursor-pointer"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${checkingSync ? "animate-spin" : ""}`}
                    />
                    Check
                  </button>
                </div>

                {syncStatus?.modified && (
                  <form
                    onSubmit={handleReloadFromDisk}
                    className="space-y-2 pt-2 border-t border-zinc-200 dark:border-zinc-800"
                  >
                    <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                      Enter your master password to reload the latest synced copy from disk:
                    </p>
                    <div className="flex gap-2">
                      <input
                        type="password"
                        value={reloadPw}
                        onChange={(e) => setReloadPw(e.target.value)}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="Master password"
                        className={inputClass}
                      />
                      <button
                        type="submit"
                        disabled={reloading}
                        className="px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium shrink-0 cursor-pointer"
                      >
                        {reloading ? "Loading..." : "Reload"}
                      </button>
                    </div>
                  </form>
                )}

                {syncError && (
                  <p className="text-xs text-red-600 dark:text-red-400">{syncError}</p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
