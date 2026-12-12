import { useEffect, useState } from "react";
import {
  ShieldCheck,
  FolderOpen,
  PlusCircle,
  Eye,
  EyeOff,
  Sun,
  Moon,
  Monitor,
  Loader2,
  AlertTriangle,
  Clock,
  Trash2,
  ArrowRight,
  HardDrive,
  Upload,
  Cloud,
  CloudDownload,
  CheckCircle2,
  Unlink,
} from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type {
  GDriveStatus,
  RecentVault,
  StrengthReport,
  VaultStatus,
} from "../../lib/types";
import type { ThemeMode } from "../../lib/theme";
import { StrengthMeter } from "../../components/PasswordDisplay";

interface UnlockScreenProps {
  themeMode: ThemeMode;
  onCycleTheme: () => void;
  onUnlocked: (status: VaultStatus) => void;
}

export function UnlockScreen({
  themeMode,
  onCycleTheme,
  onUnlocked,
}: UnlockScreenProps) {
  const [tab, setTab] = useState<"unlock" | "create">("unlock");
  const [isMobile, setIsMobile] = useState(false);
  const [recentVaults, setRecentVaults] = useState<RecentVault[]>([]);
  const [vaultPath, setVaultPath] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [strength, setStrength] = useState<StrengthReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  // Import & Google Drive onboarding state
  const [importingVault, setImportingVault] = useState(false);
  const [driveOpen, setDriveOpen] = useState(false);
  const [driveStatus, setDriveStatus] = useState<GDriveStatus | null>(null);
  const [driveClientId, setDriveClientId] = useState("");
  const [driveClientSecret, setDriveClientSecret] = useState("");
  const [driveFilename, setDriveFilename] = useState("personal.pmvault");
  const [driveProxyUrl, setDriveProxyUrl] = useState("");
  const [driveBusy, setDriveBusy] = useState(false);
  const [manualVerifying, setManualVerifying] = useState(false);
  const [showManualCallback, setShowManualCallback] = useState(false);
  const [manualCallbackInput, setManualCallbackInput] = useState("");

  const refreshRecent = async (selectPath?: string) => {
    try {
      const list = await api.listRecentVaults();
      setRecentVaults(list);
      if (selectPath) {
        setVaultPath(selectPath);
        setTab("unlock");
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    let mobileFlag = false;
    let pendingDriveFlag = false;
    Promise.all([
      api
        .getPlatformInfo()
        .then((info) => {
          mobileFlag = info.is_mobile;
          setIsMobile(info.is_mobile);
        })
        .catch(() => {}),
      api
        .getGDriveStatus()
        .then((st) => {
          setDriveStatus(st);
          setDriveClientId(st.client_id);
          setDriveFilename(st.remote_filename || "personal.pmvault");
          setDriveProxyUrl(st.proxy_url || "");
          if (st.has_pending_oauth && !st.connected) {
            pendingDriveFlag = true;
            setTab("unlock");
            setDriveOpen(true);
            setShowManualCallback(true);
            setInfoMsg(
              "Google sign-in is waiting — paste the redirected 127.0.0.1 URL below and tap Verify.",
            );
          }
        })
        .catch(() => {}),
    ]).finally(() => {
      api
        .listRecentVaults()
        .then((list) => {
          setRecentVaults(list);
          const firstExisting = list.find((v) => v.exists);
          if (firstExisting) {
            setVaultPath(firstExisting.path);
            setTab("unlock");
          } else if (!pendingDriveFlag) {
            setTab("create");
            if (mobileFlag) {
              setVaultPath("personal.pmvault");
            }
          }
        })
        .catch(() => {
          if (!pendingDriveFlag) {
            setTab("create");
            if (mobileFlag) {
              setVaultPath("personal.pmvault");
            }
          }
        });
    });
  }, []);

  useEffect(() => {
    if (tab !== "create" || !password) {
      setStrength(null);
      return;
    }
    let active = true;
    api
      .checkPasswordStrength(password)
      .then((rep) => {
        if (active) setStrength(rep);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [tab, password]);

  const handleBrowse = async () => {
    setError(null);
    setInfoMsg(null);
    try {
      const picked =
        tab === "unlock"
          ? await api.pickOpenVaultPath()
          : await api.pickCreateVaultPath();
      if (picked) setVaultPath(picked);
    } catch (err) {
      setError(parseVaultError(err).message);
    }
  };

  const handleImportVault = async () => {
    setError(null);
    setInfoMsg(null);
    setImportingVault(true);
    try {
      const importedPath = await api.importVaultFile();
      if (importedPath) {
        await refreshRecent(importedPath);
        setInfoMsg("Vault imported into VaultKey storage. Enter your master password to unlock.");
      }
    } catch (err) {
      setError(parseVaultError(err).message);
    } finally {
      setImportingVault(false);
    }
  };

  const handleConnectDrive = async () => {
    setError(null);
    setInfoMsg(null);
    if (!driveClientId.trim()) {
      setError("Enter your Google OAuth Client ID first.");
      return;
    }
    setDriveBusy(true);
    try {
      const st = await api.startGDriveAuth(
        driveClientId.trim(),
        driveClientSecret.trim() ? driveClientSecret.trim() : null,
        driveFilename.trim() || "personal.pmvault",
        driveProxyUrl.trim(),
      );
      setDriveStatus(st);
      setDriveClientSecret("");
      setShowManualCallback(false);
      setManualCallbackInput("");
      setInfoMsg("Connected to Google Drive. Click Download Vault to fetch your encrypted file.");
    } catch (err) {
      const latest = await api.getGDriveStatus().catch(() => null);
      if (latest?.connected) {
        setDriveStatus(latest);
        setShowManualCallback(false);
        setInfoMsg("Connected to Google Drive. Click Download Vault to fetch your encrypted file.");
      } else {
        setError(parseVaultError(err).message);
        setShowManualCallback(true);
      }
    } finally {
      setDriveBusy(false);
    }
  };

  const handleCompleteManualAuth = async () => {
    setError(null);
    setInfoMsg(null);
    setManualVerifying(true);
    try {
      const st = await api.completeGDriveAuthManual(
        manualCallbackInput,
        driveProxyUrl.trim(),
      );
      setDriveStatus(st);
      setDriveClientSecret("");
      setManualCallbackInput("");
      setShowManualCallback(false);
      setDriveBusy(false);
      setInfoMsg("Connected to Google Drive!");
    } catch (err) {
      setError(parseVaultError(err).message);
    } finally {
      setManualVerifying(false);
    }
  };

  const handlePullFromDrive = async () => {
    setError(null);
    setInfoMsg(null);
    setDriveBusy(true);
    try {
      const localPath = await api.pullVaultFromGDrive();
      const st = await api.getGDriveStatus();
      setDriveStatus(st);
      await refreshRecent(localPath);
      setDriveOpen(false);
      setInfoMsg("Downloaded encrypted vault from Google Drive. Enter your master password to unlock.");
    } catch (err) {
      setError(parseVaultError(err).message);
    } finally {
      setDriveBusy(false);
    }
  };

  const handleDisconnectDrive = async () => {
    setError(null);
    setInfoMsg(null);
    try {
      const st = await api.disconnectGDrive();
      setDriveStatus(st);
    } catch (err) {
      setError(parseVaultError(err).message);
    }
  };

  const handleRemoveRecent = async (path: string, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      const next = await api.deleteRecentVault(path);
      setRecentVaults(next);
      if (vaultPath === path) setVaultPath("");
    } catch {
      // ignore
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!vaultPath.trim()) {
      setError(
        tab === "unlock"
          ? "Please select a .pmvault file to unlock."
          : "Please choose where to save your new .pmvault file.",
      );
      return;
    }
    if (!password) {
      setError("Please enter your master password.");
      return;
    }
    if (tab === "create") {
      if (!password.trim()) {
        setError("Master password cannot be whitespace only.");
        return;
      }
      if (Array.from(password).length < 8) {
        setError("Master password should be at least 8 characters.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Master passwords do not match.");
        return;
      }
    }

    setBusy(true);
    try {
      const status =
        tab === "unlock"
          ? await api.unlockVault(vaultPath.trim(), password)
          : await api.createVault(vaultPath.trim(), password);
      setPassword("");
      setConfirmPassword("");
      onUnlocked(status);
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "VAULT_ALREADY_EXISTS") {
        setError(
          "A vault file already exists at this location. Choose another name or switch to Unlock Vault.",
        );
      } else {
        setError(parsed.message);
      }
    } finally {
      setBusy(false);
    }
  };

  const ThemeIcon =
    themeMode === "light" ? Sun : themeMode === "dark" ? Moon : Monitor;

  return (
    <div className="min-h-screen flex flex-col items-center justify-center p-6 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100">
      <button
        type="button"
        onClick={onCycleTheme}
        title={`Theme: ${themeMode}`}
        className="fixed top-4 right-4 flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
      >
        <ThemeIcon className="w-3.5 h-3.5" />
        <span className="capitalize">{themeMode}</span>
      </button>

      <div className="w-full max-w-md">
        {/* Brand header */}
        <div className="flex flex-col items-center text-center mb-6">
          <div className="p-3 rounded-2xl bg-indigo-600 text-white shadow-sm mb-3">
            <ShieldCheck className="w-7 h-7" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight">VaultKey</h1>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 mt-1">
            Zero-Knowledge · Local-First · Cross-Platform
          </p>
        </div>

        {/* Main Card */}
        <div className="rounded-2xl border border-zinc-200/80 dark:border-zinc-800 bg-white dark:bg-zinc-900/80 shadow-sm overflow-hidden">
          {/* Mode Tabs */}
          <div className="grid grid-cols-2 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900">
            <button
              type="button"
              onClick={() => {
                setTab("unlock");
                setError(null);
              }}
              className={`flex items-center justify-center gap-2 py-3 text-xs font-medium transition-colors cursor-pointer ${
                tab === "unlock"
                  ? "bg-white dark:bg-zinc-900 text-indigo-600 dark:text-indigo-400 border-b-2 border-indigo-600 dark:border-indigo-400"
                  : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
              }`}
            >
              <FolderOpen className="w-3.5 h-3.5" />
              Unlock Vault
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("create");
                setError(null);
                setVaultPath(isMobile ? "personal.pmvault" : "");
              }}
              className={`flex items-center justify-center gap-2 py-3 text-xs font-medium transition-colors cursor-pointer ${
                tab === "create"
                  ? "bg-white dark:bg-zinc-900 text-indigo-600 dark:text-indigo-400 border-b-2 border-indigo-600 dark:border-indigo-400"
                  : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
              }`}
            >
              <PlusCircle className="w-3.5 h-3.5" />
              Create New Vault
            </button>
          </div>

          <form onSubmit={handleSubmit} className="p-6 space-y-4">
            {/* Recent Vaults (in unlock mode) */}
            {tab === "unlock" && recentVaults.length > 0 && (
              <div className="space-y-1.5">
                <label className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
                  <Clock className="w-3 h-3" />
                  Recent Vaults
                </label>
                <div className="space-y-1 max-h-32 overflow-y-auto">
                  {recentVaults.map((rv) => {
                    const selected = vaultPath === rv.path;
                    return (
                      <div
                        key={rv.path}
                        onClick={() => {
                          setVaultPath(rv.path);
                          setError(null);
                        }}
                        className={`group flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-left cursor-pointer transition-colors ${
                          selected
                            ? "border-indigo-500/60 bg-indigo-50/70 dark:bg-indigo-950/40"
                            : "border-zinc-200/80 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/60"
                        }`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <HardDrive className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
                            <span className="text-xs font-medium truncate">
                              {rv.name}
                            </span>
                            {!rv.exists && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-100 dark:bg-amber-950 text-amber-700 dark:text-amber-400">
                                Missing
                              </span>
                            )}
                          </div>
                          <p className="text-[11px] text-zinc-400 dark:text-zinc-500 truncate mt-0.5">
                            {rv.path}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={(e) => handleRemoveRecent(rv.path, e)}
                          className="opacity-0 group-hover:opacity-100 p-1 rounded text-zinc-400 hover:text-red-500 transition-opacity cursor-pointer"
                          title="Remove from recent list"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Vault File Path / Mobile Vault Name */}
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                {tab === "unlock"
                  ? "Vault File (.pmvault)"
                  : isMobile
                    ? "Vault Name (.pmvault)"
                    : "Save Location (.pmvault)"}
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={vaultPath}
                  onChange={(e) => setVaultPath(e.target.value)}
                  placeholder={
                    tab === "unlock"
                      ? isMobile
                        ? "Select a recent vault above..."
                        : "Select your .pmvault file..."
                      : isMobile
                        ? "personal.pmvault"
                        : "Click Browse to choose save location..."
                  }
                  className="flex-1 min-w-0 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500/40 focus:border-indigo-500"
                />
                {!isMobile && (
                  <button
                    type="button"
                    onClick={handleBrowse}
                    className="px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-700 text-xs font-medium shrink-0 transition-colors cursor-pointer"
                  >
                    Browse
                  </button>
                )}
              </div>

              {/* Quick Import .pmvault & Google Drive Pull actions (available on both Mobile & Desktop) */}
              {tab === "unlock" && (
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={handleImportVault}
                    disabled={importingVault}
                    className="flex-1 min-w-[130px] flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-700 text-[11px] font-medium transition-colors cursor-pointer disabled:opacity-60"
                  >
                    {importingVault ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-500" />
                    ) : (
                      <Upload className="w-3.5 h-3.5 text-indigo-500" />
                    )}
                    <span>Import .pmvault</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setDriveOpen((v) => !v)}
                    className={`flex-1 min-w-[130px] flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                      driveOpen || driveStatus?.connected
                        ? "border-indigo-500/50 bg-indigo-50/70 dark:bg-indigo-950/40 text-indigo-700 dark:text-indigo-300"
                        : "border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-700"
                    }`}
                  >
                    <Cloud className="w-3.5 h-3.5" />
                    <span>
                      {driveStatus?.connected
                        ? "Google Drive (Connected)"
                        : "Pull from Google Drive"}
                    </span>
                  </button>
                </div>
              )}

              {/* Collapsible Google Drive Onboarding Panel */}
              {tab === "unlock" && driveOpen && (
                <div className="mt-2 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-950/70 p-3 space-y-2.5 text-xs">
                  {driveStatus?.connected ? (
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                          <span className="text-[11px] font-medium truncate">
                            {driveStatus.account_email ?? "Google Drive connected"}
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={handleDisconnectDrive}
                          className="flex items-center gap-1 text-[11px] text-zinc-500 hover:text-red-500 cursor-pointer shrink-0"
                        >
                          <Unlink className="w-3 h-3" />
                          Disconnect
                        </button>
                      </div>
                      <button
                        type="button"
                        onClick={handlePullFromDrive}
                        disabled={driveBusy}
                        className="w-full flex items-center justify-center gap-1.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white text-xs font-medium cursor-pointer"
                      >
                        {driveBusy ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <CloudDownload className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {driveBusy
                            ? "Downloading..."
                            : `Download ${driveStatus.remote_filename}`}
                        </span>
                      </button>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <p className="text-[11px] text-zinc-500 dark:text-zinc-400 leading-relaxed">
                        Sign in with your Google Cloud OAuth Desktop Client to pull your zero-knowledge encrypted vault from <span className="font-mono">VaultKey/</span>.
                      </p>
                      <input
                        type="text"
                        value={driveClientId}
                        onChange={(e) => setDriveClientId(e.target.value)}
                        placeholder="Google OAuth Client ID (*.apps.googleusercontent.com)"
                        className="w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-2.5 py-1.5 text-[11px] font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                      />
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <input
                          type="password"
                          value={driveClientSecret}
                          onChange={(e) => setDriveClientSecret(e.target.value)}
                          autoComplete="off"
                          placeholder={
                            driveStatus?.has_client_secret
                              ? "Client Secret (saved)"
                              : "Client Secret (Desktop OAuth)"
                          }
                          className="w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-2.5 py-1.5 text-[11px] font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                        />
                        <input
                          type="text"
                          value={driveFilename}
                          onChange={(e) => setDriveFilename(e.target.value)}
                          placeholder="personal.pmvault"
                          className="w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-2.5 py-1.5 text-[11px] font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                        />
                      </div>
                      <input
                        type="text"
                        value={driveProxyUrl}
                        onChange={(e) => setDriveProxyUrl(e.target.value)}
                        placeholder="Proxy URL (optional, e.g. http://127.0.0.1:10809 or socks5h://127.0.0.1:10808)"
                        className="w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-2.5 py-1.5 text-[11px] font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500/30"
                      />
                      <button
                        type="button"
                        onClick={handleConnectDrive}
                        disabled={driveBusy}
                        className="w-full flex items-center justify-center gap-1.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-xs font-medium cursor-pointer"
                      >
                        {driveBusy ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Cloud className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {driveBusy ? "Waiting for browser sign-in..." : "Connect Google Drive"}
                        </span>
                      </button>

                      {(showManualCallback || driveBusy) && (
                        <div className="pt-1.5 border-t border-zinc-200 dark:border-zinc-800 space-y-1.5">
                          <p className="text-[10px] text-zinc-500">
                            If the browser callback didn&apos;t return automatically, paste the redirected <span className="font-mono">127.0.0.1</span> URL or code below:
                          </p>
                          <div className="flex gap-1.5">
                            <input
                              type="text"
                              value={manualCallbackInput}
                              onChange={(e) => setManualCallbackInput(e.target.value)}
                              placeholder="http://127.0.0.1:.../oauth2callback?..."
                              className="flex-1 min-w-0 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-2 py-1 text-[11px] font-mono"
                            />
                            <button
                              type="button"
                              onClick={handleCompleteManualAuth}
                              disabled={manualVerifying || !manualCallbackInput.trim()}
                              className="px-2.5 py-1 rounded-lg bg-zinc-800 dark:bg-zinc-700 disabled:opacity-60 text-white text-[11px] font-medium cursor-pointer"
                            >
                              {manualVerifying ? "..." : "Verify"}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {tab === "create" && (
                <div className="space-y-1.5">
                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                    {isMobile
                      ? "Stored privately inside VaultKey's encrypted on-device storage. You can enable Google Drive sync in Settings."
                      : "Tip: Connect Google Drive in Settings for automatic cross-device item-level sync."}
                  </p>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-indigo-600 dark:text-indigo-400">
                    <span className="text-zinc-500 dark:text-zinc-400">
                      Already have a vault?
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setTab("unlock");
                        void handleImportVault();
                      }}
                      className="underline hover:text-indigo-500 cursor-pointer"
                    >
                      Import .pmvault
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setTab("unlock");
                        setDriveOpen(true);
                      }}
                      className="underline hover:text-indigo-500 cursor-pointer"
                    >
                      Pull from Google Drive
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Master Password */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Master Password
                </label>
                {capsLock && (
                  <span className="flex items-center gap-1 text-[11px] text-amber-600 dark:text-amber-400">
                    <AlertTriangle className="w-3 h-3" />
                    Caps Lock is on
                  </span>
                )}
              </div>
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyUp={(e) => setCapsLock(e.getModifierState("CapsLock"))}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={
                    tab === "unlock"
                      ? "Enter master password"
                      : "Create a strong master password"
                  }
                  autoFocus
                  className="w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 pl-3 pr-9 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500/40 focus:border-indigo-500"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 cursor-pointer"
                  aria-label="Toggle password visibility"
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
              {tab === "create" && <StrengthMeter report={strength} />}
            </div>

            {/* Confirm Password (create mode) */}
            {tab === "create" && (
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-700 dark:text-zinc-300">
                  Confirm Master Password
                </label>
                <input
                  type={showPassword ? "text" : "password"}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Re-enter master password"
                  className="w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500/40 focus:border-indigo-500"
                />
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Your master password cannot be recovered if forgotten—memorize it or store a paper backup.
                </p>
              </div>
            )}

            {/* Info banner */}
            {infoMsg && (
              <div className="flex items-start gap-2 rounded-lg border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50 dark:bg-emerald-950/40 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{infoMsg}</span>
              </div>
            )}

            {/* Error alert */}
            {error && (
              <div className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 px-3 py-2 text-xs text-red-700 dark:text-red-300">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white py-2.5 text-sm font-medium transition-colors cursor-pointer"
            >
              {busy ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>{tab === "unlock" ? "Unlocking..." : "Encrypting Vault..."}</span>
                </>
              ) : (
                <>
                  <span>{tab === "unlock" ? "Unlock Vault" : "Create & Open Vault"}</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>
        </div>

        <p className="text-center text-[11px] text-zinc-400 dark:text-zinc-500 mt-4">
          Protected with Argon2id (64 MiB) &amp; XChaCha20-Poly1305
        </p>
      </div>
    </div>
  );
}
