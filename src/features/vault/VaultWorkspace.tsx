import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { ShieldCheck, KeyRound, FileText, AlertTriangle } from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type {
  GDriveStatus,
  ItemSummary,
  ItemType,
  VaultItem,
} from "../../lib/types";
import type { ThemeMode } from "../../lib/theme";
import { Sidebar, type NavFilter } from "./Sidebar";
import { ItemList } from "./ItemList";
import { ItemDetail } from "./ItemDetail";
import { ItemEditor, createBlankItem } from "./ItemEditor";
import { GeneratorModal } from "../generator/GeneratorModal";
import { SettingsModal } from "../settings/SettingsModal";
import { ImportModal } from "../import/ImportModal";

interface VaultWorkspaceProps {
  vaultPath: string | null;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
  onLocked: (silent?: boolean) => void;
  onNotify: (text: string, tone?: "success" | "error" | "info") => void;
}

export function VaultWorkspace({
  vaultPath,
  themeMode,
  onCycleTheme,
  onLocked,
  onNotify,
}: VaultWorkspaceProps) {
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [isMobile, setIsMobile] = useState(false);
  const [supportsContentProtection, setSupportsContentProtection] = useState(true);
  const [supportsClipboardExclusion, setSupportsClipboardExclusion] = useState(true);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [filter, setFilter] = useState<NavFilter>({ kind: "all" });
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedItem, setSelectedItem] = useState<VaultItem | null>(null);
  const [editingItem, setEditingItem] = useState<{
    item: VaultItem;
    isNew: boolean;
    sessionId: number;
  } | null>(null);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [generatorCallback, setGeneratorCallback] = useState<
    ((password: string) => void) | undefined
  >(undefined);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsInitialTab, setSettingsInitialTab] = useState<
    "security" | "password" | "sync"
  >("security");
  const [importOpen, setImportOpen] = useState(false);
  const [conflictAction, setConflictAction] = useState<{
    label: string;
    retryForce: () => Promise<void>;
  } | null>(null);
  const [gdriveStatus, setGdriveStatus] = useState<GDriveStatus | null>(null);
  const [driveSyncing, setDriveSyncing] = useState(false);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const lastTouchRef = useRef<number>(0);
  const editorSessionSeqRef = useRef<number>(1);
  const autoSyncTimerRef = useRef<number | null>(null);
  const gdriveStatusRef = useRef<GDriveStatus | null>(null);
  const selectedIdRef = useRef<string | null>(null);
  const driveSyncingRef = useRef<boolean>(false);
  const pendingResyncRef = useRef<boolean>(false);

  useEffect(() => {
    gdriveStatusRef.current = gdriveStatus;
  }, [gdriveStatus]);

  useEffect(() => {
    selectedIdRef.current = selectedId;
  }, [selectedId]);

  const openEditor = useCallback((item: VaultItem, isNew: boolean) => {
    editorSessionSeqRef.current += 1;
    setEditingItem({ item, isNew, sessionId: editorSessionSeqRef.current });
  }, []);

  const refreshItems = useCallback(async () => {
    try {
      const list = await api.listItems();
      list.sort((a, b) => {
        if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
        return a.title.localeCompare(b.title);
      });
      setItems(list);
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "NOT_UNLOCKED") {
        onLocked();
      } else {
        onNotify(parsed.message, "error");
      }
    }
  }, [onLocked, onNotify]);

  const runDriveSync = useCallback(
    async (silent: boolean) => {
      if (driveSyncingRef.current) {
        if (silent) {
          pendingResyncRef.current = true;
        }
        return;
      }
      driveSyncingRef.current = true;
      setDriveSyncing(true);
      try {
        const res = await api.syncGDriveNow(null);
        const st = await api.getGDriveStatus().catch(() => null);
        if (st) setGdriveStatus(st);
        if (res.merge_summary?.changed_local) {
          await refreshItems();
          const curId = selectedIdRef.current;
          if (curId) {
            api
              .getItem(curId)
              .then(setSelectedItem)
              .catch(() => {
                setSelectedId(null);
                setSelectedItem(null);
              });
          }
          onNotify(res.message, "info");
        } else if (!silent) {
          onNotify(res.message);
        }
      } catch (err) {
        const parsed = parseVaultError(err);
        if (parsed.code === "SYNC_PASSWORD_REQUIRED") {
          onNotify(
            "Remote vault password changed on another device — open Settings → Vault & Backup to merge",
            "info",
          );
          if (!silent) {
            setSettingsInitialTab("sync");
            setSettingsOpen(true);
          }
        } else if (!silent) {
          onNotify(parsed.message, "error");
        }
      } finally {
        driveSyncingRef.current = false;
        setDriveSyncing(false);
        if (pendingResyncRef.current) {
          pendingResyncRef.current = false;
          if (autoSyncTimerRef.current !== null) {
            window.clearTimeout(autoSyncTimerRef.current);
          }
          autoSyncTimerRef.current = window.setTimeout(() => {
            autoSyncTimerRef.current = null;
            void runDriveSync(true);
          }, 500);
        }
      }
    },
    [refreshItems, onNotify],
  );

  const scheduleAutoSync = useCallback(() => {
    const st = gdriveStatusRef.current;
    if (!st?.connected || !st.auto_sync) return;
    if (driveSyncingRef.current) {
      pendingResyncRef.current = true;
      return;
    }
    if (autoSyncTimerRef.current !== null) {
      window.clearTimeout(autoSyncTimerRef.current);
    }
    autoSyncTimerRef.current = window.setTimeout(() => {
      autoSyncTimerRef.current = null;
      void runDriveSync(true);
    }, 2000);
  }, [runDriveSync]);

  useEffect(() => {
    refreshItems();
    api
      .getPlatformInfo()
      .then((info) => {
        setIsMobile(info.is_mobile);
        setSupportsContentProtection(info.supports_content_protection);
        setSupportsClipboardExclusion(info.supports_clipboard_history_exclusion);
      })
      .catch(() => {});
    api
      .getGDriveStatus()
      .then((st) => {
        setGdriveStatus(st);
        if (st.connected && st.auto_sync) {
          void runDriveSync(true);
        }
      })
      .catch(() => {});

    return () => {
      pendingResyncRef.current = false;
      if (autoSyncTimerRef.current !== null) {
        window.clearTimeout(autoSyncTimerRef.current);
      }
    };
  }, [refreshItems, runDriveSync]);

  // Reset category filter if the last item in that category was deleted or recategorized
  useEffect(() => {
    if (
      filter.kind === "category" &&
      !items.some((i) => i.category?.trim() === filter.name)
    ) {
      setFilter({ kind: "all" });
    }
  }, [items, filter]);

  // Listen to backend clipboard auto-clear notifications
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    listen("clipboard:cleared", () => {
      onNotify("Clipboard cleared automatically", "info");
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      unlisten?.();
    };
  }, [onNotify]);

  // Throttled user activity heartbeat so active usage resets the inactivity auto-lock timer
  useEffect(() => {
    const touchThrottled = () => {
      const now = Date.now();
      if (now - lastTouchRef.current >= 15_000) {
        lastTouchRef.current = now;
        api.touchActivity().catch(() => {});
      }
    };
    const checkResumeLock = () => {
      if (document.visibilityState === "hidden") return;
      api
        .checkAutoLock()
        .then((locked) => {
          if (locked) {
            setItems([]);
            setSelectedId(null);
            setSelectedItem(null);
            setEditingItem(null);
            onLocked(true);
          }
        })
        .catch(() => {});
    };
    window.addEventListener("pointerdown", touchThrottled, { passive: true });
    window.addEventListener("keydown", touchThrottled, { passive: true });
    document.addEventListener("visibilitychange", checkResumeLock);
    window.addEventListener("focus", checkResumeLock);
    return () => {
      window.removeEventListener("pointerdown", touchThrottled);
      window.removeEventListener("keydown", touchThrottled);
      document.removeEventListener("visibilitychange", checkResumeLock);
      window.removeEventListener("focus", checkResumeLock);
    };
  }, [onLocked]);

  const loadItemDetail = useCallback(
    async (id: string) => {
      try {
        const full = await api.getItem(id);
        setSelectedId(id);
        setSelectedItem(full);
        setEditingItem(null);
      } catch (err) {
        onNotify(parseVaultError(err).message, "error");
      }
    },
    [onNotify],
  );

  const handleLock = useCallback(async () => {
    pendingResyncRef.current = false;
    if (autoSyncTimerRef.current !== null) {
      window.clearTimeout(autoSyncTimerRef.current);
      autoSyncTimerRef.current = null;
    }
    await api.lockVault();
    setItems([]);
    setSelectedId(null);
    setSelectedItem(null);
    setEditingItem(null);
    onLocked();
  }, [onLocked]);

  // Global keyboard shortcuts inside workspace (disabled while a modal is open)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (generatorOpen || settingsOpen || importOpen || conflictAction) return;
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const key = e.key.toLowerCase();
      if (key === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (key === "n") {
        e.preventDefault();
        openEditor(createBlankItem("login"), true);
      } else if (key === "l") {
        e.preventDefault();
        handleLock();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    handleLock,
    openEditor,
    generatorOpen,
    settingsOpen,
    importOpen,
    conflictAction,
  ]);

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (filter.kind === "favorites" && !item.favorite) return false;
      if (filter.kind === "logins" && item.item_type !== "login") return false;
      if (filter.kind === "notes" && item.item_type !== "note") return false;
      if (filter.kind === "category" && item.category !== filter.name) return false;

      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        (item.username?.toLowerCase().includes(q) ?? false) ||
        (item.primary_url?.toLowerCase().includes(q) ?? false) ||
        (item.category?.toLowerCase().includes(q) ?? false) ||
        item.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [items, filter, searchQuery]);

  const handleCreateNew = (type: ItemType) => {
    openEditor(createBlankItem(type), true);
  };

  const handleSaveItem = async (item: VaultItem, force = false) => {
    const saved = await api.saveItem(item, force);
    await refreshItems();
    setSelectedId(saved.id);
    setSelectedItem(saved);
    setEditingItem(null);
    onNotify("Item saved to encrypted vault");
    scheduleAutoSync();
  };

  const handleDeleteSelected = async (force = false) => {
    if (!selectedItem) return;
    const targetId = selectedItem.id;
    try {
      await api.deleteItem(targetId, force);
      setConflictAction(null);
      setSelectedId(null);
      setSelectedItem(null);
      await refreshItems();
      onNotify("Item deleted");
      scheduleAutoSync();
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "EXTERNAL_MODIFICATION") {
        setConflictAction({
          label: "delete this item",
          retryForce: () => handleDeleteSelected(true),
        });
      } else {
        onNotify(parsed.message, "error");
      }
    }
  };

  const handleToggleFavorite = async (force = false) => {
    if (!selectedItem) return;
    const targetId = selectedItem.id;
    try {
      const updated = await api.toggleFavorite(targetId, force);
      setConflictAction(null);
      setSelectedItem(updated);
      await refreshItems();
      scheduleAutoSync();
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "EXTERNAL_MODIFICATION") {
        setConflictAction({
          label: "update favorite status",
          retryForce: () => handleToggleFavorite(true),
        });
      } else {
        onNotify(parsed.message, "error");
      }
    }
  };

  const handleCopyField = async (
    field: string,
    label: string,
  ): Promise<boolean> => {
    if (!selectedItem) return false;
    try {
      const clearSecs = await api.copyItemSecret(selectedItem.id, field);
      onNotify(
        clearSecs > 0
          ? `${label} copied — clearing in ${clearSecs}s`
          : `${label} copied to clipboard`,
      );
      return true;
    } catch (err) {
      onNotify(parseVaultError(err).message, "error");
      return false;
    }
  };

  const handleQuickCopyPassword = async (
    summary: ItemSummary,
    e: React.MouseEvent,
  ) => {
    e.stopPropagation();
    try {
      const clearSecs = await api.copyItemSecret(summary.id, "password");
      onNotify(
        clearSecs > 0
          ? `Copied password for ${summary.title} — clearing in ${clearSecs}s`
          : `Copied password for ${summary.title}`,
      );
    } catch (err) {
      onNotify(parseVaultError(err).message, "error");
    }
  };

  const hasDetailPane = Boolean(editingItem || selectedItem);

  return (
    <div className="h-[100dvh] flex overflow-hidden bg-white dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100">
      <Sidebar
        vaultPath={vaultPath}
        items={items}
        filter={filter}
        isMobile={isMobile}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
        onSelectFilter={(nextFilter) => {
          setFilter(nextFilter);
          setSelectedId(null);
          setSelectedItem(null);
          setEditingItem(null);
        }}
        onOpenGenerator={() => {
          setGeneratorCallback(undefined);
          setGeneratorOpen(true);
        }}
        onOpenImport={() => setImportOpen(true)}
        onOpenSettings={() => {
          setSettingsInitialTab("security");
          setSettingsOpen(true);
        }}
        onSyncDrive={() => void runDriveSync(false)}
        driveConnected={Boolean(gdriveStatus?.connected)}
        driveSyncing={driveSyncing}
        onLock={handleLock}
        themeMode={themeMode}
        onCycleTheme={onCycleTheme}
      />

      <ItemList
        items={filteredItems}
        selectedId={editingItem ? null : selectedId}
        searchQuery={searchQuery}
        searchInputRef={searchInputRef}
        hiddenOnMobile={hasDetailPane}
        onOpenMenu={() => setMobileNavOpen(true)}
        onSearchChange={setSearchQuery}
        onSelect={loadItemDetail}
        onCreateNew={handleCreateNew}
        onQuickCopyPassword={handleQuickCopyPassword}
      />

      {/* Right Pane: Editor / Detail / Empty State */}
      {editingItem ? (
        <ItemEditor
          key={editingItem.sessionId}
          initialItem={editingItem.item}
          isNew={editingItem.isNew}
          onSave={handleSaveItem}
          onCancel={() => setEditingItem(null)}
          onOpenGenerator={(onPick) => {
            setGeneratorCallback(() => onPick);
            setGeneratorOpen(true);
          }}
        />
      ) : selectedItem ? (
        <ItemDetail
          key={selectedItem.id}
          item={selectedItem}
          onBack={() => {
            setSelectedId(null);
            setSelectedItem(null);
          }}
          onEdit={() => openEditor(selectedItem, false)}
          onDelete={() => handleDeleteSelected(false)}
          onToggleFavorite={() => handleToggleFavorite(false)}
          onCopyField={handleCopyField}
          onNotify={onNotify}
        />
      ) : (
        <div className="hidden md:flex flex-1 flex-col items-center justify-center p-8 text-center bg-zinc-50/50 dark:bg-zinc-950/60">
          <div className="p-3.5 rounded-2xl bg-zinc-100 dark:bg-zinc-900 border border-zinc-200 dark:border-zinc-800 mb-4">
            <ShieldCheck className="w-7 h-7 text-indigo-500" />
          </div>
          <h3 className="text-sm font-semibold text-zinc-700 dark:text-zinc-200">
            Select an item or create a new one
          </h3>
          <p className="text-xs text-zinc-500 dark:text-zinc-400 max-w-xs mt-1.5 leading-relaxed">
            Your vault is encrypted locally with Argon2id and XChaCha20-Poly1305.
          </p>
          <div className="flex items-center gap-2.5 mt-5">
            <button
              type="button"
              onClick={() => handleCreateNew("login")}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium transition-colors cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" />
              New Login
            </button>
            <button
              type="button"
              onClick={() => handleCreateNew("note")}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium transition-colors cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5 text-emerald-500" />
              New Secure Note
            </button>
          </div>
        </div>
      )}

      <GeneratorModal
        open={generatorOpen}
        onClose={() => setGeneratorOpen(false)}
        onUsePassword={generatorCallback}
        onNotify={onNotify}
      />

      <SettingsModal
        open={settingsOpen}
        isMobile={isMobile}
        supportsContentProtection={supportsContentProtection}
        supportsClipboardExclusion={supportsClipboardExclusion}
        initialTab={settingsInitialTab}
        vaultPath={vaultPath}
        onClose={() => setSettingsOpen(false)}
        onReloaded={async () => {
          setSelectedId(null);
          setSelectedItem(null);
          setEditingItem(null);
          setConflictAction(null);
          await refreshItems();
        }}
        onVaultMutated={scheduleAutoSync}
        onGDriveStatusChanged={setGdriveStatus}
        onNotify={onNotify}
      />

      <ImportModal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={async () => {
          await refreshItems();
          scheduleAutoSync();
        }}
        onOpenSyncSettings={() => {
          setImportOpen(false);
          setSettingsInitialTab("sync");
          setSettingsOpen(true);
        }}
        onNotify={onNotify}
      />

      {conflictAction && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 backdrop-blur-[2px] p-4"
          onClick={() => setConflictAction(null)}
        >
          <div
            className="w-full max-w-md rounded-2xl border border-amber-200 dark:border-amber-900/70 bg-white dark:bg-zinc-900 shadow-xl p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-xl bg-amber-100 dark:bg-amber-950 text-amber-600 dark:text-amber-400 shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div className="space-y-1">
                <h3 className="text-sm font-semibold">
                  Vault File Modified Externally
                </h3>
                <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed">
                  The vault file on disk changed outside VaultKey (e.g. via cloud sync) before we could {conflictAction.label}. Reload the latest synced copy or overwrite disk with your current session.
                </p>
              </div>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setConflictAction(null)}
                className="px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 text-xs font-medium hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  setConflictAction(null);
                  setSettingsInitialTab("sync");
                  setSettingsOpen(true);
                }}
                className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium cursor-pointer"
              >
                Reload From Disk
              </button>
              <button
                type="button"
                onClick={() => conflictAction.retryForce()}
                className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-medium cursor-pointer"
              >
                Overwrite Disk File
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
