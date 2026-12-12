import {
  ShieldCheck,
  Layers,
  Star,
  KeyRound,
  FileText,
  Folder,
  Sparkles,
  Upload,
  Settings,
  Lock,
  Sun,
  Moon,
  Monitor,
  X,
  Cloud,
  RefreshCw,
} from "lucide-react";
import type { ItemSummary } from "../../lib/types";
import type { ThemeMode } from "../../lib/theme";

export type NavFilter =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "logins" }
  | { kind: "notes" }
  | { kind: "category"; name: string };

interface SidebarProps {
  vaultPath: string | null;
  items: ItemSummary[];
  filter: NavFilter;
  isMobile?: boolean;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
  onSelectFilter: (filter: NavFilter) => void;
  onOpenGenerator: () => void;
  onOpenImport: () => void;
  onOpenSettings: () => void;
  onSyncDrive?: () => void;
  driveConnected?: boolean;
  driveSyncing?: boolean;
  onLock: () => void;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
}

export function Sidebar({
  vaultPath,
  items,
  filter,
  isMobile = false,
  mobileOpen = false,
  onCloseMobile,
  onSelectFilter,
  onOpenGenerator,
  onOpenImport,
  onOpenSettings,
  onSyncDrive,
  driveConnected = false,
  driveSyncing = false,
  onLock,
  themeMode,
  onCycleTheme,
}: SidebarProps) {
  const vaultName = vaultPath
    ? vaultPath.split(/[\\/]/).pop() ?? "Vault"
    : "Vault";

  const counts = {
    all: items.length,
    favorites: items.filter((i) => i.favorite).length,
    logins: items.filter((i) => i.item_type === "login").length,
    notes: items.filter((i) => i.item_type === "note").length,
  };

  const categoryMap = new Map<string, number>();
  for (const item of items) {
    const cat = item.category?.trim();
    if (cat) {
      categoryMap.set(cat, (categoryMap.get(cat) ?? 0) + 1);
    }
  }
  const categories = Array.from(categoryMap.entries()).sort((a, b) =>
    a[0].localeCompare(b[0]),
  );

  const isSelected = (candidate: NavFilter) => {
    if (candidate.kind !== filter.kind) return false;
    if (candidate.kind === "category" && filter.kind === "category") {
      return candidate.name === filter.name;
    }
    return true;
  };

  const ThemeIcon =
    themeMode === "light" ? Sun : themeMode === "dark" ? Moon : Monitor;

  const navItemClass = (active: boolean) =>
    `w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
      active
        ? "bg-indigo-50 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300"
        : "text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/70 hover:text-zinc-900 dark:hover:text-zinc-100"
    }`;

  const selectAndClose = (nextFilter: NavFilter) => {
    onSelectFilter(nextFilter);
    onCloseMobile?.();
  };

  const navContent = (
    <aside className="w-64 md:w-56 h-full shrink-0 flex flex-col border-r border-zinc-200 dark:border-zinc-800 bg-zinc-100/95 md:bg-zinc-100/70 dark:bg-zinc-900 md:dark:bg-zinc-900/60 select-none">
      {/* Vault header */}
      <div className="px-3.5 py-3.5 border-b border-zinc-200/80 dark:border-zinc-800 flex items-center gap-2.5">
        <div className="p-1.5 rounded-lg bg-indigo-600 text-white shrink-0">
          <ShieldCheck className="w-4 h-4" />
        </div>
        <div className="min-w-0 flex-1">
          <div className="text-xs font-semibold truncate">VaultKey</div>
          <div
            className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate"
            title={vaultPath ?? undefined}
          >
            {vaultName}
          </div>
        </div>
        {onCloseMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="md:hidden p-1.5 rounded-lg text-zinc-500 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Navigation */}
      <div className="flex-1 overflow-y-auto px-2.5 py-3 space-y-5">
        <nav className="space-y-0.5">
          <button
            type="button"
            onClick={() => selectAndClose({ kind: "all" })}
            className={navItemClass(isSelected({ kind: "all" }))}
          >
            <span className="flex items-center gap-2">
              <Layers className="w-3.5 h-3.5" />
              All Items
            </span>
            <span className="text-[11px] opacity-70">{counts.all}</span>
          </button>

          <button
            type="button"
            onClick={() => selectAndClose({ kind: "favorites" })}
            className={navItemClass(isSelected({ kind: "favorites" }))}
          >
            <span className="flex items-center gap-2">
              <Star className="w-3.5 h-3.5" />
              Favorites
            </span>
            <span className="text-[11px] opacity-70">{counts.favorites}</span>
          </button>

          <button
            type="button"
            onClick={() => selectAndClose({ kind: "logins" })}
            className={navItemClass(isSelected({ kind: "logins" }))}
          >
            <span className="flex items-center gap-2">
              <KeyRound className="w-3.5 h-3.5" />
              Logins
            </span>
            <span className="text-[11px] opacity-70">{counts.logins}</span>
          </button>

          <button
            type="button"
            onClick={() => selectAndClose({ kind: "notes" })}
            className={navItemClass(isSelected({ kind: "notes" }))}
          >
            <span className="flex items-center gap-2">
              <FileText className="w-3.5 h-3.5" />
              Secure Notes
            </span>
            <span className="text-[11px] opacity-70">{counts.notes}</span>
          </button>
        </nav>

        {/* Categories */}
        {categories.length > 0 && (
          <div className="space-y-1">
            <div className="px-2.5 text-[10px] font-semibold uppercase tracking-wider text-zinc-400 dark:text-zinc-500">
              Categories
            </div>
            <div className="space-y-0.5">
              {categories.map(([name, count]) => (
                <button
                  key={name}
                  type="button"
                  onClick={() => selectAndClose({ kind: "category", name })}
                  className={navItemClass(isSelected({ kind: "category", name }))}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <Folder className="w-3.5 h-3.5 shrink-0" />
                    <span className="truncate">{name}</span>
                  </span>
                  <span className="text-[11px] opacity-70 shrink-0">{count}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Bottom utilities */}
      <div className="p-2.5 border-t border-zinc-200/80 dark:border-zinc-800 space-y-1">
        <button
          type="button"
          onClick={() => {
            onCloseMobile?.();
            onOpenGenerator();
          }}
          className="w-full flex items-center gap-2 px-2.5 py-2 md:py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/70 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors cursor-pointer"
        >
          <Sparkles className="w-3.5 h-3.5 text-indigo-500" />
          Password Generator
        </button>

        {!isMobile && (
          <button
            type="button"
            onClick={() => {
              onCloseMobile?.();
              onOpenImport();
            }}
            className="w-full flex items-center gap-2 px-2.5 py-2 md:py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/70 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5 text-emerald-500" />
            Import CSV
          </button>
        )}

        {driveConnected && onSyncDrive && (
          <button
            type="button"
            onClick={() => {
              onCloseMobile?.();
              onSyncDrive();
            }}
            disabled={driveSyncing}
            className="w-full flex items-center justify-between gap-2 px-2.5 py-2 md:py-1.5 rounded-lg text-xs font-medium text-indigo-700 dark:text-indigo-300 bg-indigo-50/70 dark:bg-indigo-950/40 hover:bg-indigo-100/80 dark:hover:bg-indigo-950/70 transition-colors cursor-pointer disabled:opacity-70"
          >
            <span className="flex items-center gap-2">
              <Cloud className="w-3.5 h-3.5 text-indigo-500" />
              {driveSyncing ? "Syncing Drive..." : "Sync Google Drive"}
            </span>
            <RefreshCw
              className={`w-3 h-3 text-indigo-500 ${driveSyncing ? "animate-spin" : ""}`}
            />
          </button>
        )}

        <button
          type="button"
          onClick={() => {
            onCloseMobile?.();
            onOpenSettings();
          }}
          className="w-full flex items-center gap-2 px-2.5 py-2 md:py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/70 hover:text-zinc-900 dark:hover:text-zinc-100 transition-colors cursor-pointer"
        >
          <Settings className="w-3.5 h-3.5 text-zinc-500" />
          Vault Settings
        </button>

        <div className="flex items-center gap-1 pt-1">
          <button
            type="button"
            onClick={onCycleTheme}
            title={`Theme: ${themeMode}`}
            className="flex-1 flex items-center justify-center gap-1.5 px-2 py-2 md:py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/70 transition-colors cursor-pointer"
          >
            <ThemeIcon className="w-3.5 h-3.5" />
            <span className="capitalize">{themeMode}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              onCloseMobile?.();
              onLock();
            }}
            title="Lock Vault (Ctrl+L)"
            className="flex-1 flex items-center justify-center gap-1.5 px-2 py-2 md:py-1.5 rounded-lg text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:bg-red-50 dark:hover:bg-red-950/50 hover:text-red-600 dark:hover:text-red-400 transition-colors cursor-pointer"
          >
            <Lock className="w-3.5 h-3.5" />
            Lock
          </button>
        </div>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden md:flex h-full shrink-0">{navContent}</div>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 flex md:hidden bg-black/45 backdrop-blur-[1px]"
          onClick={onCloseMobile}
        >
          <div className="h-full shadow-2xl" onClick={(e) => e.stopPropagation()}>
            {navContent}
          </div>
        </div>
      )}
    </>
  );
}
