import { useState } from "react";
import {
  Search,
  Plus,
  Star,
  KeyRound,
  FileText,
  Copy,
  Shield,
  X,
  Menu,
} from "lucide-react";
import type { ItemSummary, ItemType } from "../../lib/types";

interface ItemListProps {
  items: ItemSummary[];
  selectedId: string | null;
  searchQuery: string;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  hiddenOnMobile?: boolean;
  onOpenMenu?: () => void;
  onSearchChange: (q: string) => void;
  onSelect: (id: string) => void;
  onCreateNew: (type: ItemType) => void;
  onQuickCopyPassword: (item: ItemSummary, e: React.MouseEvent) => void;
}

const AVATAR_PALETTE = [
  "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300",
  "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300",
  "bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300",
  "bg-sky-100 text-sky-700 dark:bg-sky-950 dark:text-sky-300",
  "bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300",
  "bg-violet-100 text-violet-700 dark:bg-violet-950 dark:text-violet-300",
];

function avatarColor(title: string): string {
  let hash = 0;
  for (let i = 0; i < title.length; i++) {
    hash = (hash * 31 + title.charCodeAt(i)) | 0;
  }
  return AVATAR_PALETTE[Math.abs(hash) % AVATAR_PALETTE.length];
}

export function ItemList({
  items,
  selectedId,
  searchQuery,
  searchInputRef,
  hiddenOnMobile = false,
  onOpenMenu,
  onSearchChange,
  onSelect,
  onCreateNew,
  onQuickCopyPassword,
}: ItemListProps) {
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <section
      className={`${
        hiddenOnMobile ? "hidden md:flex" : "flex"
      } w-full md:w-72 shrink-0 flex-col border-r border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950`}
    >
      {/* Search + New Header */}
      <div className="p-3 border-b border-zinc-200/80 dark:border-zinc-800 flex items-center gap-2">
        {onOpenMenu && (
          <button
            type="button"
            onClick={onOpenMenu}
            aria-label="Open menu"
            className="md:hidden p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-900 shrink-0 cursor-pointer"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}
        <div className="relative flex-1">
          <Search className="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search vault..."
            className="w-full rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-900 pl-8 pr-7 py-2 md:py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchChange("")}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 cursor-pointer"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        <div className="relative">
          <button
            type="button"
            onClick={() => setMenuOpen((o) => !o)}
            title="New Item (Ctrl+N)"
            className="p-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white transition-colors cursor-pointer"
          >
            <Plus className="w-4 h-4" />
          </button>

          {menuOpen && (
            <>
              <div
                className="fixed inset-0 z-20"
                onClick={() => setMenuOpen(false)}
              />
              <div className="absolute right-0 mt-1.5 w-44 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-lg py-1 z-30">
                <button
                  type="button"
                  onClick={() => {
                    setMenuOpen(false);
                    onCreateNew("login");
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 text-xs text-left hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5 text-indigo-500" />
                  <span>New Login</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMenuOpen(false);
                    onCreateNew("note");
                  }}
                  className="w-full flex items-center gap-2.5 px-3 py-2 text-xs text-left hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                >
                  <FileText className="w-3.5 h-3.5 text-emerald-500" />
                  <span>New Secure Note</span>
                </button>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Scrollable list */}
      <div className="flex-1 overflow-y-auto p-2 space-y-1">
        {items.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-center px-4 py-12 text-zinc-400 dark:text-zinc-500">
            <KeyRound className="w-7 h-7 mb-2 opacity-40" />
            <p className="text-xs font-medium text-zinc-500 dark:text-zinc-400">
              {searchQuery ? "No matching items" : "No items yet"}
            </p>
            {!searchQuery && (
              <p className="text-[11px] mt-1">
                Click <span className="font-semibold">+</span> above to add your first login or secure note.
              </p>
            )}
          </div>
        ) : (
          items.map((item) => {
            const active = item.id === selectedId;
            const initial = (item.title.trim()[0] || "?").toUpperCase();
            return (
              <div
                key={item.id}
                onClick={() => onSelect(item.id)}
                className={`group flex items-center gap-2.5 px-2.5 py-2 rounded-xl cursor-pointer transition-colors ${
                  active
                    ? "bg-indigo-50 dark:bg-indigo-950/50 ring-1 ring-indigo-500/30"
                    : "hover:bg-zinc-100/80 dark:hover:bg-zinc-900"
                }`}
              >
                <div
                  className={`w-8 h-8 rounded-lg flex items-center justify-center text-xs font-semibold shrink-0 ${
                    item.item_type === "note"
                      ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300"
                      : avatarColor(item.title)
                  }`}
                >
                  {item.item_type === "note" ? (
                    <FileText className="w-4 h-4" />
                  ) : (
                    initial
                  )}
                </div>

                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs font-medium truncate">
                      {item.title}
                    </span>
                    {item.favorite && (
                      <Star className="w-3 h-3 text-amber-500 fill-amber-500 shrink-0" />
                    )}
                    {item.has_totp && (
                      <span
                        title="2FA TOTP configured"
                        className="text-indigo-500 shrink-0"
                      >
                        <Shield className="w-3 h-3" />
                      </span>
                    )}
                  </div>
                  <p className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                    {item.item_type === "login"
                      ? item.username || item.primary_url || "No username"
                      : item.category || "Secure Note"}
                  </p>
                </div>

                {item.item_type === "login" && (
                  <button
                    type="button"
                    onClick={(e) => onQuickCopyPassword(item, e)}
                    title="Quick copy password"
                    className="opacity-100 md:opacity-0 md:group-hover:opacity-100 p-2 md:p-1.5 rounded-lg text-zinc-400 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-white dark:hover:bg-zinc-800 transition-all cursor-pointer shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
