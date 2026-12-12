import { useState } from "react";
import {
  Star,
  Pencil,
  Trash2,
  Copy,
  Check,
  Eye,
  EyeOff,
  Globe,
  Tag,
  KeyRound,
  FileText,
  Clock,
  ArrowLeft,
} from "lucide-react";
import type { VaultItem } from "../../lib/types";
import { ColoredPassword } from "../../components/PasswordDisplay";
import { TotpCard } from "../totp/TotpCard";

interface ItemDetailProps {
  item: VaultItem;
  onBack?: () => void;
  onEdit: () => void;
  onDelete: () => Promise<void>;
  onToggleFavorite: () => Promise<void>;
  onCopyField: (field: string, label: string) => Promise<boolean>;
  onNotify: (text: string, tone?: "success" | "error" | "info") => void;
}

function formatDate(unixSecs: number): string {
  if (!unixSecs) return "—";
  return new Date(unixSecs * 1000).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function ItemDetail({
  item,
  onBack,
  onEdit,
  onDelete,
  onToggleFavorite,
  onCopyField,
  onNotify,
}: ItemDetailProps) {
  const [showPassword, setShowPassword] = useState(false);
  const [revealedCustom, setRevealedCustom] = useState<Record<number, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const handleCopy = async (field: string, label: string) => {
    const ok = await onCopyField(field, label);
    if (!ok) return;
    setCopiedKey(field);
    setTimeout(() => {
      setCopiedKey((prev) => (prev === field ? null : prev));
    }, 1600);
  };

  return (
    <div className="flex-1 overflow-y-auto bg-zinc-50/50 dark:bg-zinc-950/60">
      <div className="max-w-2xl mx-auto p-4 md:p-6 space-y-5 md:space-y-6">
        {onBack && (
          <button
            type="button"
            onClick={onBack}
            className="md:hidden inline-flex items-center gap-1.5 text-xs font-medium text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to list</span>
          </button>
        )}
        {/* Header */}
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3.5 min-w-0">
            <div
              className={`w-11 h-11 rounded-xl flex items-center justify-center text-base font-semibold shrink-0 ${
                item.item_type === "note"
                  ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300"
                  : "bg-indigo-100 text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300"
              }`}
            >
              {item.item_type === "note" ? (
                <FileText className="w-5 h-5" />
              ) : (
                <KeyRound className="w-5 h-5" />
              )}
            </div>
            <div className="min-w-0">
              <h2 className="text-lg font-semibold tracking-tight truncate">
                {item.title}
              </h2>
              <div className="flex flex-wrap items-center gap-2 mt-0.5 text-xs text-zinc-500 dark:text-zinc-400">
                <span className="capitalize">
                  {item.item_type === "login" ? "Login" : "Secure Note"}
                </span>
                {item.category && (
                  <>
                    <span>·</span>
                    <span className="px-2 py-0.5 rounded-full bg-zinc-200/70 dark:bg-zinc-800 text-[11px]">
                      {item.category}
                    </span>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={onToggleFavorite}
              title={item.favorite ? "Remove from favorites" : "Add to favorites"}
              className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
            >
              <Star
                className={`w-4 h-4 ${
                  item.favorite
                    ? "text-amber-500 fill-amber-500"
                    : "text-zinc-400"
                }`}
              />
            </button>
            <button
              type="button"
              onClick={onEdit}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium transition-colors cursor-pointer"
            >
              <Pencil className="w-3.5 h-3.5" />
              Edit
            </button>
            {confirmDelete ? (
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={async () => {
                    await onDelete();
                    setConfirmDelete(false);
                  }}
                  className="px-2.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-medium cursor-pointer"
                >
                  Confirm
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmDelete(false)}
                  className="px-2 py-2 rounded-lg border border-zinc-200 dark:border-zinc-800 text-xs cursor-pointer"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                title="Delete item"
                className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 hover:bg-red-50 dark:hover:bg-red-950/50 text-zinc-400 hover:text-red-600 dark:hover:text-red-400 transition-colors cursor-pointer"
              >
                <Trash2 className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>

        {/* Login Fields */}
        {item.item_type === "login" && item.login && (
          <div className="rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 divide-y divide-zinc-100 dark:divide-zinc-800/80 overflow-hidden">
            {/* Username */}
            <div className="px-4 py-3 flex items-center justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-medium text-zinc-400 dark:text-zinc-500 uppercase tracking-wider">
                  Username
                </div>
                <div className="text-sm font-medium mt-0.5 break-all select-all">
                  {item.login.username || (
                    <span className="text-zinc-400 font-normal italic">None</span>
                  )}
                </div>
              </div>
              {item.login.username && (
                <button
                  type="button"
                  onClick={() => handleCopy("username", "Username")}
                  className="p-2 rounded-lg text-zinc-400 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                  title="Copy username"
                >
                  {copiedKey === "username" ? (
                    <Check className="w-4 h-4 text-emerald-500" />
                  ) : (
                    <Copy className="w-4 h-4" />
                  )}
                </button>
              )}
            </div>

            {/* Password */}
            <div className="px-4 py-3 flex items-center justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-medium text-zinc-400 dark:text-zinc-500 uppercase tracking-wider">
                  Password
                </div>
                <div className="text-sm mt-0.5">
                  {item.login.password ? (
                    <ColoredPassword
                      value={item.login.password}
                      masked={!showPassword}
                    />
                  ) : (
                    <span className="text-zinc-400 italic">None</span>
                  )}
                </div>
              </div>
              {item.login.password && (
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="p-2 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                    title={showPassword ? "Hide password" : "Reveal password"}
                  >
                    {showPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleCopy("password", "Password")}
                    className="p-2 rounded-lg text-zinc-400 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                    title="Copy password"
                  >
                    {copiedKey === "password" ? (
                      <Check className="w-4 h-4 text-emerald-500" />
                    ) : (
                      <Copy className="w-4 h-4" />
                    )}
                  </button>
                </div>
              )}
            </div>

            {/* Live 2FA TOTP Authenticator */}
            {item.login.totp && item.login.totp.secret.trim() !== "" && (
              <TotpCard itemId={item.id} onNotify={onNotify} />
            )}

            {/* Websites / URLs */}
            {item.login.urls.length > 0 && (
              <div className="px-4 py-3 space-y-1.5">
                <div className="text-[11px] font-medium text-zinc-400 dark:text-zinc-500 uppercase tracking-wider">
                  Websites
                </div>
                <div className="space-y-1">
                  {item.login.urls.map((url, idx) => (
                    <div
                      key={idx}
                      className="flex items-center gap-2 text-xs text-indigo-600 dark:text-indigo-400 break-all"
                    >
                      <Globe className="w-3.5 h-3.5 shrink-0 opacity-70" />
                      <span className="select-all">{url}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Custom Fields */}
        {item.custom_fields.length > 0 && (
          <div className="rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 divide-y divide-zinc-100 dark:divide-zinc-800/80 overflow-hidden">
            {item.custom_fields.map((cf, idx) => {
              const revealed = !cf.concealed || !!revealedCustom[idx];
              const fieldKey = `custom:${idx}`;
              return (
                <div
                  key={idx}
                  className="px-4 py-3 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-medium text-zinc-400 dark:text-zinc-500 uppercase tracking-wider">
                      {cf.label || "Custom Field"}
                    </div>
                    <div className="text-sm mt-0.5">
                      {cf.concealed ? (
                        <ColoredPassword value={cf.value} masked={!revealed} />
                      ) : (
                        <span className="break-all select-all">{cf.value}</span>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    {cf.concealed && (
                      <button
                        type="button"
                        onClick={() =>
                          setRevealedCustom((prev) => ({
                            ...prev,
                            [idx]: !prev[idx],
                          }))
                        }
                        className="p-2 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                      >
                        {revealed ? (
                          <EyeOff className="w-4 h-4" />
                        ) : (
                          <Eye className="w-4 h-4" />
                        )}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => handleCopy(fieldKey, cf.label || "Field")}
                      className="p-2 rounded-lg text-zinc-400 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                    >
                      {copiedKey === fieldKey ? (
                        <Check className="w-4 h-4 text-emerald-500" />
                      ) : (
                        <Copy className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Notes / Secure Note Content */}
        {(item.notes || item.item_type === "note") && (
          <div className="rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-4 space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-[11px] font-medium text-zinc-400 dark:text-zinc-500 uppercase tracking-wider">
                {item.item_type === "note" ? "Secure Content" : "Notes"}
              </div>
              {item.notes && (
                <button
                  type="button"
                  onClick={() => handleCopy("notes", "Notes")}
                  className="flex items-center gap-1 px-2 py-1 rounded-md text-[11px] text-zinc-500 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                >
                  {copiedKey === "notes" ? (
                    <Check className="w-3 h-3 text-emerald-500" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  Copy
                </button>
              )}
            </div>
            <pre className="text-xs font-mono whitespace-pre-wrap break-words leading-relaxed text-zinc-700 dark:text-zinc-300 select-all">
              {item.notes || "No content."}
            </pre>
          </div>
        )}

        {/* Tags */}
        {item.tags.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Tag className="w-3.5 h-3.5 text-zinc-400 mr-1" />
            {item.tags.map((tag) => (
              <span
                key={tag}
                className="px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-zinc-200/70 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-300"
              >
                #{tag}
              </span>
            ))}
          </div>
        )}

        {/* Timestamps */}
        <div className="flex items-center gap-4 text-[11px] text-zinc-400 dark:text-zinc-500 pt-2 border-t border-zinc-200/70 dark:border-zinc-800/70">
          <span className="flex items-center gap-1">
            <Clock className="w-3 h-3" />
            Updated {formatDate(item.updated_at)}
          </span>
          <span>Created {formatDate(item.created_at)}</span>
        </div>
      </div>
    </div>
  );
}
