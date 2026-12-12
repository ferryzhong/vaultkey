import { useEffect, useState } from "react";
import {
  Save,
  X,
  Plus,
  Trash2,
  Eye,
  EyeOff,
  Sparkles,
  Star,
  KeyRound,
  FileText,
  AlertTriangle,
} from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type {
  CustomField,
  ItemType,
  StrengthReport,
  VaultItem,
} from "../../lib/types";
import { StrengthMeter } from "../../components/PasswordDisplay";

interface ItemEditorProps {
  initialItem: VaultItem;
  isNew: boolean;
  onSave: (item: VaultItem, force?: boolean) => Promise<void>;
  onCancel: () => void;
  onOpenGenerator: (onPick: (password: string) => void) => void;
}

export function createBlankItem(itemType: ItemType): VaultItem {
  return {
    id: "",
    item_type: itemType,
    title: "",
    category: null,
    tags: [],
    favorite: false,
    notes: "",
    custom_fields: [],
    login:
      itemType === "login"
        ? { username: "", password: "", urls: [""], totp: null }
        : null,
    created_at: 0,
    updated_at: 0,
  };
}

export function ItemEditor({
  initialItem,
  isNew,
  onSave,
  onCancel,
  onOpenGenerator,
}: ItemEditorProps) {
  const [itemType, setItemType] = useState<ItemType>(initialItem.item_type);
  const [title, setTitle] = useState(initialItem.title);
  const [category, setCategory] = useState(initialItem.category ?? "");
  const [tagsText, setTagsText] = useState(initialItem.tags.join(", "));
  const [favorite, setFavorite] = useState(initialItem.favorite);
  const [username, setUsername] = useState(initialItem.login?.username ?? "");
  const [password, setPassword] = useState(initialItem.login?.password ?? "");
  const [showPassword, setShowPassword] = useState(false);
  const [urls, setUrls] = useState<string[]>(
    initialItem.login?.urls.length ? initialItem.login.urls : [""],
  );
  const [totpSecret, setTotpSecret] = useState(
    initialItem.login?.totp?.secret ?? "",
  );
  const [showTotpSecret, setShowTotpSecret] = useState(false);
  const [customFields, setCustomFields] = useState<CustomField[]>(
    initialItem.custom_fields,
  );
  const [notes, setNotes] = useState(initialItem.notes);
  const [strength, setStrength] = useState<StrengthReport | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflictDetected, setConflictDetected] = useState(false);

  useEffect(() => {
    if (itemType !== "login" || !password) {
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
  }, [itemType, password]);

  const buildPayload = (): VaultItem => {
    const cleanTags = tagsText
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const cleanUrls = urls.map((u) => u.trim()).filter(Boolean);
    const cleanCustom = customFields.filter(
      (f) => f.label.trim() || f.value.trim(),
    );
    const cleanTotp = totpSecret.trim();
    const normalizedInputSecret = cleanTotp
      .replace(/[\s-=]/g, "")
      .toUpperCase();
    const originalTotp = initialItem.login?.totp ?? null;
    const normalizedOrigSecret = (originalTotp?.secret ?? "")
      .replace(/[\s-=]/g, "")
      .toUpperCase();
    const preserveExistingTotpParams =
      originalTotp !== null && normalizedInputSecret === normalizedOrigSecret;

    return {
      id: initialItem.id,
      item_type: itemType,
      title: title.trim(),
      category: category.trim() || null,
      tags: cleanTags,
      favorite,
      notes,
      custom_fields: cleanCustom,
      login:
        itemType === "login"
          ? {
              username: username.trim(),
              password,
              urls: cleanUrls,
              totp: cleanTotp
                ? {
                    secret: cleanTotp,
                    digits: preserveExistingTotpParams ? originalTotp.digits : 6,
                    period: preserveExistingTotpParams ? originalTotp.period : 30,
                    algorithm: preserveExistingTotpParams
                      ? originalTotp.algorithm
                      : "SHA1",
                  }
                : null,
            }
          : null,
      created_at: initialItem.created_at,
      updated_at: initialItem.updated_at,
    };
  };

  const submitSave = async (force = false) => {
    setError(null);
    setConflictDetected(false);
    if (!title.trim()) {
      setError("Title is required.");
      return;
    }

    setSaving(true);
    try {
      await onSave(buildPayload(), force);
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "EXTERNAL_MODIFICATION") {
        setConflictDetected(true);
      }
      setError(parsed.message);
    } finally {
      setSaving(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitSave(false);
  };

  const inputClass =
    "w-full rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500/30 focus:border-indigo-500";

  return (
    <form
      onSubmit={handleSubmit}
      className="flex-1 flex flex-col overflow-hidden bg-zinc-50/50 dark:bg-zinc-950/60"
    >
      {/* Sticky Top Action Bar */}
      <div className="px-4 md:px-6 py-3 border-b border-zinc-200/80 dark:border-zinc-800 bg-white/80 dark:bg-zinc-900/70 backdrop-blur-sm flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center gap-2">
          <h2 className="text-sm font-semibold">
            {isNew ? "New Item" : "Edit Item"}
          </h2>
          {isNew && (
            <div className="flex items-center gap-1 ml-2 p-0.5 rounded-lg bg-zinc-100 dark:bg-zinc-800">
              <button
                type="button"
                onClick={() => setItemType("login")}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                  itemType === "login"
                    ? "bg-white dark:bg-zinc-900 text-indigo-600 dark:text-indigo-400 shadow-xs"
                    : "text-zinc-500"
                }`}
              >
                <KeyRound className="w-3 h-3" />
                Login
              </button>
              <button
                type="button"
                onClick={() => setItemType("note")}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer ${
                  itemType === "note"
                    ? "bg-white dark:bg-zinc-900 text-emerald-600 dark:text-emerald-400 shadow-xs"
                    : "text-zinc-500"
                }`}
              >
                <FileText className="w-3 h-3" />
                Secure Note
              </button>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setFavorite((f) => !f)}
            title="Toggle Favorite"
            className="p-2 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
          >
            <Star
              className={`w-4 h-4 ${
                favorite ? "text-amber-500 fill-amber-500" : "text-zinc-400"
              }`}
            />
          </button>
          <button
            type="button"
            onClick={onCancel}
            className="flex items-center gap-1 px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
            Cancel
          </button>
          <button
            type="submit"
            disabled={saving}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-xs font-medium cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" />
            {saving ? "Saving..." : "Save"}
          </button>
        </div>
      </div>

      {/* Form Body */}
      <div className="flex-1 overflow-y-auto">
        <div className="max-w-2xl mx-auto p-4 md:p-6 space-y-5">
          {error && (
            <div className="rounded-xl border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 p-3.5 space-y-2 text-xs text-red-700 dark:text-red-300">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
              {conflictDetected && (
                <div className="flex items-center gap-2 pl-6">
                  <button
                    type="button"
                    onClick={() => submitSave(true)}
                    className="px-2.5 py-1 rounded-md bg-red-600 hover:bg-red-500 text-white font-medium cursor-pointer"
                  >
                    Overwrite Disk File Anyway
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Core Identity */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="sm:col-span-2 space-y-1">
              <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                Title *
              </label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder={
                  itemType === "login"
                    ? "e.g. GitHub, Gmail, AWS Console"
                    : "e.g. Recovery Codes, API Keys, Passport"
                }
                autoFocus
                className={`${inputClass} text-sm font-medium`}
              />
            </div>

            <div className="space-y-1">
              <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                Category
              </label>
              <input
                type="text"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                placeholder="e.g. Work, Finance, Personal"
                className={inputClass}
              />
            </div>

            <div className="space-y-1">
              <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                Tags (comma separated)
              </label>
              <input
                type="text"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="e.g. dev, cloud, 2fa"
                className={inputClass}
              />
            </div>
          </div>

          {/* Login-specific fields */}
          {itemType === "login" && (
            <div className="rounded-xl border border-zinc-200/80 dark:border-zinc-800 bg-white dark:bg-zinc-900/60 p-4 space-y-4">
              <div className="space-y-1">
                <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                  Username / Email
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="name@example.com"
                  className={inputClass}
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                    Password
                  </label>
                  <button
                    type="button"
                    onClick={() => onOpenGenerator((pwd) => setPassword(pwd))}
                    className="flex items-center gap-1 text-[11px] font-medium text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
                  >
                    <Sparkles className="w-3 h-3" />
                    Generate Strong Password
                  </button>
                </div>
                <div className="relative">
                  <input
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="Enter or generate password"
                    className={`${inputClass} font-mono pr-9`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 cursor-pointer"
                  >
                    {showPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
                <StrengthMeter report={strength} />
              </div>

              {/* URLs */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                    Websites
                  </label>
                  <button
                    type="button"
                    onClick={() => setUrls((prev) => [...prev, ""])}
                    className="flex items-center gap-1 text-[11px] text-zinc-500 hover:text-indigo-600 dark:hover:text-indigo-400 cursor-pointer"
                  >
                    <Plus className="w-3 h-3" />
                    Add URL
                  </button>
                </div>
                <div className="space-y-1.5">
                  {urls.map((url, idx) => (
                    <div key={idx} className="flex gap-1.5">
                      <input
                        type="text"
                        value={url}
                        onChange={(e) =>
                          setUrls((prev) =>
                            prev.map((u, i) => (i === idx ? e.target.value : u)),
                          )
                        }
                        placeholder="https://example.com"
                        className={inputClass}
                      />
                      {urls.length > 1 && (
                        <button
                          type="button"
                          onClick={() =>
                            setUrls((prev) => prev.filter((_, i) => i !== idx))
                          }
                          className="p-2 rounded-lg text-zinc-400 hover:text-red-500 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* TOTP Secret */}
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                    2FA TOTP Secret (Optional)
                  </label>
                  {initialItem.login?.totp &&
                    totpSecret.trim().replace(/[\s-=]/g, "").toUpperCase() ===
                      initialItem.login.totp.secret
                        .replace(/[\s-=]/g, "")
                        .toUpperCase() && (
                      <span className="text-[10px] font-mono text-zinc-400">
                        {initialItem.login.totp.digits} digits ·{" "}
                        {initialItem.login.totp.period}s ·{" "}
                        {initialItem.login.totp.algorithm}
                      </span>
                    )}
                </div>
                <div className="relative">
                  <input
                    type={showTotpSecret ? "text" : "password"}
                    value={totpSecret}
                    onChange={(e) => setTotpSecret(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="Base32 key (e.g. JBSWY3DPEHPK3PXP) or otpauth://totp/... URI"
                    className={`${inputClass} font-mono pr-9`}
                  />
                  <button
                    type="button"
                    onClick={() => setShowTotpSecret((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200 cursor-pointer"
                    aria-label="Toggle TOTP secret visibility"
                  >
                    {showTotpSecret ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Notes / Secure Note Content */}
          <div className="space-y-1">
            <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
              {itemType === "note" ? "Secure Content" : "Notes"}
            </label>
            <textarea
              rows={itemType === "note" ? 9 : 4}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={
                itemType === "note"
                  ? "Write recovery codes, API keys, license keys, or private notes..."
                  : "Additional notes, security questions, or recovery hints..."
              }
              className={`${inputClass} font-mono leading-relaxed resize-y`}
            />
          </div>

          {/* Custom Fields */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <label className="text-[11px] font-medium text-zinc-500 uppercase tracking-wider">
                Custom Fields
              </label>
              <button
                type="button"
                onClick={() =>
                  setCustomFields((prev) => [
                    ...prev,
                    { label: "", value: "", concealed: false },
                  ])
                }
                className="flex items-center gap-1 text-[11px] font-medium text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
              >
                <Plus className="w-3 h-3" />
                Add Field
              </button>
            </div>

            {customFields.length > 0 && (
              <div className="space-y-2">
                {customFields.map((cf, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap sm:flex-nowrap items-center gap-2 p-2.5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60"
                  >
                    <input
                      type="text"
                      value={cf.label}
                      onChange={(e) =>
                        setCustomFields((prev) =>
                          prev.map((f, i) =>
                            i === idx ? { ...f, label: e.target.value } : f,
                          ),
                        )
                      }
                      placeholder="Label (e.g. PIN)"
                      className={`${inputClass} sm:w-40`}
                    />
                    <input
                      type={cf.concealed ? "password" : "text"}
                      value={cf.value}
                      onChange={(e) =>
                        setCustomFields((prev) =>
                          prev.map((f, i) =>
                            i === idx ? { ...f, value: e.target.value } : f,
                          ),
                        )
                      }
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="Value"
                      className={`${inputClass} flex-1 font-mono`}
                    />
                    <label className="flex items-center gap-1 text-[11px] text-zinc-500 shrink-0 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={cf.concealed}
                        onChange={(e) =>
                          setCustomFields((prev) =>
                            prev.map((f, i) =>
                              i === idx
                                ? { ...f, concealed: e.target.checked }
                                : f,
                            ),
                          )
                        }
                        className="accent-indigo-600"
                      />
                      Hide
                    </label>
                    <button
                      type="button"
                      onClick={() =>
                        setCustomFields((prev) =>
                          prev.filter((_, i) => i !== idx),
                        )
                      }
                      className="p-1.5 rounded-lg text-zinc-400 hover:text-red-500 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </form>
  );
}
