import { useState } from "react";
import {
  Upload,
  X,
  FileSpreadsheet,
  AlertTriangle,
  CheckCircle2,
  Shield,
  Loader2,
} from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type { ImportPreview } from "../../lib/types";

interface ImportModalProps {
  open: boolean;
  onClose: () => void;
  onImported: () => Promise<void>;
  onOpenSyncSettings: () => void;
  onNotify: (text: string, tone?: "success" | "error" | "info") => void;
}

export function ImportModal({
  open,
  onClose,
  onImported,
  onOpenSyncSettings,
  onNotify,
}: ImportModalProps) {
  const [csvPath, setCsvPath] = useState("");
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [skipDuplicates, setSkipDuplicates] = useState(true);
  const [category, setCategory] = useState("Imported");
  const [loading, setLoading] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflictDetected, setConflictDetected] = useState(false);

  if (!open) return null;

  const resetAndClose = () => {
    setCsvPath("");
    setPreview(null);
    setError(null);
    setConflictDetected(false);
    onClose();
  };

  const handlePickCsv = async () => {
    setError(null);
    setConflictDetected(false);
    try {
      const picked = await api.pickCsvFile();
      if (!picked) return;
      setCsvPath(picked);
      setLoading(true);
      const result = await api.previewCsvImport(picked);
      setPreview(result);
    } catch (err) {
      setPreview(null);
      setError(parseVaultError(err).message);
    } finally {
      setLoading(false);
    }
  };

  const handleCommit = async (force = false) => {
    if (!csvPath || !preview) return;
    setError(null);
    setConflictDetected(false);
    setCommitting(true);
    try {
      const res = await api.commitCsvImport(
        csvPath,
        skipDuplicates,
        category.trim() || null,
        force,
      );
      await onImported();
      onNotify(
        `Imported ${res.imported} login${res.imported === 1 ? "" : "s"}${
          res.skipped_duplicates > 0
            ? ` (${res.skipped_duplicates} duplicates skipped)`
            : ""
        }`,
      );
      resetAndClose();
    } catch (err) {
      const parsed = parseVaultError(err);
      if (parsed.code === "EXTERNAL_MODIFICATION") {
        setConflictDetected(true);
      }
      setError(parsed.message);
    } finally {
      setCommitting(false);
    }
  };

  const willImportCount = preview
    ? skipDuplicates
      ? preview.new_count
      : preview.new_count + preview.duplicate_count
    : 0;

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/40 backdrop-blur-[2px] p-4"
      onClick={resetAndClose}
    >
      <div
        className="w-full max-w-xl rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-xl overflow-hidden flex flex-col max-h-[85vh]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex items-center gap-2">
            <Upload className="w-4 h-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">Import Browser Passwords (CSV)</h2>
          </div>
          <button
            type="button"
            onClick={resetAndClose}
            className="p-1 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Content */}
        <div className="p-5 space-y-4 overflow-y-auto flex-1">
          {/* File picker area */}
          <div className="rounded-xl border border-dashed border-zinc-300 dark:border-zinc-700 bg-zinc-50/70 dark:bg-zinc-950/60 p-4 flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <FileSpreadsheet className="w-6 h-6 text-indigo-500 shrink-0" />
              <div className="min-w-0">
                <p className="text-xs font-medium truncate">
                  {csvPath ? csvPath.split(/[\\/]/).pop() : "Select Chrome, Edge, Brave, or Bitwarden CSV"}
                </p>
                <p className="text-[11px] text-zinc-500 dark:text-zinc-400 truncate mt-0.5">
                  {csvPath || "In Chrome/Edge: Settings → Passwords → Export passwords"}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handlePickCsv}
              disabled={loading}
              className="px-3 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-800 hover:bg-zinc-100 dark:hover:bg-zinc-700 text-xs font-medium shrink-0 cursor-pointer"
            >
              {loading ? "Parsing..." : csvPath ? "Change CSV" : "Browse CSV"}
            </button>
          </div>

          {error && (
            <div className="rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-3 py-2.5 space-y-2 text-xs text-red-700 dark:text-red-300">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
              {conflictDetected && (
                <div className="flex items-center gap-2 pl-6">
                  <button
                    type="button"
                    onClick={onOpenSyncSettings}
                    className="px-2.5 py-1 rounded-md bg-amber-600 hover:bg-amber-500 text-white font-medium cursor-pointer"
                  >
                    Reload From Disk
                  </button>
                  <button
                    type="button"
                    onClick={() => handleCommit(true)}
                    className="px-2.5 py-1 rounded-md bg-red-600 hover:bg-red-500 text-white font-medium cursor-pointer"
                  >
                    Overwrite Disk File Anyway
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Preview Results */}
          {preview && (
            <div className="space-y-3.5">
              {/* Summary pills */}
              <div className="grid grid-cols-3 gap-2 text-center">
                <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50/60 dark:bg-emerald-950/30 p-2.5">
                  <div className="text-base font-semibold text-emerald-700 dark:text-emerald-400">
                    {preview.new_count}
                  </div>
                  <div className="text-[11px] text-emerald-700/80 dark:text-emerald-400/80">
                    New Logins
                  </div>
                </div>
                <div className="rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50/60 dark:bg-amber-950/30 p-2.5">
                  <div className="text-base font-semibold text-amber-700 dark:text-amber-400">
                    {preview.duplicate_count}
                  </div>
                  <div className="text-[11px] text-amber-700/80 dark:text-amber-400/80">
                    Duplicates
                  </div>
                </div>
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-2.5">
                  <div className="text-base font-semibold text-zinc-600 dark:text-zinc-300">
                    {preview.skipped_count}
                  </div>
                  <div className="text-[11px] text-zinc-500">Skipped Empty</div>
                </div>
              </div>

              {/* Options */}
              <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={skipDuplicates}
                    onChange={(e) => setSkipDuplicates(e.target.checked)}
                    className="accent-indigo-600"
                  />
                  <span>Skip duplicate entries already in vault</span>
                </label>

                <div className="flex items-center gap-1.5">
                  <span className="text-zinc-500">Category:</span>
                  <input
                    type="text"
                    value={category}
                    onChange={(e) => setCategory(e.target.value)}
                    placeholder="Imported"
                    className="w-28 rounded-md border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 px-2 py-1 text-xs focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>

              {/* Preview Table */}
              <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                <div className="max-h-56 overflow-y-auto divide-y divide-zinc-100 dark:divide-zinc-800/80">
                  {preview.rows.slice(0, 100).map((row, idx) => (
                    <div
                      key={idx}
                      className={`px-3 py-2 flex items-center justify-between gap-3 text-xs ${
                        row.duplicate && skipDuplicates ? "opacity-50" : ""
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="font-medium truncate">{row.title}</span>
                          {row.has_totp && (
                            <Shield className="w-3 h-3 text-indigo-500 shrink-0" />
                          )}
                          {row.totp_invalid && (
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-100 dark:bg-red-950 text-red-600 dark:text-red-400 shrink-0">
                              Invalid 2FA
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-zinc-500 truncate">
                          {row.username || row.url || "—"}
                        </p>
                      </div>
                      <span
                        className={`text-[10px] font-medium px-2 py-0.5 rounded-full shrink-0 ${
                          row.duplicate
                            ? "bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-400"
                            : "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-400"
                        }`}
                      >
                        {row.duplicate ? "Duplicate" : "New"}
                      </span>
                    </div>
                  ))}
                  {preview.rows.length > 100 && (
                    <div className="px-3 py-2 text-center text-[11px] text-zinc-400">
                      + {preview.rows.length - 100} more entries...
                    </div>
                  )}
                </div>
              </div>

              {preview.invalid_totp_count > 0 && (
                <div className="flex items-start gap-2 rounded-lg border border-red-200/80 dark:border-red-900/60 bg-red-50/50 dark:bg-red-950/20 px-3 py-2 text-[11px] text-red-700 dark:text-red-300">
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>
                    {preview.invalid_totp_count} entr
                    {preview.invalid_totp_count === 1 ? "y has" : "ies have"} an unrecognized 2FA TOTP secret; login credentials will still import, but those invalid TOTP values will be omitted.
                  </span>
                </div>
              )}

              <div className="flex items-start gap-2 rounded-lg border border-amber-200/80 dark:border-amber-900/60 bg-amber-50/50 dark:bg-amber-950/20 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-300">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>
                  Security tip: Permanently delete the exported plaintext <code>.csv</code> file after importing into VaultKey.
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3.5 border-t border-zinc-200 dark:border-zinc-800 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={resetAndClose}
            className="px-3.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => handleCommit(false)}
            disabled={!preview || willImportCount === 0 || committing}
            className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-medium cursor-pointer"
          >
            {committing && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>
              {committing
                ? "Importing..."
                : `Import ${willImportCount} Item${willImportCount === 1 ? "" : "s"}`}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
}
