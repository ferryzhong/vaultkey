import { useCallback, useEffect, useState } from "react";
import { RefreshCw, Copy, Check, X, Sparkles } from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type { GeneratedPassword, PasswordOptions } from "../../lib/types";
import { ColoredPassword, StrengthMeter } from "../../components/PasswordDisplay";

const DEFAULT_OPTIONS: PasswordOptions = {
  mode: "random",
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  exclude_ambiguous: false,
  word_count: 5,
  separator: "-",
  capitalize: true,
  include_number: true,
};

interface GeneratorModalProps {
  open: boolean;
  onClose: () => void;
  onUsePassword?: (password: string) => void;
  onNotify: (msg: string, tone?: "success" | "error" | "info") => void;
}

export function GeneratorModal({
  open,
  onClose,
  onUsePassword,
  onNotify,
}: GeneratorModalProps) {
  const [options, setOptions] = useState<PasswordOptions>(DEFAULT_OPTIONS);
  const [result, setResult] = useState<GeneratedPassword | null>(null);
  const [copied, setCopied] = useState(false);

  const regenerate = useCallback(async (opts: PasswordOptions) => {
    try {
      const gen = await api.generatePassword(opts);
      setResult(gen);
      setCopied(false);
    } catch {
      // Keep previous value if invalid options
    }
  }, []);

  useEffect(() => {
    if (open) {
      regenerate(options);
    } else {
      setResult(null);
      setCopied(false);
    }
  }, [open, options, regenerate]);

  if (!open) return null;

  const updateOption = <K extends keyof PasswordOptions>(
    key: K,
    value: PasswordOptions[K],
  ) => {
    setOptions((prev) => {
      const next = { ...prev, [key]: value };
      // Prevent disabling all 4 character sets in random mode
      if (
        next.mode === "random" &&
        !next.uppercase &&
        !next.lowercase &&
        !next.digits &&
        !next.symbols
      ) {
        return prev;
      }
      return next;
    });
  };

  const handleCopy = async () => {
    if (!result) return;
    try {
      const clearSecs = await api.copyToClipboard(result.value, true);
      setCopied(true);
      onNotify(
        clearSecs > 0
          ? `Generated password copied — clearing in ${clearSecs}s`
          : "Generated password copied to clipboard",
      );
      setTimeout(() => setCopied(false), 1800);
    } catch (err) {
      onNotify(parseVaultError(err).message, "error");
    }
  };

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/40 backdrop-blur-[2px] p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 shadow-xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-zinc-200 dark:border-zinc-800">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">Password Generator</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded-lg text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* Generated preview box */}
          <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 p-4 space-y-3">
            <div className="min-h-[3rem] flex items-center justify-between gap-3">
              <div className="text-base leading-relaxed select-all">
                {result ? (
                  <ColoredPassword value={result.value} />
                ) : (
                  <span className="text-zinc-400">...</span>
                )}
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => regenerate(options)}
                  title="Regenerate"
                  className="p-2 rounded-lg text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                >
                  <RefreshCw className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={handleCopy}
                  title="Copy password"
                  className="p-2 rounded-lg text-zinc-500 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                >
                  {copied ? (
                    <Check className="w-4 h-4 text-emerald-500" />
                  ) : (
                    <Copy className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>
            <StrengthMeter report={result?.strength ?? null} />
          </div>

          {/* Mode selector */}
          <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-zinc-100 dark:bg-zinc-800/80">
            <button
              type="button"
              onClick={() => updateOption("mode", "random")}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                options.mode === "random"
                  ? "bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs"
                  : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
              }`}
            >
              Random Password
            </button>
            <button
              type="button"
              onClick={() => updateOption("mode", "passphrase")}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                options.mode === "passphrase"
                  ? "bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs"
                  : "text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200"
              }`}
            >
              Passphrase
            </button>
          </div>

          {options.mode === "random" ? (
            <div className="space-y-3">
              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-zinc-600 dark:text-zinc-400">Length</span>
                  <span className="font-mono font-semibold">{options.length}</span>
                </div>
                <input
                  type="range"
                  min={8}
                  max={64}
                  value={options.length}
                  onChange={(e) => updateOption("length", Number(e.target.value))}
                  className="w-full accent-indigo-600 cursor-pointer"
                />
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                {(
                  [
                    ["uppercase", "Uppercase (A-Z)"],
                    ["lowercase", "Lowercase (a-z)"],
                    ["digits", "Digits (0-9)"],
                    ["symbols", "Symbols (!@#$...)"],
                    ["exclude_ambiguous", "Avoid ambiguous (0OIl1)"],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    className="flex items-center gap-2 p-2 rounded-lg border border-zinc-200/80 dark:border-zinc-800 hover:bg-zinc-50 dark:hover:bg-zinc-800/50 cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={options[key]}
                      onChange={(e) => updateOption(key, e.target.checked)}
                      className="rounded accent-indigo-600"
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <span className="text-zinc-600 dark:text-zinc-400">Words</span>
                  <span className="font-mono font-semibold">{options.word_count}</span>
                </div>
                <input
                  type="range"
                  min={3}
                  max={10}
                  value={options.word_count}
                  onChange={(e) => updateOption("word_count", Number(e.target.value))}
                  className="w-full accent-indigo-600 cursor-pointer"
                />
              </div>

              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="text-zinc-600 dark:text-zinc-400">Separator</span>
                <div className="flex gap-1">
                  {["-", "_", ".", " "].map((sep) => (
                    <button
                      key={sep}
                      type="button"
                      onClick={() => updateOption("separator", sep)}
                      className={`px-2.5 py-1 rounded-md font-mono border cursor-pointer ${
                        options.separator === sep
                          ? "border-indigo-500 bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400"
                          : "border-zinc-200 dark:border-zinc-800 text-zinc-500"
                      }`}
                    >
                      {sep === " " ? "space" : sep}
                    </button>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 text-xs">
                <label className="flex items-center gap-2 p-2 rounded-lg border border-zinc-200/80 dark:border-zinc-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={options.capitalize}
                    onChange={(e) => updateOption("capitalize", e.target.checked)}
                    className="accent-indigo-600"
                  />
                  <span>Capitalize words</span>
                </label>
                <label className="flex items-center gap-2 p-2 rounded-lg border border-zinc-200/80 dark:border-zinc-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={options.include_number}
                    onChange={(e) => updateOption("include_number", e.target.checked)}
                    className="accent-indigo-600"
                  />
                  <span>Include number</span>
                </label>
              </div>
            </div>
          )}

          {/* Footer buttons */}
          <div className="flex items-center justify-end gap-2 pt-2 border-t border-zinc-200 dark:border-zinc-800">
            <button
              type="button"
              onClick={handleCopy}
              className="px-3.5 py-2 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-50 dark:hover:bg-zinc-800 text-xs font-medium cursor-pointer"
            >
              Copy
            </button>
            {onUsePassword && result && (
              <button
                type="button"
                onClick={() => {
                  onUsePassword(result.value);
                  onClose();
                }}
                className="px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium cursor-pointer"
              >
                Use Password
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
