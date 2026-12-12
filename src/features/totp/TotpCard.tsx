import { useCallback, useEffect, useState } from "react";
import { Shield, Copy, Check, AlertCircle } from "lucide-react";
import { api, parseVaultError } from "../../lib/api";
import type { TotpCode } from "../../lib/types";

interface TotpCardProps {
  itemId: string;
  onNotify: (text: string, tone?: "success" | "error" | "info") => void;
}

function formatCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

export function TotpCard({ itemId, onNotify }: TotpCardProps) {
  const [totp, setTotp] = useState<TotpCode | null>(null);
  const [remaining, setRemaining] = useState<number>(30);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const fetchCode = useCallback(async () => {
    try {
      const res = await api.getTotpCode(itemId);
      setTotp(res);
      setRemaining(res.remaining_seconds);
      setError(null);
    } catch (err) {
      setError(parseVaultError(err).message);
    }
  }, [itemId]);

  useEffect(() => {
    fetchCode();
    const timer = window.setInterval(() => {
      setRemaining((prev) => {
        if (prev <= 1) {
          fetchCode();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [fetchCode]);

  const handleCopy = async () => {
    try {
      const [fresh, clearSecs] = await api.copyTotpCode(itemId);
      setTotp(fresh);
      setRemaining(fresh.remaining_seconds);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
      onNotify(
        clearSecs > 0
          ? `2FA code copied — clearing in ${clearSecs}s`
          : "2FA code copied to clipboard",
      );
    } catch (err) {
      onNotify(parseVaultError(err).message, "error");
    }
  };

  if (error) {
    return (
      <div className="px-4 py-3 flex items-center gap-2 text-xs text-red-600 dark:text-red-400 bg-red-50/40 dark:bg-red-950/20">
        <AlertCircle className="w-4 h-4 shrink-0" />
        <span>TOTP Error: {error}</span>
      </div>
    );
  }

  const period = totp?.period ?? 30;
  const progress = Math.max(0, Math.min(1, remaining / period));
  const radius = 12;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - progress);
  const urgent = remaining <= 5;

  return (
    <div className="px-4 py-3 flex items-center justify-between gap-3 bg-indigo-50/35 dark:bg-indigo-950/20">
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5 text-[11px] font-medium text-indigo-600 dark:text-indigo-400 uppercase tracking-wider">
          <Shield className="w-3 h-3" />
          <span>2FA One-Time Code (TOTP)</span>
        </div>
        <div className="mt-1 flex items-center gap-3">
          <span
            className={`font-mono text-xl font-semibold tracking-wider select-all ${
              urgent
                ? "text-amber-600 dark:text-amber-400"
                : "text-zinc-900 dark:text-zinc-100"
            }`}
          >
            {totp ? formatCode(totp.code) : "••• •••"}
          </span>

          {/* Circular 30s countdown ring */}
          <div
            className="relative w-7 h-7 flex items-center justify-center shrink-0"
            title={`Refreshes in ${remaining}s`}
          >
            <svg className="w-7 h-7 -rotate-90" viewBox="0 0 30 30">
              <circle
                cx="15"
                cy="15"
                r={radius}
                fill="none"
                strokeWidth="2.5"
                className="stroke-zinc-200 dark:stroke-zinc-800"
              />
              <circle
                cx="15"
                cy="15"
                r={radius}
                fill="none"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                className={`transition-all duration-700 ${
                  urgent ? "stroke-amber-500" : "stroke-indigo-500"
                }`}
              />
            </svg>
            <span
              className={`absolute text-[9px] font-mono font-semibold ${
                urgent
                  ? "text-amber-600 dark:text-amber-400"
                  : "text-zinc-500 dark:text-zinc-400"
              }`}
            >
              {remaining}
            </span>
          </div>
        </div>
      </div>

      <button
        type="button"
        onClick={handleCopy}
        title="Copy 2FA code"
        className="p-2 rounded-lg text-zinc-500 hover:text-indigo-600 dark:hover:text-indigo-400 hover:bg-white dark:hover:bg-zinc-800 transition-colors cursor-pointer shrink-0"
      >
        {copied ? (
          <Check className="w-4 h-4 text-emerald-500" />
        ) : (
          <Copy className="w-4 h-4" />
        )}
      </button>
    </div>
  );
}
