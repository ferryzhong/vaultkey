import type { StrengthReport } from "../lib/types";

/** Renders a password with subtle color coding for letters, digits, and symbols. */
export function ColoredPassword({
  value,
  masked = false,
  className = "",
}: {
  value: string;
  masked?: boolean;
  className?: string;
}) {
  if (masked) {
    return (
      <span className={`font-mono tracking-widest text-zinc-500 dark:text-zinc-400 select-none ${className}`}>
        {"•".repeat(Math.min(Math.max(value.length, 8), 20))}
      </span>
    );
  }

  return (
    <span className={`font-mono break-all ${className}`}>
      {Array.from(value).map((ch, idx) => {
        const isDigit = ch >= "0" && ch <= "9";
        const isLetter = (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z");
        const color = isDigit
          ? "text-indigo-600 dark:text-indigo-400"
          : isLetter
            ? "text-zinc-900 dark:text-zinc-100"
            : "text-amber-600 dark:text-amber-400";
        return (
          <span key={idx} className={color}>
            {ch}
          </span>
        );
      })}
    </span>
  );
}

const SCORE_BAR_COLORS = [
  "bg-red-500",
  "bg-orange-500",
  "bg-amber-500",
  "bg-emerald-500",
  "bg-teal-500",
];

const SCORE_TEXT_COLORS = [
  "text-red-600 dark:text-red-400",
  "text-orange-600 dark:text-orange-400",
  "text-amber-600 dark:text-amber-400",
  "text-emerald-600 dark:text-emerald-400",
  "text-teal-600 dark:text-teal-400",
];

export function StrengthMeter({ report }: { report: StrengthReport | null }) {
  if (!report) return null;
  const filled = Math.max(1, report.score + 1);
  const barColor = SCORE_BAR_COLORS[report.score] ?? SCORE_BAR_COLORS[0];
  const textColor = SCORE_TEXT_COLORS[report.score] ?? SCORE_TEXT_COLORS[0];

  return (
    <div className="space-y-1.5">
      <div className="flex gap-1">
        {[0, 1, 2, 3, 4].map((seg) => (
          <div
            key={seg}
            className={`h-1 flex-1 rounded-full transition-colors ${
              seg < filled ? barColor : "bg-zinc-200 dark:bg-zinc-800"
            }`}
          />
        ))}
      </div>
      <div className="flex items-center justify-between text-[11px]">
        <span className={`font-medium ${textColor}`}>{report.label}</span>
        <span className="text-zinc-400 dark:text-zinc-500 font-mono">
          ~{Math.round(report.entropy_bits)} bits
        </span>
      </div>
    </div>
  );
}
