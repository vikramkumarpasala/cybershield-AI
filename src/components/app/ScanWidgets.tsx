import { Card, CardContent } from "@/components/ui/card";
import { RiskBadge } from "@/components/app/RiskBadge";
import type { RiskLevel, ScanResult } from "@/lib/scanner/engine";
import { cn } from "@/lib/utils";
import { Lightbulb, ScanSearch } from "lucide-react";
import type { LucideIcon } from "lucide-react";

/* ------------------------------- RiskGauge --------------------------------- */

const LEVEL_COLORS: Record<RiskLevel, string> = {
  HIGH: "#f87171",
  MEDIUM: "#fbbf24",
  LOW: "#94a3b8",
  SAFE: "#34d399",
};

/** Circular 0–100 risk gauge with the level color. */
export function RiskGauge({ score, level, size = 148 }: { score: number; level: RiskLevel; size?: number }) {
  const R = 42;
  const C = 2 * Math.PI * R;
  const filled = (Math.min(100, Math.max(0, score)) / 100) * C;
  const color = LEVEL_COLORS[level];
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg viewBox="0 0 100 100" className="size-full -rotate-90">
        <circle cx="50" cy="50" r={R} fill="none" stroke="var(--grid-line)" strokeWidth="8" />
        <circle
          cx="50"
          cy="50"
          r={R}
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${C - filled}`}
          style={{ transition: "stroke-dasharray 600ms ease" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold tabular-nums" style={{ color }}>
          {score}
        </span>
        <span className="text-[10px] uppercase tracking-widest text-muted-foreground">risk score</span>
      </div>
    </div>
  );
}

/* -------------------------------- StatCard --------------------------------- */

/** Metric tile with icon, value and optional caption. */
export function StatCard({
  label,
  value,
  icon: Icon,
  iconClass,
  caption,
  className,
}: {
  label: string;
  value: string | number;
  icon: LucideIcon;
  iconClass?: string;
  caption?: string;
  className?: string;
}) {
  return (
    <Card
      className={cn(
        "group rounded-2xl border-border shadow-soft transition-all hover:-translate-y-0.5 hover:shadow-lifted",
        className,
      )}
    >
      <CardContent className="p-5">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <p className="truncate text-sm text-muted-foreground">{label}</p>
            <p className="mt-1.5 text-2xl font-bold tracking-tight tabular-nums">{value}</p>
            {caption && <p className="mt-1 text-xs text-muted-foreground">{caption}</p>}
          </div>
          <div
            className={cn(
              "flex size-10 shrink-0 items-center justify-center rounded-xl",
              iconClass ?? "bg-primary/10 text-primary",
            )}
          >
            <Icon className="size-5" />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

/* ----------------------------- ScanResultCard ------------------------------ */

/** Full verdict panel for a scan result: gauge, indicators, guidance. */
export function ScanResultCard({ result, inputLabel }: { result: ScanResult; inputLabel?: string }) {
  return (
    <Card className="rounded-2xl border-border shadow-soft">
      <CardContent className="p-6">
        <div className="flex flex-col items-center gap-6 sm:flex-row sm:items-start">
          <div className="flex flex-col items-center gap-3">
            <RiskGauge score={result.score} level={result.level} />
            <RiskBadge level={result.level} />
          </div>

          <div className="min-w-0 flex-1 space-y-4">
            <div>
              <p className="text-sm font-semibold">Analysis summary</p>
              <p className="mt-1 text-sm leading-6 text-muted-foreground">{result.explanation}</p>
              {inputLabel && (
                <p className="mt-2 truncate rounded-lg border border-border bg-scan px-3 py-2 text-xs text-muted-foreground">
                  {inputLabel}
                </p>
              )}
            </div>

            {result.indicators.length > 0 && (
              <div>
                <p className="text-sm font-semibold">
                  Detected signals{" "}
                  <span className="font-normal text-muted-foreground">
                    ({result.indicators.length})
                  </span>
                </p>
                <ul className="mt-2 space-y-2">
                  {result.indicators.map((ind, i) => (
                    <li
                      key={`${ind.label}-${i}`}
                      className="flex items-start gap-3 rounded-xl border border-border bg-scan/60 p-3"
                    >
                      <span className="mt-0.5 inline-flex h-6 min-w-8 items-center justify-center rounded-full bg-crit/10 px-1.5 text-[10px] font-bold text-crit">
                        +{ind.weight}
                      </span>
                      <div className="min-w-0">
                        <p className="text-xs font-semibold">{ind.label}</p>
                        <p className="mt-0.5 text-xs leading-5 text-muted-foreground">{ind.detail}</p>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div className="flex items-start gap-3 rounded-xl border border-primary/25 bg-primary/5 p-3.5">
              <Lightbulb className="mt-0.5 size-4 shrink-0 text-primary" />
              <div>
                <p className="text-xs font-semibold text-primary">Recommended action</p>
                <p className="mt-1 text-xs leading-5 text-muted-foreground">{result.recommendation}</p>
              </div>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

/** Small skeleton placeholder shown while the engine "runs". */
export function ScanLoadingPanel({ message }: { message?: string }) {
  return (
    <Card className="rounded-2xl border-border shadow-soft">
      <CardContent className="flex flex-col items-center gap-4 py-16 text-center">
        <div className="relative flex size-16 items-center justify-center">
          <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary/20" />
          <span className="relative flex size-12 items-center justify-center rounded-full bg-primary/10">
            <ScanSearch className="size-6 animate-pulse text-primary" />
          </span>
        </div>
        <p className="text-sm font-medium">{message ?? "Analyzing…"}</p>
        <p className="max-w-xs text-xs text-muted-foreground">
          Running heuristic analysis across structural, linguistic, and brand-impersonation signals.
        </p>
      </CardContent>
    </Card>
  );
}
