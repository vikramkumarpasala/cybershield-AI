import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import {
  Activity,
  CheckCircle2,
  Eye,
  ListChecks,
  ShieldQuestion,
  Target,
} from "lucide-react";

export interface SecurityAnalysis {
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN";
  threatType: string;
  why: string;
  indicators: string[];
  actions: string[];
  confidence: "LOW" | "MEDIUM" | "HIGH";
}

const RISK_STYLES: Record<
  SecurityAnalysis["riskLevel"],
  { chip: string; icon: typeof Activity }
> = {
  HIGH: { chip: "bg-crit/10 text-crit border-crit/30", icon: Activity },
  MEDIUM: { chip: "bg-warn/10 text-warn border-warn/30", icon: Eye },
  LOW: { chip: "bg-ok/10 text-ok border-ok/30", icon: CheckCircle2 },
  UNKNOWN: { chip: "bg-secondary text-muted-foreground border-border", icon: ShieldQuestion },
};

/** Renders the structured verdict block under an assistant reply. */
export function AnalysisCard({ analysis }: { analysis: SecurityAnalysis }) {
  const RiskIcon = RISK_STYLES[analysis.riskLevel].icon;
  return (
    <div className="mt-3 space-y-3 rounded-xl border border-border bg-background/60 p-3.5">
      {/* top row: risk + threat + confidence */}
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={cn(
            "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold tracking-wide",
            RISK_STYLES[analysis.riskLevel].chip,
          )}
        >
          <RiskIcon className="size-3.5" />
          RISK: {analysis.riskLevel}
        </span>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-scan px-2.5 py-1 text-[11px] font-semibold text-foreground">
          <Target className="size-3.5 text-primary" />
          {analysis.threatType}
        </span>
        <span className="ml-auto inline-flex items-center gap-1.5 rounded-full border border-border bg-scan px-2.5 py-1 text-[11px] font-medium text-muted-foreground">
          Confidence: {analysis.confidence}
        </span>
      </div>

      {analysis.why && (
        <div>
          <p className="text-[11px] font-bold uppercase tracking-wider text-muted-foreground">Why</p>
          <p className="mt-1 text-xs leading-5 text-foreground/90">{analysis.why}</p>
        </div>
      )}

      {analysis.indicators.length > 0 && (
        <div>
          <p className="text-[11px] font-bold uppercase tracking-wider text-muted-foreground">
            Indicators
          </p>
          <ul className="mt-1.5 space-y-1">
            {analysis.indicators.map((ind, i) => (
              <li key={i} className="flex items-start gap-2 text-xs leading-5">
                <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-warn" />
                <span className="text-foreground/90">{ind}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {analysis.actions.length > 0 && (
        <div>
          <p className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted-foreground">
            <ListChecks className="size-3.5" /> Recommended Actions
          </p>
          <ol className="mt-1.5 space-y-1.5">
            {analysis.actions.map((a, i) => (
              <li key={i} className="flex items-start gap-2 text-xs leading-5">
                <span className="mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full bg-ok/15 text-[9px] font-bold text-ok">
                  {i + 1}
                </span>
                <span className="text-foreground/90">{a}</span>
              </li>
            ))}
          </ol>
        </div>
      )}

      <p className="border-t border-border pt-2 text-[10px] leading-4 text-muted-foreground">
        Confidence reflects the AI's assessment and is <span className="font-semibold">not</span> proof
        that a threat exists. Heuristic analysis only — verify through official channels.
      </p>
    </div>
  );
}
