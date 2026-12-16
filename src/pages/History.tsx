import { AppShell, PageHeading } from "@/components/app/AppShell";
import { RiskBadge } from "@/components/app/RiskBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { api } from "@/convex/_generated/api";
import { useAuth } from "@/hooks/use-auth";
import { useMutation, useQuery } from "@/lib/convex-client";
import {
  Camera,
  ChevronDown,
  Link2,
  MessageSquareWarning,
  ScanSearch,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";

type LevelFilter = "ALL" | "HIGH" | "MEDIUM" | "LOW" | "SAFE";

const TABS: { key: LevelFilter; label: string }[] = [
  { key: "ALL", label: "All" },
  { key: "HIGH", label: "High" },
  { key: "MEDIUM", label: "Medium" },
  { key: "LOW", label: "Low" },
  { key: "SAFE", label: "Safe" },
];

function fmtDateTime(ts: number) {
  return new Date(ts).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function truncate(s: string, n = 80) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

export default function History() {
  const { user } = useAuth();
  const myScans = useQuery(api.scans.listMine, { limit: 200 });
  const clearMine = useMutation(api.scans.clearMine);

  const [tab, setTab] = useState<LevelFilter>("ALL");
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [clearing, setClearing] = useState(false);

  const filtered = useMemo(() => {
    const list = myScans ?? [];
    let out = tab === "ALL" ? list : list.filter((s) => s.level === tab);
    const q = query.trim().toLowerCase();
    if (q) {
      out = out.filter(
        (s) =>
          s.input.toLowerCase().includes(q) ||
          s.indicators.some((i) => i.label.toLowerCase().includes(q)),
      );
    }
    return out;
  }, [myScans, tab, query]);

  const counts = useMemo(() => {
    const list = myScans ?? [];
    const c: Record<LevelFilter, number> = { ALL: list.length, HIGH: 0, MEDIUM: 0, LOW: 0, SAFE: 0 };
    for (const s of list) c[s.level]++;
    return c;
  }, [myScans]);

  async function handleClear() {
    if (clearing) return;
    setClearing(true);
    try {
      await clearMine({});
      toast.success("Scan history cleared.");
      setExpanded(null);
    } catch {
      toast.error("Could not clear history. Please try again.");
    } finally {
      setClearing(false);
    }
  }

  const loading = myScans === undefined;

  return (
    <AppShell>
      <PageHeading
        title="Scan History"
        subtitle="Every scan you've run, with its full verdict breakdown."
      >
        {counts.ALL > 0 && (
          <Button
            variant="outline"
            size="sm"
            className="h-9 rounded-xl border-destructive/30 text-destructive hover:bg-destructive/10"
            onClick={() => void handleClear()}
            disabled={clearing}
          >
            <Trash2 className="size-3.5" /> {clearing ? "Clearing…" : "Clear history"}
          </Button>
        )}
      </PageHeading>

      {/* filter bar */}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        {TABS.map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => setTab(t.key)}
            className={
              "rounded-full border px-3.5 py-1.5 text-xs font-semibold transition-colors cursor-pointer " +
              (tab === t.key
                ? "border-primary/40 bg-primary/15 text-primary"
                : "border-border bg-scan/50 text-muted-foreground hover:bg-scan hover:text-foreground")
            }
          >
            {t.label} <span className="ml-0.5 tabular-nums opacity-70">{counts[t.key]}</span>
          </button>
        ))}
        <div className="relative ml-auto w-full sm:w-64">
          <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search input or signal…"
            className="h-9 rounded-xl bg-scan pl-9 text-xs"
          />
        </div>
      </div>

      {/* list */}
      {loading ? (
        <div className="space-y-2.5">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="h-[72px] animate-pulse rounded-xl border border-border bg-scan/60" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <Card className="rounded-2xl border-dashed border-border shadow-soft">
          <CardContent className="flex flex-col items-center gap-3 py-20 text-center">
            <div className="flex size-14 items-center justify-center rounded-2xl bg-primary/10">
              <ScanSearch className="size-7 text-primary" />
            </div>
            <p className="text-sm font-medium">
              {counts.ALL === 0 ? "No scans yet" : "No scans match your filters"}
            </p>
            <p className="max-w-sm text-xs leading-5 text-muted-foreground">
              {counts.ALL === 0
                ? "Run your first scan from the URL or Message scanner and it will show up here."
                : "Try a different risk level or search term."}
            </p>
            {counts.ALL === 0 && (
              <Button asChild size="sm" className="h-8 rounded-xl text-xs shadow-soft">
                <Link to="/scan/url">Start scanning</Link>
              </Button>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-2.5">
          {filtered.map((s) => {
            const open = expanded === s._id;
            return (
              <Card
                key={s._id}
                className="overflow-hidden rounded-2xl border-border shadow-soft transition-shadow hover:shadow-lifted"
              >
                <button
                  type="button"
                  onClick={() => setExpanded(open ? null : s._id)}
                  className="flex w-full items-center gap-3 p-4 text-left cursor-pointer"
                >
                  <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-scan">
                    {s.attachment ? (
                      <Camera className="size-4.5 text-primary" />
                    ) : s.type === "url" ? (
                      <Link2 className="size-4.5 text-primary" />
                    ) : (
                      <MessageSquareWarning className="size-4.5 text-warn" />
                    )}
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{truncate(s.input)}</p>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      {s.attachment ? "Photo scan" : s.type === "url" ? "URL scan" : "Message scan"} ·{" "}
                      {fmtDateTime(s.ts)} · {s.indicators.length} signal
                      {s.indicators.length === 1 ? "" : "s"}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-3">
                    <span className="hidden text-sm font-bold tabular-nums text-muted-foreground sm:block">
                      {s.score}
                      <span className="text-xs font-normal">/100</span>
                    </span>
                    <RiskBadge level={s.level} size="sm" />
                    <ChevronDown
                      className={
                        "size-4 text-muted-foreground transition-transform " + (open ? "rotate-180" : "")
                      }
                    />
                  </div>
                </button>

                {open && (
                  <div className="border-t border-border bg-scan/40 p-4">
                    <p className="whitespace-pre-wrap break-all rounded-xl border border-border bg-background p-3 text-xs leading-5 text-muted-foreground">
                      {s.input}
                    </p>
                    {s.attachment && (
                      <p className="mt-2 flex items-center gap-1.5 text-[11px] text-muted-foreground">
                        <Camera className="size-3" /> Screenshot analyzed: {s.attachment}
                      </p>
                    )}
                    {s.indicators.length > 0 ? (
                      <ul className="mt-3 space-y-2">
                        {s.indicators.map((ind, i) => (
                          <li key={i} className="flex items-start gap-3 text-xs">
                            <Badge
                              variant="outline"
                              className="mt-0.5 shrink-0 rounded-full border-crit/25 bg-crit/10 px-1.5 py-0.5 font-bold text-crit"
                            >
                              +{ind.weight}
                            </Badge>
                            <div>
                              <span className="font-semibold">{ind.label}</span>
                              <span className="mt-0.5 block leading-5 text-muted-foreground">{ind.detail}</span>
                            </div>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="mt-3 flex items-center gap-2 text-xs text-ok">
                        <ShieldCheck className="size-3.5" /> No risk signals were detected for this scan.
                      </p>
                    )}
                    <p className="mt-3 text-[11px] text-muted-foreground">
                      Signed in as {user?.email ?? user?.name ?? "guest"} · scan ID {s._id.slice(-8)}
                    </p>
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}
    </AppShell>
  );
}
