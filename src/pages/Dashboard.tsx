import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { useAuth } from "@/hooks/use-auth";
import { api } from "@/convex/_generated/api";
import { useAction, useQuery } from "convex/react";
import { ShieldCheck, LogOut } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router";

/* --------------------------------- helpers --------------------------------- */

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
type Severity = (typeof SEVERITIES)[number];

const sevClass: Record<Severity, string> = {
  CRITICAL: "text-crit",
  HIGH: "text-warn",
  MEDIUM: "text-foreground",
  LOW: "text-muted-foreground",
};

const sevBg: Record<Severity, string> = {
  CRITICAL: "bg-crit/10",
  HIGH: "bg-warn/10",
  MEDIUM: "bg-scan",
  LOW: "bg-transparent",
};

const sevBarColor = (s: Severity) =>
  s === "CRITICAL"
    ? "bg-crit"
    : s === "HIGH"
      ? "bg-warn"
      : s === "MEDIUM"
        ? "bg-foreground/40"
        : "bg-muted-foreground/40";

function pad(n: number, w = 2) {
  return String(n).padStart(w, "0");
}

function fmtTime(ts: number) {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

const IP_RE = /(\d{1,3}\.){3}\d{1,3}/g;

function maskIp(s: string) {
  return s.replace(IP_RE, (m) => {
    const parts = m.split(".");
    return `${parts[0]}.${parts[1]}.xxx.xxx`;
  });
}

function detail(e: { type: string; attackerHost: string; targetHost: string; rule: number }) {
  return `${e.type.toLowerCase()} src=${e.attackerHost} dst=${e.targetHost} rule=${e.rule}`;
}

function timeAgo(ts: number, now: number) {
  const s = Math.max(0, Math.floor((now - ts) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  return `${Math.floor(s / 3600)}h`;
}

/* --------------------------------- panels ---------------------------------- */

function Panel({
  title,
  children,
  right,
  className,
}: {
  title: string;
  children: React.ReactNode;
  right?: React.ReactNode;
  className?: string;
}) {
  return (
    <Card className="gap-3 rounded-md border-border bg-card py-3 shadow-none">
      <CardHeader className="border-b border-dashed border-border px-4 pb-2">
        <CardTitle className="flex items-center justify-between font-mono text-[11px] font-medium uppercase tracking-[0.15em] text-muted-foreground">
          <span>{title}</span>
          {right}
        </CardTitle>
      </CardHeader>
      <CardContent className="px-4">{children}</CardContent>
    </Card>
  );
}

function Bars({ values, className = "" }: { values: number[]; className?: string }) {
  const max = Math.max(1, ...values);
  return (
    <div className={"flex h-16 items-end gap-px " + className}>
      {values.map((v, i) => (
        <div
          key={i}
          className="flex-1 bg-ok/70"
          style={{ height: `${Math.max(4, (v / max) * 100)}%` }}
        />
      ))}
    </div>
  );
}

function MeterRow({
  label,
  pct,
  color,
}: {
  label: string;
  pct: number;
  color: string;
}) {
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="w-9 shrink-0 text-[10px] uppercase text-muted-foreground">
        {label}
      </span>
      <div className="h-1.5 flex-1 bg-scan">
        <div className={"h-full " + color} style={{ width: `${pct}%` }} />
      </div>
      <span className="w-8 text-right tabular-nums text-[10px] text-muted-foreground">
        {pct}%
      </span>
    </div>
  );
}

/* ------------------------------- main page --------------------------------- */

export default function Dashboard() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  // --- backend feed (database/ + backend/ + ml/ layers) ----------------------
  const events = useQuery(api.threats.recent, { limit: 60 });
  const summary = useQuery(api.threats.summary, { windowMs: 60 * 60_000 });
  const tick = useAction(api.threats.tick);

  // Drive the demo ingestion loop from the client. Every 2.5s we ask the
  // backend to ingest a fresh batch of model-classified events; Convex
  // subscriptions push the new rows straight back down.
  useEffect(() => {
    const timer = window.setInterval(() => {
      void tick({}).catch(() => {
        /* keep the UI alive even if a tick fails */
      });
    }, 2500);
    void tick({}).catch(() => {});
    return () => window.clearInterval(timer);
  }, [tick]);

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  const loading = events === undefined || summary === undefined;

  const openAlerts = useMemo(
    () =>
      (events ?? [])
        .filter((e) => e.severity === "CRITICAL" || e.severity === "HIGH")
        .slice(0, 4),
    [events],
  );

  const crit = summary?.bySeverity.CRITICAL ?? 0;
  const high = summary?.bySeverity.HIGH ?? 0;
  const status = crit >= 2 ? "ALERT" : crit + high >= 3 ? "ELEVATED" : "NOMINAL";

  async function handleSignOut() {
    await signOut();
    navigate("/");
  }

  return (
    <main className="min-h-screen bg-background text-foreground">
      {/* ------------------------------ top bar ------------------------------ */}
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3">
          <div className="flex items-center gap-3">
            <ShieldCheck className="size-5 text-ok" />
            <div className="leading-tight">
              <div className="text-sm font-semibold tracking-tight">CyberShield-AI</div>
              <div className="text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
                threat operations console
              </div>
            </div>
            <span className="ml-2 hidden rounded-sm border border-ok/40 bg-ok/10 px-1.5 py-0.5 text-[10px] uppercase tracking-widest text-ok sm:inline">
              v1
            </span>
          </div>

          <div className="flex items-center gap-4">
            <div className="hidden items-center gap-2 text-[11px] text-muted-foreground md:flex">
              <span className="relative flex size-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
                <span className="relative inline-flex size-2 rounded-full bg-ok" />
              </span>
              LIVE · UPLINK OK
            </div>
            <span className="text-[11px] text-muted-foreground">
              {user?.email ?? user?.name ?? "operator"}
            </span>
            <Button
              variant="outline"
              size="sm"
              onClick={handleSignOut}
              className="h-7 gap-1.5 rounded-sm border-border px-2.5 text-[11px] uppercase tracking-wider hover:bg-scan"
            >
              <LogOut className="size-3" /> Exit
            </Button>
          </div>
        </div>
      </header>

      {/* ------------------------------- body -------------------------------- */}
      <div className="mx-auto max-w-6xl px-4 py-6">
        {loading ? (
          <div className="flex items-center justify-center py-24 text-sm text-muted-foreground">
            connecting to feed…
          </div>
        ) : (
          <>
            {/* status strip */}
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-card px-4 py-2.5">
              <div className="flex items-center gap-2 text-xs">
                <span className="text-muted-foreground">SYS/STATUS:</span>
                <span
                  className={
                    "font-semibold tracking-widest " +
                    (status === "NOMINAL"
                      ? "text-ok"
                      : status === "ALERT"
                        ? "text-crit"
                        : "text-warn")
                  }
                >
                  {status}
                </span>
                <span className="text-muted-foreground">
                  {status !== "NOMINAL"
                    ? "· analyst review recommended"
                    : "· no action required"}
                </span>
              </div>
              <div className="flex items-center gap-4 text-[11px] text-muted-foreground">
                <span>
                  EVENTS/1H <span className="text-foreground">{summary?.total ?? 0}</span>
                </span>
                <span>
                  UTC{" "}
                  <span className="text-foreground">
                    {new Date(now).toISOString().slice(11, 19)}
                  </span>
                </span>
              </div>
            </div>

            {/* stat cards */}
            <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Panel title="EVENTS / MIN">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-2xl font-semibold tabular-nums">
                    {summary?.buckets[summary.buckets.length - 1] ?? 0}
                  </span>
                  <span className="text-[10px] text-muted-foreground">
                    last 10s window
                  </span>
                </div>
                <Bars values={summary?.buckets ?? []} className="mt-3" />
              </Panel>

              <Panel title="FEED THROUGHPUT">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-2xl font-semibold tabular-nums">
                    {(summary?.total ?? 0).toLocaleString("en-US")}
                  </span>
                  <span className="text-[10px] text-muted-foreground">events / 1h</span>
                </div>
                <div className="mt-3 space-y-1.5">
                  <MeterRow label="WAF" pct={78} color="bg-ok" />
                  <MeterRow label="IDS" pct={64} color="bg-ok/70" />
                  <MeterRow label="DNS" pct={41} color="bg-warn" />
                </div>
              </Panel>

              <Panel title="TOP ATTACK VECTORS">
                <div className="space-y-1.5">
                  {(summary?.topTypes ?? []).map(([t, c]) => (
                    <div key={t} className="flex items-center gap-2 text-xs">
                      <span className="w-28 shrink-0 truncate text-muted-foreground">{t}</span>
                      <div className="h-1.5 flex-1 bg-scan">
                        <div
                          className={"h-full " + (c >= 3 ? "bg-warn" : "bg-ok")}
                          style={{ width: `${Math.min(100, c * 14)}%` }}
                        />
                      </div>
                      <span className="w-5 text-right tabular-nums">{c}</span>
                    </div>
                  ))}
                  {(summary?.topTypes.length ?? 0) === 0 && (
                    <div className="text-xs text-muted-foreground">collecting…</div>
                  )}
                </div>
              </Panel>

              <Panel title="SEVERITY MIX (1H)">
                <div className="space-y-1.5">
                  {SEVERITIES.map((s) => {
                    const total = Math.max(1, summary?.total ?? 0);
                    const n = summary?.bySeverity[s] ?? 0;
                    return (
                      <div key={s} className="flex items-center gap-2 text-xs">
                        <span className={"w-16 shrink-0 " + sevClass[s]}>{s}</span>
                        <div className="h-1.5 flex-1 bg-scan">
                          <div
                            className={"h-full " + sevBarColor(s)}
                            style={{ width: `${(n / total) * 100}%` }}
                          />
                        </div>
                        <span className="w-5 text-right tabular-nums">{n}</span>
                      </div>
                    );
                  })}
                </div>
              </Panel>
            </div>

            {/* main grid: feed + alerts */}
            <div className="grid gap-3 lg:grid-cols-3">
              <Panel
                title="LIVE THREAT FEED"
                className="lg:col-span-2"
                right={
                  <span className="text-[10px] normal-case tracking-normal text-muted-foreground">
                    tail -f /var/log/threats
                  </span>
                }
              >
                <div className="max-h-96 overflow-y-auto rounded-sm border border-border/60">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead className="sticky top-0 bg-scan">
                      <tr className="text-[10px] uppercase tracking-wider text-muted-foreground">
                        <th className="px-2.5 py-1.5 font-medium">TIME</th>
                        <th className="px-2.5 py-1.5 font-medium">SEV</th>
                        <th className="px-2.5 py-1.5 font-medium">SCORE</th>
                        <th className="px-2.5 py-1.5 font-medium">SENSOR</th>
                        <th className="px-2.5 py-1.5 font-medium">DETAIL</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(events ?? []).slice(0, 40).map((e) => (
                        <tr
                          key={e._id}
                          className={"border-t border-border/50 " + sevBg[e.severity as Severity]}
                        >
                          <td className="whitespace-nowrap px-2.5 py-1.5 tabular-nums text-muted-foreground">
                            {fmtTime(e.ts)}
                          </td>
                          <td
                            className={
                              "whitespace-nowrap px-2.5 py-1.5 font-semibold " +
                              sevClass[e.severity as Severity]
                            }
                          >
                            {e.severity}
                          </td>
                          <td className="whitespace-nowrap px-2.5 py-1.5 tabular-nums text-muted-foreground">
                            {e.score}
                          </td>
                          <td className="whitespace-nowrap px-2.5 py-1.5 text-muted-foreground">
                            {e.source}
                          </td>
                          <td className="px-2.5 py-1.5 text-muted-foreground">{maskIp(detail(e))}</td>
                        </tr>
                      ))}
                      {(events ?? []).length === 0 && (
                        <tr>
                          <td colSpan={5} className="px-2.5 py-6 text-center text-muted-foreground">
                            feed warm-up · waiting for first events
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
                <div className="mt-2 flex items-center justify-between text-[10px] text-muted-foreground">
                  <span>showing {Math.min(40, events?.length ?? 0)} of buffer ({events?.length ?? 0})</span>
                  <span>masked · PII redacted by policy</span>
                </div>
              </Panel>

              <div className="space-y-3">
                <Panel title="ACTIVE ALERTS">
                  {openAlerts.length === 0 && (
                    <p className="text-xs text-muted-foreground">no active alerts</p>
                  )}
                  <ul className="space-y-2">
                    {openAlerts.map((a) => (
                      <li
                        key={a._id}
                        className="rounded-sm border border-border bg-background p-2.5"
                      >
                        <div className="flex items-center justify-between text-[11px]">
                          <span className={"font-semibold " + sevClass[a.severity as Severity]}>
                            {a.severity}
                          </span>
                          <span className="text-muted-foreground">
                            {timeAgo(a.ts, now)} ago
                          </span>
                        </div>
                        <div className="mt-1 text-xs">{a.type}</div>
                        <div className="mt-0.5 truncate text-[10px] text-muted-foreground">
                          {maskIp(detail(a))}
                        </div>
                      </li>
                    ))}
                  </ul>
                </Panel>

                <Panel title="SYSLOG TAPE">
                  <div className="max-h-56 overflow-hidden text-[10px] leading-4 text-muted-foreground">
                    {(events ?? []).slice(0, 12).map((e) => (
                      <div key={e._id} className="flex gap-2">
                        <span className="shrink-0 text-muted-foreground/70">{fmtTime(e.ts)}</span>
                        <span className={"shrink-0 " + sevClass[e.severity as Severity]}>
                          [{e.severity.slice(0, 4)}]
                        </span>
                        <span className="truncate">
                          {e.type.toLowerCase()} sensor={e.source} blocked
                        </span>
                      </div>
                    ))}
                  </div>
                </Panel>
              </div>
            </div>

            <p className="mt-4 text-center text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
              cybershield-ai v1 · demo telemetry · ml-scored · stored in convex
            </p>
          </>
        )}
      </div>
    </main>
  );
}
