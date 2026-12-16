import { AppShell, PageHeading } from "@/components/app/AppShell";
import { StatCard, ScanLoadingPanel } from "@/components/app/ScanWidgets";
import { AreaSpark, Donut } from "@/components/app/charts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/convex/_generated/api";
import type { Doc } from "@/convex/_generated/dataModel";
import { useQuery } from "@/lib/convex-client";
import { useMemo as useMemoOrig } from "react";
import { useState as useStateOrig } from "react";
import { useEffect } from "react";

import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Radar,
  Search,
  Server,
  ShieldCheck,
  ShieldX,
  Siren,
  Wifi,
} from "lucide-react";
import {
  isOffline,
  connectionState,
  checkConnectivity,
  onConnectivityChange,
} from "@/offline-threat-monitor/connectivity";
import {
  useOfflineThreatMonitor,
  type EngineInput,
  type ScoredEvent,
  type DetectionSummary,
} from "@/offline-threat-monitor/react";

const SEV_META = {
  CRITICAL: { badge: "bg-crit/10 text-crit border-crit/25", chart: "#f87171", bar: "bg-crit" },
  HIGH: { badge: "bg-warn/10 text-warn border-warn/25", chart: "#fbbf24", bar: "bg-warn" },
  MEDIUM: { badge: "bg-scan text-foreground border-border", chart: "#94a3b8", bar: "bg-foreground/40" },
  LOW: { badge: "bg-muted text-muted-foreground border-border", chart: "#64748b", bar: "bg-muted-foreground/40" },
} as const;

type Severity = keyof typeof SEV_META;

const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

/** Map a Severity label to the corresponding lowercase field on DetectionSummary. */
function severityValue(summary: DetectionSummary, s: Severity): number {
  switch (s) {
    case "CRITICAL": return summary.critical;
    case "HIGH": return summary.high;
    case "MEDIUM": return summary.medium;
    case "LOW": return summary.low;
    default: return 0;
  }
}

const IP_RE = /(\d{1,3}\.){3}\d{1,3}/g;
const maskIp = (s: string) => s.replace(IP_RE, (m) => `${m.split(".")[0]}.${m.split(".")[1]}.xxx.xxx`);

function pad(n: number) {
  return String(n).padStart(2, "0");
}

function fmtTime(ts: number) {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function timeAgo(ts: number, now: number) {
  const s = Math.max(0, Math.floor((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

/** Threat Monitor — live network telemetry feed (offline-first).
 *
 * Two operating modes share one responsive shell:
 *  - Online: the existing Convex `threatEvents` live feed (no behavioural change).
 *  - Offline: the local detection engine + local IndexedDB store + connectivity
 *    listener. The dashboard never stops monitoring and always reports a status
 *    chip and the "OFFLINE MONITORING" badge.
 */
export default function ThreatMonitor() {
  // The sensor simulation only starts when the user explicitly starts it.
  const [monitoring, setMonitoring] = useStateOrig(false);

  // Connectivity + local offline monitor. Kept stable across re-renders so the
  // offline UX updates reactively without re-running detection.
  const [conn] = useStateOrig(() => checkConnectivity());
  const local = useOfflineThreatMonitor([]);

  // Online branch: keep the existing Convex live feed exactly as it works.
  const events = useQuery(
    api.threats.recent,
    monitoring ? { limit: 60 } : "skip",
  );
  const summary = useQuery(
    api.threats.summary,
    monitoring ? { windowMs: 60 * 60_000 } : "skip",
  );

  const [now, setNow] = useStateOrig(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  const [query, setQuery] = useStateOrig("");

  const loading = monitoring && (events === undefined || summary === undefined);

  const filtered = useMemoOrig(() => {
    const source = isOffline() ? (local.events ?? []) : (events ?? []);
    const list = source as unknown as Doc<"threatEvents">[];
    if (!query.trim()) return list;
    const q = query.toLowerCase();
    return list.filter(
      (e) =>
        String(e.type).toLowerCase().includes(q) ||
        String(e.source).toLowerCase().includes(q) ||
        String(e.severity).toLowerCase().includes(q),
    );
  }, [events, query, local.events]);

  const masterSummary: DetectionSummary = isOffline()
    ? local.summary
    : {
        low: summary?.bySeverity?.LOW ?? 0,
        medium: summary?.bySeverity?.MEDIUM ?? 0,
        high: summary?.bySeverity?.HIGH ?? 0,
        critical: summary?.bySeverity?.CRITICAL ?? 0,
        total: summary?.total ?? 0,
      };

  const crit = masterSummary.critical;
  const high = masterSummary.high;
  const status: "Alert" | "Elevated" | "Nominal" =
    crit >= 2 ? "Alert" : crit + high >= 3 ? "Elevated" : "Nominal";

  const topTypes = useMemoOrig(() => {
    const source = isOffline() ? local.events ?? [] : (events ?? []);
    const list = source as unknown as Doc<"threatEvents">[];
    const counts = new Map<string, number>();
    for (const e of list) counts.set(e.type, (counts.get(e.type) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [events, local.events]);

  const detectedThreats = isOffline() ? local.detected : [] as any;
  const detectedCount = detectedThreats.length;
  const alerts = isOffline()
    ? (local.alerts ?? [])
    : (masterSummary.critical > 0 || masterSummary.high > 0
        ? (detectedThreats as ScoredEvent[])
        : []);

  return (
    <AppShell>
      <PageHeading
        title="Threat Monitor"
        subtitle={
          isOffline()
            ? "Offline monitoring — events are detected, scored, and stored locally until the internet returns."
            : "Live network telemetry from the sensor fleet — scored by the classification model."
        }
      >
        <div className="flex flex-wrap items-center gap-3">
          <Badge
            variant="outline"
            className={
              "gap-1.5 rounded-full px-3 py-1.5 text-xs font-semibold " +
              (isOffline()
                ? "border-amber-500/25 bg-amber-500/10 text-amber-500"
                : "border-ok/25 bg-ok/10 text-ok")
            }
          >
            {isOffline() ? (
              <Siren className="size-3.5" />
            ) : (
              <Wifi className="size-3.5" />
            )}
            {isOffline() ? "OFFLINE MONITORING" : "LIVE"}
          </Badge>
          <Badge
            variant="outline"
            className={
              "gap-1.5 rounded-full px-3 py-1.5 text-xs font-semibold " +
              (status === "Nominal"
                ? "border-ok/25 bg-ok/10 text-ok"
                : status === "Alert"
                  ? "border-crit/25 bg-crit/10 text-crit"
                  : "border-warn/25 bg-warn/10 text-warn")
            }
          >
            {status === "Nominal" ? (
              <ShieldCheck className="size-3.5" />
            ) : status === "Alert" ? (
              <ShieldX className="size-3.5" />
            ) : (
              <Siren className="size-3.5" />
            )}
            {status}
          </Badge>
        </div>
      </PageHeading>

      {!monitoring ? (
        /* start screen — ask before streaming */
        <Card className="rounded-2xl border-border shadow-soft">
          <CardContent className="flex flex-col items-center gap-5 py-20 text-center">
            <div className="relative flex size-16 items-center justify-center">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary/15" />
              <span className="relative flex size-14 items-center justify-center rounded-2xl bg-primary/10">
                <Radar className="size-7 text-primary" />
              </span>
            </div>
            <div>
              <p className="text-base font-semibold">Threat monitor is idle</p>
              <p className="mx-auto mt-1.5 max-w-md text-sm leading-6 text-muted-foreground">
                {isOffline()
                  ? "Monitoring is already running locally. Events are detected, scored, and stored on your device — no internet is required."
                  : "Start monitoring to begin streaming live network events from the sensor fleet — scored by the classification model in realtime. Nothing runs until you start."}
              </p>
            </div>
            <Button
              className="h-11 rounded-xl px-6 text-sm shadow-soft glow-primary cursor-pointer"
              onClick={() => setMonitoring(true)}
            >
              <Radar className="size-4" />
              {isOffline() ? "Run local monitor" : "Start monitoring"}
            </Button>
            <p className="text-[11px] text-muted-foreground">
              Demo telemetry only — generated locally, no external feeds are contacted.
            </p>
          </CardContent>
        </Card>
      ) : loading ? (
        <ScanLoadingPanel message="Connecting to sensor feed…" />
      ) : (
        <>
          {/* metric cards */}
          <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="Number of detected threats"
              value={String(detectedCount)}
              caption={isOffline() ? "scored locally for you" : "events in last 60 minutes"}
              icon={Activity}
              iconClass="bg-primary/10 text-primary"
            />
            <StatCard
              label="Critical"
              value={crit}
              caption="immediate attention"
              icon={Siren}
              iconClass="bg-crit/10 text-crit"
            />
            <StatCard
              label="High"
              value={high}
              caption="elevated severity"
              icon={Activity}
              iconClass="bg-warn/10 text-warn"
            />
            <StatCard
              label="Local events stored"
              value={String(local.pending ?? 0)}
              caption="ready to resync on reconnect"
              icon={Server}
              iconClass="bg-amber-500/10 text-amber-500"
            />
          </div>

          {/* charts */}
          <div className="mb-6 grid gap-4 lg:grid-cols-3">
            <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
              <CardHeader className="flex-row items-start justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">
                    {isOffline() ? "Local Threat Activity" : "Threat Activity"}
                  </CardTitle>
                  <CardDescription>
                    {isOffline()
                      ? "Detected by the local engine · events cluster into 1-minute windows"
                      : "Events per 10s window · last 2 minutes"}
                  </CardDescription>
                </div>
                <span
                  className={`flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    isOffline()
                      ? "border-amber-500/25 bg-amber-500/10 text-amber-500"
                      : "border-ok/25 bg-ok/10 text-ok"
                  }`}
                >
                  {isOffline() ? (
                    <>
                      <span className="relative flex size-1.5">
                        <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-amber-500/60" />
                        <span className="relative inline-flex size-1.5 rounded-full bg-amber-500" />
                      </span>
                      OFFLINE
                    </>
                  ) : (
                    <>
                      <span className="relative flex size-1.5">
                        <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
                        <span className="relative inline-flex size-1.5 rounded-full bg-ok" />
                      </span>
                      LIVE
                    </>
                  )}
                </span>
              </CardHeader>
              <CardContent>
                <div className="h-36">
                  {isOffline() ? (
                    <AreaSpark
                      values={masterSummary ? [masterSummary.critical, masterSummary.high, masterSummary.medium, masterSummary.low] : []}
                    />
                  ) : (
                    <AreaSpark values={summary?.buckets ?? []} />
                  )}
                </div>
              </CardContent>
            </Card>

            <Card className="rounded-2xl border-border shadow-soft">
              <CardHeader>
                <CardTitle className="text-base">Severity Breakdown</CardTitle>
                <CardDescription>
                  {isOffline()
                    ? "Local engine scores"
                    : "Model-scored events, last hour"}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex items-center gap-5">
                <Donut
                  segments={SEVERITIES.map((s) => ({
                    value: severityValue(masterSummary, s),
                    color: SEV_META[s].chart,
                  }))}
                  centerLabel={String(masterSummary.total)}
                  centerSub={isOffline() ? "events / local" : "events / 1h"}
                />
                <div className="space-y-2">
                  {SEVERITIES.map((s) => (
                    <div key={s} className="flex items-center gap-2 text-xs">
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: SEV_META[s].chart }}
                      />
                      <span className="text-muted-foreground">{s}</span>
                      <span className="ml-auto pl-4 font-semibold tabular-nums">
                        {severityValue(masterSummary, s) ?? 0}
                      </span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* feed + top vectors */}
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
              <CardHeader className="flex-row items-start justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">
                    {isOffline() ? "Local Event Feed" : "Live Event Feed"}
                  </CardTitle>
                  <CardDescription>
                    {isOffline()
                      ? "Events detected locally and stored in IndexedDB"
                      : "Streaming from edge sensors and WAFs"}
                  </CardDescription>
                </div>
                <div className="relative w-40">
                  <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="Filter…"
                    className="h-9 rounded-xl bg-scan pl-9 text-xs"
                  />
                </div>
              </CardHeader>
              <CardContent>
                <div className="overflow-hidden rounded-xl border border-border">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-scan text-xs uppercase tracking-wide text-muted-foreground">
                      <tr>
                        <th className="px-4 py-2.5 font-medium">Time</th>
                        <th className="px-4 py-2.5 font-medium">Severity</th>
                        <th className="px-4 py-2.5 font-medium">Type</th>
                        <th className="hidden px-4 py-2.5 font-medium md:table-cell">Sensor</th>
                        <th className="hidden px-4 py-2.5 font-medium lg:table-cell">Source host</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filtered.slice(0, 12).map((e: Doc<"threatEvents">) => (
                        <tr
                          key={e._id}
                          className="border-t border-border transition-colors hover:bg-accent/50"
                        >
                          <td className="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums text-muted-foreground">
                            {fmtTime(e.ts)}
                          </td>
                          <td className="px-4 py-3">
                            <Badge
                              variant="outline"
                              className={"rounded-full border " + SEV_META[(e.severity as Severity)].badge}
                            >
                              {e.severity}
                            </Badge>
                          </td>
                          <td className="whitespace-nowrap px-4 py-3 font-medium">{e.type}</td>
                          <td className="hidden whitespace-nowrap px-4 py-3 font-mono text-xs text-muted-foreground md:table-cell">
                            {e.source}
                          </td>
                          <td className="hidden whitespace-nowrap px-4 py-3 font-mono text-xs text-muted-foreground lg:table-cell">
                            {maskIp(e.attackerHost)}
                          </td>
                        </tr>
                      ))}
                      {filtered.length === 0 && (
                        <tr>
                          <td colSpan={5} className="px-4 py-10 text-center text-muted-foreground">
                            {isOffline()
                              ? "No events detected yet — start the local monitor or wait for system events."
                              : "No events match your filter."}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>

            <div className="space-y-4">
              <Card className="rounded-2xl border-border shadow-soft">
                <CardHeader>
                  <CardTitle className="text-base">Top Attack Vectors</CardTitle>
                  <CardDescription>
                    {isOffline() ? "Most frequent locally detected" : "Most frequent, last minutes"}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  {topTypes.length === 0 ? (
                    <p className="text-xs text-muted-foreground">Waiting for events…</p>
                  ) : (
                    topTypes.map(([t, c]) => (
                      <div key={t}>
                        <div className="mb-1 flex items-center justify-between text-xs">
                          <span className="font-medium">{t}</span>
                          <span className="tabular-nums text-muted-foreground">{c}</span>
                        </div>
                        <div className="h-2 overflow-hidden rounded-full bg-scan">
                          <div
                            className="h-full rounded-full bg-primary transition-all duration-500"
                            style={{ width: `${(c / topTypes[0][1]) * 100}%` }}
                          />
                        </div>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              <Card className="rounded-2xl border-border shadow-soft">
                <CardHeader>
                  <CardTitle className="text-base">Local Alerts</CardTitle>
                  <CardDescription>
                    {isOffline()
                      ? "CRITICAL / HIGH events detected while offline"
                      : "Immediate attention, online feed"}
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  {alerts.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      {isOffline()
                        ? "No high-severity events detected yet."
                        : "No alerts to show."}
                    </p>
                  ) : (
                    <div className="max-h-64 overflow-y-auto">
                      {alerts.slice(0, 8).map((a, i) => (
                        <div
                          key={i}
                          className="flex items-start gap-2 rounded-lg border border-border bg-scan/40 p-3"
                        >
                          <AlertTriangle className="size-4 text-crit flex-shrink-0" />
                          <div className="min-w-0">
                            <div className="flex items-center gap-2 text-xs font-semibold">
                              <Badge
                                variant="destructive"
                                className="rounded-full px-1.5 py-0 text-[10px]"
                              >
                                {a.severity}
                              </Badge>
                              <span className="font-mono text-[10px] text-muted-foreground">
                                {fmtTime((a.input as any).ts)}
                              </span>
                            </div>
                            <p className="mt-0.5 text-[11px] text-foreground/80">
                              {a.description}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>

          {/* offline sync banner */}
          {isOffline() && (
            <Card className="mt-4 rounded-2xl border-amber-500/30 bg-amber-500/5">
              <CardContent className="flex flex-wrap items-center justify-between gap-3 gap-2">
                <div className="flex flex-wrap items-center gap-2 gap-1.5">
                  <AlertTriangle className="size-4 text-amber-500" />
                  <p className="text-sm text-amber-500">
                    Offline monitor is running. {local.pending ?? 0} event
                    {local.pending !== 1 ? "s" : ""} queued locally and will sync
                    automatically once the internet returns.
                  </p>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void local.attemptSync()}
                >
                  {local.pending ?? 0} pending
                  <ChevronDown className="size-3" />
                </Button>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </AppShell>
  );
}
