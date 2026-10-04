import { AppShell, PageHeading } from "@/components/app/AppShell";
import { StatCard, ScanLoadingPanel } from "@/components/app/ScanWidgets";
import { AreaSpark, Donut } from "@/components/app/charts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/convex/_generated/api";
import type { Doc } from "@/convex/_generated/dataModel";
import { useQuery } from "convex/react";
import { useEffect } from "react";
import {
  Activity,
  Radar,
  Search,
  Server,
  ShieldCheck,
  ShieldX,
  Siren,
  Wifi,
} from "lucide-react";
import { useMemo, useState } from "react";

const SEV_META = {
  CRITICAL: { badge: "bg-crit/10 text-crit border-crit/25", chart: "#f87171", bar: "bg-crit" },
  HIGH: { badge: "bg-warn/10 text-warn border-warn/25", chart: "#fbbf24", bar: "bg-warn" },
  MEDIUM: { badge: "bg-scan text-foreground border-border", chart: "#94a3b8", bar: "bg-foreground/40" },
  LOW: { badge: "bg-muted text-muted-foreground border-border", chart: "#64748b", bar: "bg-muted-foreground/40" },
} as const;

type Severity = keyof typeof SEV_META;

const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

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

/** Threat Monitor — live network telemetry feed (reuses the v1 SOC backend). */
export default function ThreatMonitor() {
  // The sensor simulation only starts when the user explicitly starts it.
  const [monitoring, setMonitoring] = useState(false);

  // Live Convex queries. React core is already subscribed: whenever
  // `threatEvents` changes, Convex pushes the new snapshot here, so the
  // feed, charts, stats, and status badge all update in realtime — no
  // client-side interval or polling action.
  const events = useQuery(
    api.threats.recent,
    monitoring ? { limit: 60 } : "skip",
  );
  const summary = useQuery(
    api.threats.summary,
    monitoring ? { windowMs: 60 * 60_000 } : "skip",
  );

  const [now, setNow] = useState(() => Date.now());
  // Keep a wall-clock for the timestamp column without driving the feed.
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  const [query, setQuery] = useState("");

  const loading = monitoring && (events === undefined || summary === undefined);

  const filtered = useMemo(() => {
    const list = events ?? [];
    if (!query.trim()) return list;
    const q = query.toLowerCase();
    return list.filter(
      (e) =>
        e.type.toLowerCase().includes(q) ||
        e.source.toLowerCase().includes(q) ||
        e.severity.toLowerCase().includes(q),
    );
  }, [events, query]);

  const crit = summary?.bySeverity.CRITICAL ?? 0;
  const high = summary?.bySeverity.HIGH ?? 0;
  const status: "Alert" | "Elevated" | "Nominal" =
    crit >= 2 ? "Alert" : crit + high >= 3 ? "Elevated" : "Nominal";

  const topTypes = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of events ?? []) counts.set(e.type, (counts.get(e.type) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [events]);

  return (
    <AppShell>
      <PageHeading
        title="Threat Monitor"
        subtitle="Live network telemetry from the sensor fleet — scored by the classification model."
      >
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
                Start monitoring to begin streaming live network events from the sensor
                fleet — scored by the classification model in realtime. Nothing runs until
                you start.
              </p>
            </div>
            <Button
              className="h-11 rounded-xl px-6 text-sm shadow-soft glow-primary cursor-pointer"
              onClick={() => setMonitoring(true)}
            >
              <Radar className="size-4" /> Start monitoring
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
              label="Events Monitored"
              value={(summary?.total ?? 0).toLocaleString()}
              caption="last 60 minutes"
              icon={Radar}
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
              label="Sensors Online"
              value="8 / 8"
              caption="all systems go"
              icon={Wifi}
              iconClass="bg-ok/10 text-ok"
            />
          </div>

          {/* charts */}
          <div className="mb-6 grid gap-4 lg:grid-cols-3">
            <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
              <CardHeader className="flex-row items-start justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">Threat Activity</CardTitle>
                  <CardDescription>Events per 10s window · last 2 minutes</CardDescription>
                </div>
                <span className="flex items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2 py-0.5 text-[10px] font-semibold text-ok">
                  <span className="relative flex size-1.5">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
                    <span className="relative inline-flex size-1.5 rounded-full bg-ok" />
                  </span>
                  LIVE
                </span>
              </CardHeader>
              <CardContent>
                <div className="h-36">
                  <AreaSpark values={summary?.buckets ?? []} />
                </div>
              </CardContent>
            </Card>

            <Card className="rounded-2xl border-border shadow-soft">
              <CardHeader>
                <CardTitle className="text-base">Severity Breakdown</CardTitle>
                <CardDescription>Model-scored events, last hour</CardDescription>
              </CardHeader>
              <CardContent className="flex items-center gap-5">
                <Donut
                  segments={SEVERITIES.map((s) => ({
                    value: summary?.bySeverity[s] ?? 0,
                    color: SEV_META[s].chart,
                  }))}
                  centerLabel={String(summary?.total ?? 0)}
                  centerSub="events / 1h"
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
                        {summary?.bySeverity[s] ?? 0}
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
                  <CardTitle className="text-base">Live Event Feed</CardTitle>
                  <CardDescription>Streaming from edge sensors and WAFs</CardDescription>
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
                        <tr key={e._id} className="border-t border-border transition-colors hover:bg-accent/50">
                          <td className="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums text-muted-foreground">
                            {fmtTime(e.ts)}
                          </td>
                          <td className="px-4 py-3">
                            <Badge variant="outline" className={"rounded-full border " + SEV_META[e.severity as Severity].badge}>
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
                            No events match your filter.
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
                  <CardDescription>Most frequent, last minutes</CardDescription>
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
                <CardContent className="p-5">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    <Server className="size-4 text-primary" /> Sensor fleet
                  </div>
                  <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-muted-foreground">
                    {[
                      "edge-gw-01",
                      "edge-gw-02",
                      "waf-nginx-a",
                      "waf-nginx-b",
                      "ids-sensor-3",
                      "ids-sensor-7",
                      "api-gateway",
                      "mail-relay",
                    ].map((s) => (
                      <div
                        key={s}
                        className="flex items-center gap-1.5 rounded-lg border border-border bg-scan/50 px-2 py-1.5"
                      >
                        <span className="size-1.5 rounded-full bg-ok" />
                        {s}
                      </div>
                    ))}
                  </div>
                  <p className="mt-3 text-[10px] text-muted-foreground">
                    Demo telemetry generated by the built-in sensor simulation — no external
                    feeds are contacted.
                  </p>
                </CardContent>
              </Card>
            </div>
          </div>
        </>
      )}
    </AppShell>
  );
}
