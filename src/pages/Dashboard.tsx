import { AppShell, PageHeading } from "@/components/app/AppShell";
import { SecurityCoach } from "@/components/app/SecurityCoach";
import { PasswordAdvisor } from "@/components/app/PasswordAdvisor";
import { StatCard, ScanLoadingPanel } from "@/components/app/ScanWidgets";
import { AreaSpark, Donut } from "@/components/app/charts";
import { RiskBadge } from "@/components/app/RiskBadge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useAuth } from "@/hooks/use-auth";
import { api } from "@/convex/_generated/api";
import type { Doc } from "@/convex/_generated/dataModel";
import { useAction, useQuery } from "@/lib/convex-client";
import {
  ArrowUpRight,
  Gauge,
  Link2,
  MessageSquareWarning,
  ScanSearch,
  ShieldCheck,
  ShieldX,
  Siren,
  TriangleAlert,
} from "lucide-react";
import { useMemo } from "react";
import { Link } from "react-router";

const LEVEL_META = {
  HIGH: { color: "#f87171", label: "High risk" },
  MEDIUM: { color: "#fbbf24", label: "Medium risk" },
  LOW: { color: "#94a3b8", label: "Low risk" },
  SAFE: { color: "#34d399", label: "Safe" },
} as const;

function truncate(s: string, n = 60) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function timeAgo(ts: number, now: number) {
  const s = Math.max(0, Math.floor((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export default function Dashboard() {
  const { user } = useAuth();
  const stats = useQuery(api.scans.stats, {});
  const recent = useQuery(api.scans.recent, { limit: 8 });
  const myScans = useQuery(api.scans.listMine, { limit: 200 });
  const tick = useAction(api.threats.tick);

  // keep the underlying v1 threat telemetry warm (demo SOC layer)
  void tick;

  const now = Date.now();

  const myStats = useMemo(() => {
    const list = myScans ?? [];
    const byLevel = { HIGH: 0, MEDIUM: 0, LOW: 0, SAFE: 0 };
    for (const s of list) byLevel[s.level]++;
    return { total: list.length, byLevel };
  }, [myScans]);

  const topIndicators = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of myScans ?? []) {
      for (const ind of s.indicators) counts.set(ind.label, (counts.get(ind.label) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [myScans]);

  const loading = stats === undefined || myScans === undefined;

  const displayName = user?.name ?? user?.email ?? "Operator";
  const firstName = displayName.split(/[\s@.]+/)[0];

  return (
    <AppShell>
      <PageHeading
        title={`Welcome back, ${firstName}`}
        subtitle="Your phishing defense posture across URLs and messages."
      >
        <Button asChild className="h-9 rounded-xl shadow-soft">
          <Link to="/scan/url">
            <ScanSearch className="size-4" /> New scan
          </Link>
        </Button>
      </PageHeading>

      {loading ? (
        <ScanLoadingPanel message="Loading your security metrics…" />
      ) : (
        <>
          {/* metric cards */}
          <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="Total scans"
              value={myStats.total.toLocaleString()}
              icon={ScanSearch}
              iconClass="bg-primary/10 text-primary"
              caption="all time"
            />
            <StatCard
              label="High risk"
              value={myStats.byLevel.HIGH}
              icon={Siren}
              iconClass="bg-crit/10 text-crit"
              caption="needs immediate action"
            />
            <StatCard
              label="Medium risk"
              value={myStats.byLevel.MEDIUM}
              icon={TriangleAlert}
              iconClass="bg-warn/10 text-warn"
              caption="verify before proceeding"
            />
            <StatCard
              label="Low / Safe"
              value={myStats.byLevel.LOW + myStats.byLevel.SAFE}
              icon={ShieldCheck}
              iconClass="bg-ok/10 text-ok"
              caption="no phishing indicators"
            />
          </div>

          {/* charts row */}
          <div className="mb-6 grid gap-4 lg:grid-cols-3">
            <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
              <CardHeader className="flex-row items-start justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">Scan Activity</CardTitle>
                  <CardDescription>Scans per 2h window · last 24 hours</CardDescription>
                </div>
                <Badge variant="outline" className="rounded-full border-border text-muted-foreground">
                  24h
                </Badge>
              </CardHeader>
              <CardContent>
                <div className="h-36">
                  <AreaSpark values={stats.activity} />
                </div>
              </CardContent>
            </Card>

            <Card className="rounded-2xl border-border shadow-soft">
              <CardHeader>
                <CardTitle className="text-base">Risk Distribution</CardTitle>
                <CardDescription>All scans, by verdict level</CardDescription>
              </CardHeader>
              <CardContent className="flex items-center gap-5">
                <Donut
                  segments={[
                    { value: stats.byLevel.HIGH, color: LEVEL_META.HIGH.color },
                    { value: stats.byLevel.MEDIUM, color: LEVEL_META.MEDIUM.color },
                    { value: stats.byLevel.LOW, color: LEVEL_META.LOW.color },
                    { value: stats.byLevel.SAFE, color: LEVEL_META.SAFE.color },
                  ]}
                  centerLabel={String(stats.total)}
                  centerSub="total scans"
                />
                <div className="space-y-2">
                  {(["HIGH", "MEDIUM", "LOW", "SAFE"] as const).map((l) => (
                    <div key={l} className="flex items-center gap-2 text-xs">
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: LEVEL_META[l].color }}
                      />
                      <span className="text-muted-foreground">{LEVEL_META[l].label}</span>
                      <span className="ml-auto pl-4 font-semibold tabular-nums">
                        {stats.byLevel[l]}
                      </span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* recent scans + top signals */}
          <div className="grid gap-4 lg:grid-cols-3">
            <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
              <CardHeader className="flex-row items-start justify-between space-y-0">
                <div>
                  <CardTitle className="text-base">Recent Scans</CardTitle>
                  <CardDescription>Latest verdicts across the workspace</CardDescription>
                </div>
                <Button asChild variant="ghost" size="sm" className="h-8 rounded-xl text-xs">
                  <Link to="/history">
                    View all <ArrowUpRight className="size-3.5" />
                  </Link>
                </Button>
              </CardHeader>
              <CardContent>
                {(recent ?? []).length === 0 ? (
                  <div className="flex flex-col items-center gap-3 py-10 text-center">
                    <ShieldCheck className="size-8 text-ok" />
                    <p className="text-sm font-medium">No scans yet</p>
                    <p className="max-w-xs text-xs text-muted-foreground">
                      Run your first scan from the URL or Message scanner — results appear here instantly.
                    </p>
                    <Button asChild size="sm" className="h-8 rounded-xl text-xs shadow-soft">
                      <Link to="/scan/url">Start scanning</Link>
                    </Button>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {(recent ?? []).map((s) => (
                      <div
                        key={s._id}
                        className="flex items-center gap-3 rounded-xl border border-border p-3 transition-colors hover:bg-accent/40"
                      >
                        <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-scan">
                          {s.type === "url" ? (
                            <Link2 className="size-4 text-primary" />
                          ) : (
                            <MessageSquareWarning className="size-4 text-warn" />
                          )}
                        </div>
                        <div className="min-w-0 flex-1">
                          <p className="truncate text-sm font-medium">{truncate(s.input)}</p>
                          <p className="text-xs text-muted-foreground">
                            {s.type === "url" ? "URL" : "Message"} · {timeAgo(s.ts, now)}
                          </p>
                        </div>
                        <RiskBadge level={s.level} size="sm" />
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card className="rounded-2xl border-border shadow-soft">
              <CardHeader>
                <CardTitle className="text-base">Top Detected Signals</CardTitle>
                <CardDescription>From your scans</CardDescription>
              </CardHeader>
              <CardContent>
                {topIndicators.length === 0 ? (
                  <div className="flex items-center gap-2.5 rounded-xl border border-ok/20 bg-ok/5 p-3.5 text-sm text-ok">
                    <ShieldCheck className="size-4 shrink-0" />
                    Nothing suspicious yet — clean record.
                  </div>
                ) : (
                  <div className="space-y-3">
                    {topIndicators.map(([label, count]) => {
                      const max = topIndicators[0][1];
                      return (
                        <div key={label}>
                          <div className="mb-1 flex items-center justify-between gap-2 text-xs">
                            <span className="truncate font-medium">{label}</span>
                            <span className="shrink-0 tabular-nums text-muted-foreground">{count}</span>
                          </div>
                          <div className="h-2 overflow-hidden rounded-full bg-scan">
                            <div
                              className="h-full rounded-full bg-primary transition-all duration-500"
                              style={{ width: `${(count / max) * 100}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* personalized security coach */}
          <div className="mt-6">
            <SecurityCoach userName={firstName} />
          </div>

          {/* password security advisor */}
          <div className="mt-6">
            <PasswordAdvisor />
          </div>

          {/* system panel */}
          <Card className="mt-6 rounded-2xl border-border shadow-soft">
            <CardContent className="flex flex-wrap items-center gap-x-8 gap-y-3 p-5 text-sm">
              <div className="flex items-center gap-2">
                <span className="relative flex size-2">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
                  <span className="relative inline-flex size-2 rounded-full bg-ok" />
                </span>
                <span className="font-medium">Detection engine online</span>
              </div>
              <span className="text-muted-foreground">
                Workspace scans: <span className="font-semibold text-foreground">{stats.total}</span>
              </span>
              <span className="text-muted-foreground">
                Avg risk score: <span className="font-semibold text-foreground">{stats.avgScore}</span>
              </span>
              <span className="text-muted-foreground">
                URLs: <span className="font-semibold text-foreground">{stats.byType.url}</span> · Messages:{" "}
                <span className="font-semibold text-foreground">{stats.byType.message}</span>
              </span>
              <span className="ml-auto flex items-center gap-1.5 text-xs text-muted-foreground">
                <Gauge className="size-3.5" /> Heuristic engine v1
              </span>
            </CardContent>
          </Card>
        </>
      )}
    </AppShell>
  );
}

// keep ShieldX import used in future alert panel extensions
void ShieldX;
