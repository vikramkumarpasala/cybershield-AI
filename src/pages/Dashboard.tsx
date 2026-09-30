import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Badge } from "@/components/ui/badge";
import { useAuth } from "@/hooks/use-auth";
import { api } from "@/convex/_generated/api";
import { useAction, useQuery } from "convex/react";
import {
  Bell,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Siren,
  X,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";

/* --------------------------------- helpers --------------------------------- */

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
type Severity = (typeof SEVERITIES)[number];

const sevText: Record<Severity, string> = {
  CRITICAL: "text-crit",
  HIGH: "text-warn",
  MEDIUM: "text-foreground",
  LOW: "text-muted-foreground",
};

const sevBadge: Record<Severity, string> = {
  CRITICAL: "bg-crit/10 text-crit border-crit/20",
  HIGH: "bg-warn/10 text-warn border-warn/20",
  MEDIUM: "bg-scan text-foreground border-border",
  LOW: "bg-muted text-muted-foreground border-border",
};

const sevBar: Record<Severity, string> = {
  CRITICAL: "bg-crit",
  HIGH: "bg-warn",
  MEDIUM: "bg-foreground/30",
  LOW: "bg-muted-foreground/30",
};

const sevChartColor: Record<Severity, string> = {
  CRITICAL: "#dc2626",
  HIGH: "#d97706",
  MEDIUM: "#64748b",
  LOW: "#94a3b8",
};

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
    const p = m.split(".");
    return `${p[0]}.${p[1]}.xxx.xxx`;
  });
}

function timeAgo(ts: number, now: number) {
  const s = Math.max(0, Math.floor((now - ts) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

/* ------------------------------- chart bits -------------------------------- */

function AreaSpark({
  values,
  color = "#4f46e5",
  height = 120,
}: {
  values: number[];
  color?: string;
  height?: number;
}) {
  const w = 600;
  const max = Math.max(1, ...values);
  const step = values.length > 1 ? w / (values.length - 1) : w;
  const pts = values.map((v, i) => [i * step, height - (v / max) * (height - 12) - 6] as const);
  const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]},${p[1]}`).join(" ");
  const area = `${line} L${w},${height} L0,${height} Z`;
  const gid = `grad-${color.replace("#", "")}`;
  return (
    <svg viewBox={`0 0 ${w} ${height}`} className="h-full w-full" preserveAspectRatio="none">
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.25" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gid})`} />
      <path d={line} fill="none" stroke={color} strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
      {pts.length > 0 && (
        <circle cx={pts[pts.length - 1][0]} cy={pts[pts.length - 1][1]} r="4" fill={color} />
      )}
    </svg>
  );
}

function Donut({ segments }: { segments: { value: number; color: string }[] }) {
  const total = Math.max(1, segments.reduce((a, s) => a + s.value, 0));
  const R = 15.9155; // circumference = 100
  let offset = 25;
  return (
    <svg viewBox="0 0 42 42" className="size-32">
      <circle cx="21" cy="21" r={R} fill="none" stroke="#eef1f6" strokeWidth="6" />
      {segments.map((s, i) => {
        const frac = (s.value / total) * 100;
        const el = (
          <circle
            key={i}
            cx="21"
            cy="21"
            r={R}
            fill="none"
            stroke={s.color}
            strokeWidth="6"
            strokeDasharray={`${frac} ${100 - frac}`}
            strokeDashoffset={offset}
            strokeLinecap="butt"
          />
        );
        offset -= frac;
        return el;
      })}
      <text x="21" y="20" textAnchor="middle" className="fill-foreground text-[7px] font-semibold">
        {total}
      </text>
      <text x="21" y="25.5" textAnchor="middle" className="fill-muted-foreground text-[3.2px]">
        events / 1h
      </text>
    </svg>
  );
}

/* ------------------------------- main page --------------------------------- */

export default function Dashboard() {
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  const events = useQuery(api.threats.recent, { limit: 60 });
  const summary = useQuery(api.threats.summary, { windowMs: 60 * 60_000 });
  const tick = useAction(api.threats.tick);

  // Drive the demo ingestion loop; Convex subscriptions push updates back.
  useEffect(() => {
    const timer = window.setInterval(() => {
      void tick({}).catch(() => {});
    }, 2500);
    void tick({}).catch(() => {});
    return () => window.clearInterval(timer);
  }, [tick]);

  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, []);

  // UI state
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [query, setQuery] = useState("");

  const loading = events === undefined || summary === undefined;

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

  const openAlerts = useMemo(
    () =>
      (events ?? [])
        .filter((e) => e.severity === "CRITICAL" || e.severity === "HIGH")
        .slice(0, 4),
    [events],
  );

  const crit = summary?.bySeverity.CRITICAL ?? 0;
  const high = summary?.bySeverity.HIGH ?? 0;
  const status = crit >= 2 ? "Alert" : crit + high >= 3 ? "Elevated" : "Nominal";

  async function handleSignOut() {
    await signOut();
    navigate("/");
  }

  const navItems = [
    { icon: LayoutDashboard, label: "Overview", active: true, href: "#" },
    { icon: Radar, label: "Threat Feed", active: false, href: "#feed" },
    { icon: Siren, label: "Alerts", active: false, href: "#alerts" },
    { icon: Settings, label: "Settings", active: false, href: "#" },
  ];

  const displayName = user?.name ?? user?.email ?? "Operator";
  const initials = displayName
    .split(/[\s@.]+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() ?? "")
    .join("");

  return (
    <div className="min-h-screen bg-background">
      {/* ------------------------------- sidebar ------------------------------ */}
      <aside
        className={
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r bg-sidebar transition-transform duration-200 lg:translate-x-0 " +
          (sidebarOpen ? "translate-x-0" : "-translate-x-full")
        }
      >
        <div className="flex h-16 items-center gap-2.5 border-b px-5">
          <div className="flex size-9 items-center justify-center rounded-xl bg-primary shadow-soft">
            <ShieldCheck className="size-5 text-primary-foreground" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight">CyberShield-AI</div>
            <div className="text-[11px] text-muted-foreground">Threat Intelligence</div>
          </div>
          <button
            className="ml-auto rounded-lg p-1.5 text-muted-foreground hover:bg-accent lg:hidden"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="size-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {navItems.map((item) => (
            <a
              key={item.label}
              href={item.href}
              className={
                "flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer " +
                (item.active
                  ? "bg-primary text-primary-foreground shadow-soft"
                  : "text-muted-foreground hover:bg-accent hover:text-accent-foreground")
              }
            >
              <item.icon className="size-4" />
              {item.label}
              {item.label === "Alerts" && openAlerts.length > 0 && (
                <span className="ml-auto rounded-full bg-crit px-1.5 py-0.5 text-[10px] font-semibold text-white">
                  {openAlerts.length}
                </span>
              )}
            </a>
          ))}
        </nav>

        <div className="border-t p-3">
          <div className="rounded-xl bg-scan p-3.5">
            <div className="flex items-center gap-2 text-xs font-medium">
              <Zap className="size-4 text-primary" />
              Protection active
            </div>
            <p className="mt-1 text-[11px] leading-4 text-muted-foreground">
              Edge enforcement is running on all 8 sensors.
            </p>
          </div>
          <Button
            variant="ghost"
            onClick={handleSignOut}
            className="mt-2 w-full justify-start gap-3 rounded-xl px-3 text-sm font-medium text-muted-foreground hover:text-foreground"
          >
            <LogOut className="size-4" /> Sign out
          </Button>
        </div>
      </aside>

      {/* mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-foreground/20 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* ------------------------------ main area ----------------------------- */}
      <div className="lg:pl-64">
        {/* top navbar */}
        <header className="sticky top-0 z-20 border-b bg-card/80 backdrop-blur">
          <div className="flex h-16 items-center gap-3 px-4 sm:px-6">
            <button
              className="rounded-lg p-2 text-muted-foreground hover:bg-accent lg:hidden"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="size-5" />
            </button>

            <div className="relative hidden w-full max-w-sm sm:block">
              <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search threats, sensors, severities…"
                className="h-10 rounded-xl border-border bg-scan pl-9 text-sm"
              />
            </div>

            <div className="ml-auto flex items-center gap-2">
              <span className="mr-1 hidden items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2.5 py-1 text-[11px] font-medium text-ok md:flex">
                <span className="relative flex size-1.5">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
                  <span className="relative inline-flex size-1.5 rounded-full bg-ok" />
                </span>
                Live
              </span>
              <Button variant="ghost" size="icon" className="relative size-9 rounded-xl cursor-pointer">
                <Bell className="size-4 text-muted-foreground" />
                {openAlerts.length > 0 && (
                  <span className="absolute right-1.5 top-1.5 size-2 rounded-full bg-crit" />
                )}
              </Button>
              <Avatar className="size-9 border shadow-soft">
                <AvatarFallback className="bg-primary text-xs font-semibold text-primary-foreground">
                  {initials}
                </AvatarFallback>
              </Avatar>
            </div>
          </div>
        </header>

        {/* content */}
        <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
          {loading ? (
            <div className="flex items-center justify-center py-32 text-sm text-muted-foreground">
              Connecting to feed…
            </div>
          ) : (
            <>
              {/* page heading */}
              <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Security Overview</h1>
                  <p className="mt-1 text-sm text-muted-foreground">
                    Real-time threat posture across your sensor fleet.
                  </p>
                </div>
                <div className="flex items-center gap-2">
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
                      <ShieldAlert className="size-3.5" />
                    )}
                    {status}
                  </Badge>
                  <Button className="h-9 rounded-xl shadow-soft" size="sm">
                    Export report
                  </Button>
                </div>
              </div>

              {/* metric cards */}
              <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <MetricCard
                  label="Threats Blocked"
                  value={(summary?.total ?? 0).toLocaleString()}
                  delta="+12.4%"
                  deltaUp={true}
                  deltaGood={true}
                  icon={ShieldCheck}
                  iconClass="bg-ok/10 text-ok"
                />
                <MetricCard
                  label="Critical Alerts"
                  value={String(crit)}
                  delta="+2 today"
                  deltaUp={true}
                  deltaGood={false}
                  icon={Siren}
                  iconClass="bg-crit/10 text-crit"
                />
                <MetricCard
                  label="Events Monitored"
                  value={(summary?.total ?? 0).toLocaleString()}
                  delta="last 60 min"
                  deltaUp={false}
                  deltaGood={true}
                  icon={Radar}
                  iconClass="bg-primary/10 text-primary"
                />
                <MetricCard
                  label="Sensors Online"
                  value="8 / 8"
                  delta="all systems go"
                  deltaUp={false}
                  deltaGood={true}
                  icon={Zap}
                  iconClass="bg-warn/10 text-warn"
                />
              </div>

              {/* charts row */}
              <div className="mb-6 grid gap-4 lg:grid-cols-3">
                <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
                  <CardHeader className="flex-row items-start justify-between space-y-0">
                    <div>
                      <CardTitle className="text-base">Threat Activity</CardTitle>
                      <CardDescription>Events per 10s window · last 2 minutes</CardDescription>
                    </div>
                    <Badge variant="outline" className="rounded-full border-border text-muted-foreground">
                      Live
                    </Badge>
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
                      segments={[
                        { value: crit, color: sevChartColor.CRITICAL },
                        { value: high, color: sevChartColor.HIGH },
                        { value: summary?.bySeverity.MEDIUM ?? 0, color: sevChartColor.MEDIUM },
                        { value: summary?.bySeverity.LOW ?? 0, color: sevChartColor.LOW },
                      ]}
                    />
                    <div className="space-y-2">
                      {SEVERITIES.map((s) => (
                        <div key={s} className="flex items-center gap-2 text-xs">
                          <span
                            className="size-2.5 rounded-full"
                            style={{ backgroundColor: sevChartColor[s] }}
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

              {/* feed + alerts row */}
              <div className="grid gap-4 lg:grid-cols-3">
                <Card className="rounded-2xl border-border shadow-soft lg:col-span-2" id="feed">
                  <CardHeader className="flex-row items-start justify-between space-y-0">
                    <div>
                      <CardTitle className="text-base">Live Threat Feed</CardTitle>
                      <CardDescription>
                        Streaming events scored by the classification model
                      </CardDescription>
                    </div>
                    <Input
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Filter…"
                      className="h-9 w-36 rounded-xl bg-scan text-xs"
                    />
                  </CardHeader>
                  <CardContent>
                    <div className="overflow-hidden rounded-xl border">
                      <table className="w-full text-left text-sm">
                        <thead className="bg-scan text-xs uppercase tracking-wide text-muted-foreground">
                          <tr>
                            <th className="px-4 py-2.5 font-medium">Time</th>
                            <th className="px-4 py-2.5 font-medium">Severity</th>
                            <th className="px-4 py-2.5 font-medium">Type</th>
                            <th className="hidden px-4 py-2.5 font-medium md:table-cell">Sensor</th>
                            <th className="hidden px-4 py-2.5 font-medium lg:table-cell">Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filtered.slice(0, 12).map((e) => (
                            <tr key={e._id} className="border-t transition-colors hover:bg-accent/50">
                              <td className="whitespace-nowrap px-4 py-3 tabular-nums text-muted-foreground">
                                {fmtTime(e.ts)}
                              </td>
                              <td className="px-4 py-3">
                                <Badge
                                  variant="outline"
                                  className={"rounded-full border " + sevBadge[e.severity as Severity]}
                                >
                                  {e.severity}
                                </Badge>
                              </td>
                              <td className="whitespace-nowrap px-4 py-3 font-medium">{e.type}</td>
                              <td className="hidden whitespace-nowrap px-4 py-3 text-muted-foreground md:table-cell">
                                {e.source}
                              </td>
                              <td className="hidden max-w-56 truncate px-4 py-3 text-muted-foreground lg:table-cell">
                                {maskIp(`${e.type.toLowerCase()} src=${e.attackerHost} rule=${e.rule}`)}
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

                <div className="space-y-4" id="alerts">
                  <Card className="rounded-2xl border-border shadow-soft">
                    <CardHeader>
                      <CardTitle className="text-base">Priority Alerts</CardTitle>
                      <CardDescription>Needs analyst attention</CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      {openAlerts.length === 0 && (
                        <div className="flex items-center gap-2.5 rounded-xl border border-ok/20 bg-ok/5 p-3.5 text-sm text-ok">
                          <ShieldCheck className="size-4 shrink-0" />
                          All clear — no critical or high alerts right now.
                        </div>
                      )}
                      {openAlerts.map((a) => (
                        <div
                          key={a._id}
                          className="group cursor-pointer rounded-xl border p-3.5 transition-all hover:shadow-lifted"
                        >
                          <div className="flex items-center justify-between">
                            <Badge
                              variant="outline"
                              className={"rounded-full border " + sevBadge[a.severity as Severity]}
                            >
                              {a.severity}
                            </Badge>
                            <span className="text-xs text-muted-foreground">{timeAgo(a.ts, now)}</span>
                          </div>
                          <div className="mt-2 text-sm font-medium">{a.type}</div>
                          <div className="mt-0.5 truncate text-xs text-muted-foreground">
                            via {a.source} · {maskIp(a.attackerHost)}
                          </div>
                        </div>
                      ))}
                    </CardContent>
                  </Card>

                  <Card className="rounded-2xl border-border shadow-soft">
                    <CardHeader>
                      <CardTitle className="text-base">Top Attack Vectors</CardTitle>
                      <CardDescription>Last 60 minutes</CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      {(summary?.topTypes ?? []).map(([t, c]) => {
                        const max = summary?.topTypes[0][1] ?? 1;
                        return (
                          <div key={t}>
                            <div className="mb-1 flex items-center justify-between text-xs">
                              <span className="font-medium">{t}</span>
                              <span className="tabular-nums text-muted-foreground">{c}</span>
                            </div>
                            <div className="h-2 overflow-hidden rounded-full bg-scan">
                              <div
                                className="h-full rounded-full bg-primary transition-all duration-500"
                                style={{ width: `${(c / max) * 100}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </CardContent>
                  </Card>
                </div>
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}

/* ------------------------------ metric card -------------------------------- */

function MetricCard({
  label,
  value,
  delta,
  deltaUp,
  deltaGood,
  icon: Icon,
  iconClass,
}: {
  label: string;
  value: string;
  delta: string;
  deltaUp: boolean;
  deltaGood: boolean;
  icon: React.ComponentType<{ className?: string }>;
  iconClass: string;
}) {
  return (
    <Card className="group rounded-2xl border-border shadow-soft transition-all hover:-translate-y-0.5 hover:shadow-lifted">
      <CardContent className="p-5">
        <div className="flex items-start justify-between">
          <div>
            <p className="text-sm text-muted-foreground">{label}</p>
            <p className="mt-1.5 text-2xl font-bold tracking-tight tabular-nums">{value}</p>
          </div>
          <div className={"flex size-10 items-center justify-center rounded-xl " + iconClass}>
            <Icon className="size-5" />
          </div>
        </div>
        <p
          className={
            "mt-3 flex items-center gap-1 text-xs font-medium " +
            (deltaGood ? "text-ok" : "text-crit")
          }
        >
          {deltaUp ? "▲" : "▼"} <span>{delta}</span>
        </p>
      </CardContent>
    </Card>
  );
}

/* keep Link import used for potential sidebar extensions */
void Link;
