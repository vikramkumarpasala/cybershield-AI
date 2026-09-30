import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useAuth } from "@/hooks/use-auth";
import {
  ArrowRight,
  BarChart3,
  Bell,
  Check,
  Fingerprint,
  Globe,
  LayoutDashboard,
  Menu,
  Radar,
  Search,
  ShieldCheck,
  ShieldX,
  X,
  Zap,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

const FEATURES = [
  {
    icon: Radar,
    title: "Real-Time Detection",
    desc: "Every packet and request is scored the moment it arrives — detections stream in as they happen, not on batch delays.",
    tint: "bg-primary/10 text-primary",
  },
  {
    icon: Fingerprint,
    title: "AI Severity Triage",
    desc: "A classification model assigns CRITICAL→LOW severity with a confidence score, so your team works the most dangerous queue first.",
    tint: "bg-crit/10 text-crit",
  },
  {
    icon: Zap,
    title: "Automatic Enforcement",
    desc: "Known-bad sources are dropped at the edge by policy. Every enforcement action is logged with the rule that fired.",
    tint: "bg-warn/10 text-warn",
  },
  {
    icon: BarChart3,
    title: "Executive Reporting",
    desc: "One click exports your hourly, daily, or audit-ready report — PII masked by default for safe sharing.",
    tint: "bg-ok/10 text-ok",
  },
  {
    icon: Globe,
    title: "Global Sensor Fleet",
    desc: "Edge gateways, WAFs, IDS sensors, and mail relays report into one console with unified event taxonomies.",
    tint: "bg-primary/10 text-primary",
  },
  {
    icon: Bell,
    title: "Smart Alerting",
    desc: "Priority alerts surface only what needs a human — grouped, deduplicated, and ranked by model confidence.",
    tint: "bg-crit/10 text-crit",
  },
];

const STATS = [
  { value: "2.4M+", label: "Events screened daily" },
  { value: "<40ms", label: "Median detection latency" },
  { value: "99.98%", label: "Platform uptime" },
  { value: "8", label: "Sensor types supported" },
];

export default function Landing() {
  const { isAuthenticated, isLoading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const primaryCta = isAuthenticated
    ? { label: "Open dashboard", to: "/dashboard" }
    : { label: "Start free", to: "/auth?returnTo=%2Fdashboard" };

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* ------------------------------- navbar ------------------------------- */}
      <header className="sticky top-0 z-40 border-b bg-card/80 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center gap-4 px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex size-9 items-center justify-center rounded-xl bg-primary shadow-soft">
              <ShieldCheck className="size-5 text-primary-foreground" />
            </div>
            <span className="text-base font-bold tracking-tight">CyberShield-AI</span>
          </Link>

          <nav className="ml-8 hidden items-center gap-6 text-sm font-medium text-muted-foreground md:flex">
            <a href="#features" className="transition-colors hover:text-foreground cursor-pointer">
              Features
            </a>
            <a href="#product" className="transition-colors hover:text-foreground cursor-pointer">
              Product
            </a>
            <a href="#stats" className="transition-colors hover:text-foreground cursor-pointer">
              Why us
            </a>
          </nav>

          <div className="relative ml-auto hidden w-56 lg:block">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <input
              placeholder="Search docs…"
              className="h-9 w-full rounded-xl border border-input bg-scan pl-9 pr-3 text-sm outline-none placeholder:text-muted-foreground focus:ring-2 focus:ring-ring/30"
            />
          </div>

          <div className="ml-auto flex items-center gap-2 lg:ml-0">
            {!isLoading && isAuthenticated ? (
              <Button asChild className="h-9 rounded-xl shadow-soft">
                <Link to="/dashboard">Dashboard</Link>
              </Button>
            ) : (
              <>
                <Button asChild variant="ghost" className="hidden h-9 rounded-xl sm:inline-flex">
                  <Link to="/auth">Sign in</Link>
                </Button>
                <Button asChild className="h-9 rounded-xl shadow-soft">
                  <Link to={primaryCta.to}>{primaryCta.label}</Link>
                </Button>
              </>
            )}
            <button
              className="rounded-lg p-2 text-muted-foreground hover:bg-accent md:hidden cursor-pointer"
              onClick={() => setMobileOpen((o) => !o)}
            >
              {mobileOpen ? <X className="size-5" /> : <Menu className="size-5" />}
            </button>
          </div>
        </div>

        {mobileOpen && (
          <div className="border-t bg-card px-4 py-3 md:hidden">
            <div className="flex flex-col gap-1 text-sm font-medium">
              <a href="#features" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent cursor-pointer">Features</a>
              <a href="#product" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent cursor-pointer">Product</a>
              <a href="#stats" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent cursor-pointer">Why us</a>
              <Link to="/auth" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent">Sign in</Link>
            </div>
          </div>
        )}
      </header>

      {/* -------------------------------- hero -------------------------------- */}
      <section className="relative overflow-hidden">
        <div
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              "radial-gradient(600px 300px at 20% 0%, oklch(0.51 0.21 274 / 0.08), transparent 70%), radial-gradient(500px 260px at 85% 10%, oklch(0.62 0.17 155 / 0.07), transparent 70%)",
          }}
        />
        <div className="relative mx-auto max-w-7xl px-4 pb-16 pt-16 sm:px-6 lg:pb-24 lg:pt-24">
          <div className="mx-auto max-w-3xl text-center">
            <Badge
              variant="outline"
              className="mx-auto mb-5 gap-1.5 rounded-full border-primary/25 bg-primary/5 px-3 py-1.5 text-xs font-medium text-primary"
            >
              <Zap className="size-3.5" /> AI-powered threat intelligence · v1
            </Badge>
            <h1 className="text-4xl font-bold leading-tight tracking-tight sm:text-5xl lg:text-6xl">
              Security your team
              <br />
              <span className="text-primary">actually enjoys using.</span>
            </h1>
            <p className="mx-auto mt-5 max-w-xl text-base leading-7 text-muted-foreground sm:text-lg">
              CyberShield-AI watches your network around the clock, scores every threat with
              machine intelligence, and hands your team a calm, clear console — instead of
              another noisy alert queue.
            </p>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Button asChild size="lg" className="h-12 rounded-xl px-6 text-sm shadow-lifted">
                <Link to={primaryCta.to}>
                  {primaryCta.label} <ArrowRight className="size-4" />
                </Link>
              </Button>
              <Button
                asChild
                size="lg"
                variant="outline"
                className="h-12 rounded-xl px-6 text-sm"
              >
                <a href="#product">
                  <LayoutDashboard className="size-4" /> See the console
                </a>
              </Button>
            </div>
            <div className="mt-6 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-muted-foreground">
              <span className="flex items-center gap-1.5">
                <Check className="size-3.5 text-ok" /> No credit card required
              </span>
              <span className="flex items-center gap-1.5">
                <Check className="size-3.5 text-ok" /> Guest access available
              </span>
              <span className="flex items-center gap-1.5">
                <Check className="size-3.5 text-ok" /> Set up in seconds
              </span>
            </div>
          </div>

          {/* dashboard mock */}
          <div id="product" className="relative mx-auto mt-14 max-w-5xl scroll-mt-24">
            <div className="overflow-hidden rounded-2xl border bg-card shadow-lifted">
              {/* mock window chrome */}
              <div className="flex items-center gap-2 border-b bg-scan px-4 py-3">
                <span className="size-2.5 rounded-full bg-crit/60" />
                <span className="size-2.5 rounded-full bg-warn/60" />
                <span className="size-2.5 rounded-full bg-ok/60" />
                <span className="ml-3 hidden text-xs text-muted-foreground sm:block">
                  app.cybershield.ai/dashboard
                </span>
                <span className="ml-auto flex items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2 py-0.5 text-[10px] font-semibold text-ok">
                  <span className="size-1.5 rounded-full bg-ok" /> LIVE
                </span>
              </div>
              {/* mock body */}
              <div className="grid gap-4 p-4 sm:p-6 lg:grid-cols-3">
                <div className="grid gap-4 sm:grid-cols-3 lg:col-span-2">
                  {[
                    { label: "Threats blocked", value: "1,284", tint: "text-ok", icon: ShieldCheck },
                    { label: "Critical alerts", value: "3", tint: "text-crit", icon: ShieldX },
                    { label: "Sensors online", value: "8 / 8", tint: "text-primary", icon: Radar },
                  ].map((m) => (
                    <div key={m.label} className="rounded-xl border bg-background p-4">
                      <div className="flex items-center justify-between">
                        <p className="text-xs text-muted-foreground">{m.label}</p>
                        <m.icon className={"size-4 " + m.tint} />
                      </div>
                      <p className="mt-2 text-xl font-bold tabular-nums">{m.value}</p>
                    </div>
                  ))}
                  {/* spark */}
                  <div className="rounded-xl border bg-background p-4 sm:col-span-3">
                    <div className="mb-2 flex items-center justify-between">
                      <p className="text-xs font-medium">Threat activity · live</p>
                      <span className="text-[10px] text-muted-foreground">last 2 min</span>
                    </div>
                    <MiniSpark />
                  </div>
                </div>
                {/* mock alerts */}
                <div className="rounded-xl border bg-background p-4">
                  <p className="mb-3 text-xs font-medium">Priority alerts</p>
                  <div className="space-y-2.5">
                    {[
                      { sev: "CRITICAL", type: "SQL_INJECT", tint: "bg-crit/10 text-crit border-crit/20" },
                      { sev: "HIGH", type: "BRUTE_FORCE", tint: "bg-warn/10 text-warn border-warn/20" },
                      { sev: "HIGH", type: "DDOS_BURST", tint: "bg-warn/10 text-warn border-warn/20" },
                      { sev: "MEDIUM", type: "PORT_SCAN", tint: "bg-scan text-foreground border-border" },
                    ].map((a) => (
                      <div key={a.type} className="rounded-lg border p-2.5">
                        <span className={"inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold " + a.tint}>
                          {a.sev}
                        </span>
                        <p className="mt-1.5 text-xs font-medium">{a.type}</p>
                        <p className="text-[10px] text-muted-foreground">edge-gw-01 · auto-blocked</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
            <p className="mt-4 text-center text-xs text-muted-foreground">
              The actual live console — sign in to explore it with streaming demo data.
            </p>
          </div>
        </div>
      </section>

      {/* ------------------------------ features ------------------------------ */}
      <section id="features" className="border-t bg-card scroll-mt-20">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
          <div className="mx-auto max-w-2xl text-center">
            <p className="text-sm font-semibold text-primary">Everything in one console</p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight sm:text-4xl">
              Built for calm, confident response
            </h2>
            <p className="mt-3 text-muted-foreground">
              From raw packets to board-ready reports — CyberShield-AI covers the full loop.
            </p>
          </div>
          <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => (
              <div
                key={f.title}
                className="group rounded-2xl border bg-background p-6 transition-all hover:-translate-y-1 hover:shadow-lifted"
              >
                <div className={"flex size-11 items-center justify-center rounded-xl " + f.tint}>
                  <f.icon className="size-5" />
                </div>
                <h3 className="mt-4 font-semibold tracking-tight">{f.title}</h3>
                <p className="mt-1.5 text-sm leading-6 text-muted-foreground">{f.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* -------------------------------- stats ------------------------------- */}
      <section id="stats" className="scroll-mt-20 border-t">
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6">
          <div className="grid gap-8 rounded-2xl border bg-card p-8 shadow-soft sm:grid-cols-2 lg:grid-cols-4 lg:p-10">
            {STATS.map((s) => (
              <div key={s.label} className="text-center">
                <p className="text-3xl font-bold tracking-tight text-primary">{s.value}</p>
                <p className="mt-1 text-sm text-muted-foreground">{s.label}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* --------------------------------- CTA -------------------------------- */}
      <section className="border-t bg-card">
        <div className="mx-auto max-w-7xl px-4 py-20 text-center sm:px-6">
          <h2 className="text-3xl font-bold tracking-tight sm:text-4xl">
            See your threats clearly. Today.
          </h2>
          <p className="mx-auto mt-3 max-w-lg text-muted-foreground">
            Sign in with email or explore as a guest — the live console comes up with
            streaming data in seconds.
          </p>
          <Button asChild size="lg" className="mt-8 h-12 rounded-xl px-8 text-sm shadow-lifted">
            <Link to={primaryCta.to}>
              {primaryCta.label} <ArrowRight className="size-4" />
            </Link>
          </Button>
        </div>
      </section>

      {/* -------------------------------- footer ------------------------------ */}
      <footer className="border-t">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-3 px-4 py-8 text-sm text-muted-foreground sm:flex-row sm:px-6">
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-primary" />
            <span className="font-medium text-foreground">CyberShield-AI</span>
          </div>
          <span>© {new Date().getFullYear()} CyberShield-AI · Demo telemetry only</span>
        </div>
      </footer>
    </div>
  );
}

/* tiny inline sparkline for the hero mock */
function MiniSpark() {
  const vals = [8, 14, 6, 18, 12, 24, 16, 30, 22, 34, 26, 38, 28, 42, 33, 45, 36, 48, 40, 52];
  const w = 600;
  const h = 80;
  const max = Math.max(...vals);
  const step = w / (vals.length - 1);
  const pts = vals.map((v, i) => `${i * step},${h - (v / max) * (h - 10) - 5}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="h-20 w-full" preserveAspectRatio="none">
      <defs>
        <linearGradient id="herospark" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#4f46e5" stopOpacity="0.25" />
          <stop offset="100%" stopColor="#4f46e5" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={`0,${h} ${pts} ${w},${h}`} fill="url(#herospark)" />
      <polyline points={pts} fill="none" stroke="#4f46e5" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}
