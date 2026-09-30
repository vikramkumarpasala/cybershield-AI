import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { useAuth } from "@/hooks/use-auth";
import {
  ArrowRight,
  Check,
  Fingerprint,
  Gauge,
  Globe,
  History,
  Lock,
  Menu,
  MessageSquareWarning,
  Radar,
  ScanSearch,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

const FEATURES = [
  {
    icon: ScanSearch,
    title: "URL Scanner",
    desc: "Paste any link and get an explainable 0–100 risk score — HTTPS, punycode, brand impersonation, shorteners, credential-bait paths and more.",
    tint: "bg-primary/10 text-primary",
  },
  {
    icon: MessageSquareWarning,
    title: "Message Scanner",
    desc: "Analyze suspicious emails, SMS and DMs for urgency pressure, credential harvesting, dangerous attachments and too-good-to-be-true lures.",
    tint: "bg-warn/10 text-warn",
  },
  {
    icon: Sparkles,
    title: "AI Security Assistant",
    desc: "Chat with an AI security expert. Ask how to spot scams, what to do after a bad click, or paste content for a second opinion.",
    tint: "bg-ok/10 text-ok",
  },
  {
    icon: Gauge,
    title: "Live Risk Dashboard",
    desc: "Total, high, medium and low scan counts with risk distribution and 24h activity — your whole phishing posture at a glance.",
    tint: "bg-primary/10 text-primary",
  },
  {
    icon: History,
    title: "Scan History",
    desc: "Every scan is logged with its full indicator breakdown, so you can re-check links, share verdicts and audit what your team analyzed.",
    tint: "bg-crit/10 text-crit",
  },
  {
    icon: Fingerprint,
    title: "Explainable Verdicts",
    desc: "No black boxes. Each verdict lists the exact signals found, the points they contributed, and the recommended action.",
    tint: "bg-ok/10 text-ok",
  },
];

const SAMPLE_CHECKS = [
  { label: "http://paypal-verify.tk/login?id=8812", verdict: "High Risk", tint: "text-crit border-crit/25 bg-crit/10" },
  { label: "https://mail.google.com", verdict: "Safe", tint: "text-ok border-ok/25 bg-ok/10" },
  { label: "\"Your acct is locked! Confirm at bit.ly/3xK…\"", verdict: "High Risk", tint: "text-crit border-crit/25 bg-crit/10" },
  { label: "https://github.com/notifications", verdict: "Safe", tint: "text-ok border-ok/25 bg-ok/10" },
];

const STATS = [
  { value: "40+", label: "Detection heuristics" },
  { value: "<1s", label: "Analysis latency" },
  { value: "100%", label: "Explainable verdicts" },
  { value: "24/7", label: "Assistant availability" },
];

export default function Landing() {
  const { isAuthenticated, isLoading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const primaryCta = isAuthenticated
    ? { label: "Open dashboard", to: "/dashboard" }
    : { label: "Start scanning free", to: "/auth?returnTo=%2Fdashboard" };

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* ------------------------------- navbar ------------------------------- */}
      <header className="sticky top-0 z-40 border-b border-border bg-card/80 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-7xl items-center gap-4 px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex size-9 items-center justify-center rounded-xl bg-primary glow-primary">
              <ShieldCheck className="size-5 text-primary-foreground" />
            </div>
            <span className="text-base font-bold tracking-tight">CyberShield AI</span>
          </Link>

          <nav className="ml-8 hidden items-center gap-6 text-sm font-medium text-muted-foreground md:flex">
            <a href="#features" className="transition-colors hover:text-foreground cursor-pointer">Features</a>
            <a href="#how" className="transition-colors hover:text-foreground cursor-pointer">How it works</a>
            <a href="#product" className="transition-colors hover:text-foreground cursor-pointer">Product</a>
          </nav>

          <div className="ml-auto flex items-center gap-2">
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
          <div className="border-t border-border bg-card px-4 py-3 md:hidden">
            <div className="flex flex-col gap-1 text-sm font-medium">
              <a href="#features" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent cursor-pointer">Features</a>
              <a href="#how" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent cursor-pointer">How it works</a>
              <a href="#product" onClick={() => setMobileOpen(false)} className="rounded-lg px-3 py-2 hover:bg-accent cursor-pointer">Product</a>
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
              "radial-gradient(700px 340px at 18% -5%, oklch(0.77 0.13 205 / 0.14), transparent 70%), radial-gradient(560px 300px at 88% 8%, oklch(0.68 0.2 25 / 0.08), transparent 70%)",
          }}
        />
        <div
          className="pointer-events-none absolute inset-0 opacity-[0.35]"
          style={{
            backgroundImage:
              "linear-gradient(var(--grid-line) 1px, transparent 1px), linear-gradient(90deg, var(--grid-line) 1px, transparent 1px)",
            backgroundSize: "44px 44px",
            maskImage: "radial-gradient(ellipse 80% 60% at 50% 0%, black, transparent)",
            WebkitMaskImage: "radial-gradient(ellipse 80% 60% at 50% 0%, black, transparent)",
          }}
        />

        <div className="relative mx-auto max-w-7xl px-4 pb-16 pt-16 sm:px-6 lg:pb-24 lg:pt-24">
          <div className="mx-auto max-w-3xl text-center">
            <Badge
              variant="outline"
              className="mx-auto mb-5 gap-1.5 rounded-full border-primary/30 bg-primary/10 px-3 py-1.5 text-xs font-medium text-primary"
            >
              <Radar className="size-3.5" /> AI-powered phishing defense
            </Badge>
            <h1 className="text-4xl font-bold leading-tight tracking-tight sm:text-5xl lg:text-6xl">
              Spot the phish.
              <br />
              <span className="text-primary">Before it hooks you.</span>
            </h1>
            <p className="mx-auto mt-5 max-w-xl text-base leading-7 text-muted-foreground sm:text-lg">
              CyberShield AI scans any link or message for phishing patterns, scores the risk
              from 0–100 with explainable signals, and backs it all with an AI security
              assistant that never sleeps.
            </p>
            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Button asChild size="lg" className="h-12 rounded-xl px-6 text-sm shadow-lifted glow-primary">
                <Link to={primaryCta.to}>
                  {primaryCta.label} <ArrowRight className="size-4" />
                </Link>
              </Button>
              <Button asChild size="lg" variant="outline" className="h-12 rounded-xl px-6 text-sm">
                <a href="#product">See the console</a>
              </Button>
            </div>
            <div className="mt-6 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 text-xs text-muted-foreground">
              <span className="flex items-center gap-1.5"><Check className="size-3.5 text-ok" /> No credit card</span>
              <span className="flex items-center gap-1.5"><Check className="size-3.5 text-ok" /> Guest access</span>
              <span className="flex items-center gap-1.5"><Check className="size-3.5 text-ok" /> Results in seconds</span>
            </div>
          </div>

          {/* product mock */}
          <div id="product" className="relative mx-auto mt-14 max-w-5xl scroll-mt-24">
            <div className="overflow-hidden rounded-2xl border border-border bg-card shadow-lifted">
              <div className="flex items-center gap-2 border-b border-border bg-scan px-4 py-3">
                <span className="size-2.5 rounded-full bg-crit/70" />
                <span className="size-2.5 rounded-full bg-warn/70" />
                <span className="size-2.5 rounded-full bg-ok/70" />
                <span className="ml-3 hidden text-xs text-muted-foreground sm:block">
                  app.cybershield.ai/dashboard
                </span>
                <span className="ml-auto flex items-center gap-1.5 rounded-full border border-ok/25 bg-ok/10 px-2 py-0.5 text-[10px] font-semibold text-ok">
                  <span className="size-1.5 rounded-full bg-ok" /> LIVE
                </span>
              </div>
              <div className="grid gap-4 p-4 sm:p-6 lg:grid-cols-3">
                <div className="grid gap-4 sm:grid-cols-2 lg:col-span-2">
                  {[
                    { label: "Total scans", value: "1,284", tint: "text-primary", icon: ScanSearch },
                    { label: "High risk", value: "3", tint: "text-crit", icon: Lock },
                    { label: "Medium risk", value: "17", tint: "text-warn", icon: Radar },
                    { label: "Safe / low", value: "1,264", tint: "text-ok", icon: ShieldCheck },
                  ].map((m) => (
                    <div key={m.label} className="rounded-xl border border-border bg-background p-4">
                      <div className="flex items-center justify-between">
                        <p className="text-xs text-muted-foreground">{m.label}</p>
                        <m.icon className={"size-4 " + m.tint} />
                      </div>
                      <p className="mt-2 text-xl font-bold tabular-nums">{m.value}</p>
                    </div>
                  ))}
                  <div className="rounded-xl border border-border bg-background p-4 sm:col-span-2">
                    <div className="mb-2 flex items-center justify-between">
                      <p className="text-xs font-medium">Scan activity · 24h</p>
                      <span className="text-[10px] text-muted-foreground">auto-updating</span>
                    </div>
                    <MiniSpark />
                  </div>
                </div>
                <div className="rounded-xl border border-border bg-background p-4">
                  <p className="mb-3 text-xs font-medium">Recent verdicts</p>
                  <div className="space-y-2.5">
                    {SAMPLE_CHECKS.map((s) => (
                      <div key={s.label} className="rounded-lg border border-border p-2.5">
                        <p className="truncate text-xs font-medium">{s.label}</p>
                        <span className={"mt-1.5 inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold " + s.tint}>
                          {s.verdict}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
            <p className="mt-4 text-center text-xs text-muted-foreground">
              The actual live console — sign in and scan with your own links and messages.
            </p>
          </div>
        </div>
      </section>

      {/* ------------------------------ features ------------------------------ */}
      <section id="features" className="border-t border-border bg-card scroll-mt-20">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
          <div className="mx-auto max-w-2xl text-center">
            <p className="text-sm font-semibold text-primary">Everything in one console</p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight sm:text-4xl">
              Complete phishing defense, zero noise
            </h2>
            <p className="mt-3 text-muted-foreground">
              Scan links, analyze messages, ask an expert, and keep a full audit trail.
            </p>
          </div>
          <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => (
              <div
                key={f.title}
                className="group rounded-2xl border border-border bg-background p-6 transition-all hover:-translate-y-1 hover:shadow-lifted"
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

      {/* ------------------------------- how it works ------------------------- */}
      <section id="how" className="scroll-mt-20 border-t border-border">
        <div className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
          <div className="mx-auto max-w-2xl text-center">
            <p className="text-sm font-semibold text-primary">How it works</p>
            <h2 className="mt-2 text-3xl font-bold tracking-tight sm:text-4xl">
              From suspicious to certain in three steps
            </h2>
          </div>
          <div className="mt-12 grid gap-5 md:grid-cols-3">
            {[
              { n: "01", title: "Paste it in", desc: "Drop a URL into the URL Scanner or a suspicious email / SMS into the Message Scanner." },
              { n: "02", title: "Get scored", desc: "The heuristic engine runs 40+ structural and linguistic checks and produces a 0–100 risk score." },
              { n: "03", title: "Act with confidence", desc: "Follow the recommended action, review each detected signal, or ask the AI assistant for guidance." },
            ].map((s) => (
              <div key={s.n} className="relative rounded-2xl border border-border bg-card p-6 shadow-soft">
                <span className="text-4xl font-bold text-primary/20">{s.n}</span>
                <h3 className="mt-3 font-semibold tracking-tight">{s.title}</h3>
                <p className="mt-1.5 text-sm leading-6 text-muted-foreground">{s.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* -------------------------------- stats ------------------------------- */}
      <section className="border-t border-border bg-card">
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6">
          <div className="grid gap-8 rounded-2xl border border-border bg-background p-8 shadow-soft sm:grid-cols-2 lg:grid-cols-4 lg:p-10">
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
      <section className="border-t border-border">
        <div className="mx-auto max-w-7xl px-4 py-20 text-center sm:px-6">
          <div className="mx-auto flex size-12 items-center justify-center rounded-2xl bg-primary/10 glow-primary">
            <Globe className="size-6 text-primary" />
          </div>
          <h2 className="mt-6 text-3xl font-bold tracking-tight sm:text-4xl">
            Don't click. Scan first.
          </h2>
          <p className="mx-auto mt-3 max-w-lg text-muted-foreground">
            Sign in with email or explore as a guest — your scanning console is ready in seconds.
          </p>
          <Button asChild size="lg" className="mt-8 h-12 rounded-xl px-8 text-sm shadow-lifted glow-primary">
            <Link to={primaryCta.to}>
              {primaryCta.label} <ArrowRight className="size-4" />
            </Link>
          </Button>
        </div>
      </section>

      {/* -------------------------------- footer ------------------------------ */}
      <footer className="border-t border-border">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-3 px-4 py-8 text-sm text-muted-foreground sm:flex-row sm:px-6">
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-primary" />
            <span className="font-medium text-foreground">CyberShield AI</span>
          </div>
          <span>© {new Date().getFullYear()} CyberShield AI · Heuristic analysis, not a guarantee</span>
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
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.3" />
          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={`0,${h} ${pts} ${w},${h}`} fill="url(#herospark)" />
      <polyline points={pts} fill="none" stroke="#22d3ee" strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}
