import { Button } from "@/components/ui/button";
import { useAuth } from "@/hooks/use-auth";
import { ShieldCheck, ArrowRight, Terminal } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router";

const BOOT_LINES = [
  "$ cybershield init --mode=live",
  "» loading sensor fleet .......... OK",
  "» attaching edge gateways ....... OK",
  "» calibrating anomaly models .... OK",
  "» threat feed: ONLINE",
];

const FEATURES: { cmd: string; desc: string }[] = [
  {
    cmd: "monitor --realtime",
    desc: "Every packet, every request, scored against live anomaly models. Detections stream in the moment they happen — not on a 15-minute batch delay.",
  },
  {
    cmd: "classify --auto",
    desc: "Events are triaged into CRITICAL / HIGH / MEDIUM / LOW the instant they land, so your team works the queue that matters first.",
  },
  {
    cmd: "block --policy=enforce",
    desc: "Known-bad sources are dropped at the edge automatically. The dashboard shows every enforcement action with the rule that fired.",
  },
  {
    cmd: "report --audit",
    desc: "PII is masked by policy and every event is preserved in an append-only buffer, ready for audit export.",
  },
];

function useBootSequence() {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    if (shown >= BOOT_LINES.length) return;
    const t = window.setTimeout(() => setShown((s) => s + 1), 420);
    return () => window.clearTimeout(t);
  }, [shown]);
  return shown;
}

export default function Landing() {
  const { isAuthenticated, isLoading } = useAuth();
  const navigate = useNavigate();
  const bootCount = useBootSequence();

  const primary = {
    label: isAuthenticated ? "Open dashboard" : "Launch console",
    to: isAuthenticated ? "/dashboard" : "/auth?returnTo=%2Fdashboard",
  };

  return (
    <main className="min-h-screen bg-background text-foreground">
      {/* top bar */}
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
          <div className="flex items-center gap-3">
            <ShieldCheck className="size-5 text-ok" />
            <div className="leading-tight">
              <div className="text-sm font-semibold tracking-tight">CyberShield-AI</div>
              <div className="text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
                threat operations console
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {!isLoading && isAuthenticated ? (
              <Button
                asChild
                size="sm"
                className="h-8 rounded-sm px-3 text-[11px] uppercase tracking-wider"
              >
                <Link to="/dashboard">Dashboard</Link>
              </Button>
            ) : (
              <>
                <Button
                  asChild
                  variant="ghost"
                  size="sm"
                  className="h-8 rounded-sm px-3 text-[11px] uppercase tracking-wider hover:bg-scan"
                >
                  <Link to="/auth">Sign in</Link>
                </Button>
                <Button
                  asChild
                  size="sm"
                  className="h-8 rounded-sm px-3 text-[11px] uppercase tracking-wider"
                >
                  <Link to="/auth?returnTo=%2Fdashboard">Get access</Link>
                </Button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* hero */}
      <section className="border-b border-border">
        <div className="mx-auto grid max-w-6xl gap-8 px-4 py-14 lg:grid-cols-2 lg:py-20">
          <div className="flex flex-col justify-center">
            <p className="mb-3 text-[11px] uppercase tracking-[0.25em] text-ok">
              // live threat dashboard · v1
            </p>
            <h1 className="text-3xl font-bold leading-tight tracking-tight sm:text-4xl">
              See every attack
              <br />
              <span className="text-ok">as it happens.</span>
            </h1>
            <p className="mt-4 max-w-md text-sm leading-6 text-muted-foreground">
              CyberShield-AI streams your network&apos;s security telemetry into one
              terminal-grade console: live events, severity triage, and automatic
              enforcement — monitored in real time, on one screen.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Button
                asChild
                className="h-9 gap-2 rounded-sm px-4 text-xs uppercase tracking-wider"
              >
                <Link to={primary.to}>
                  <Terminal className="size-4" />
                  {primary.label}
                </Link>
              </Button>
              <Button
                asChild
                variant="outline"
                className="h-9 gap-2 rounded-sm border-border px-4 text-xs uppercase tracking-wider hover:bg-scan"
              >
                <Link to="/auth">
                  Continue as guest <ArrowRight className="size-3.5" />
                </Link>
              </Button>
            </div>
            <p className="mt-4 text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
              no agents to install · reads your existing sensors
            </p>
          </div>

          {/* terminal window */}
          <div className="overflow-hidden rounded-md border border-border bg-card shadow-sm">
            <div className="flex items-center gap-2 border-b border-dashed border-border px-4 py-2">
              <span className="size-2 rounded-full bg-crit/70" />
              <span className="size-2 rounded-full bg-warn/70" />
              <span className="size-2 rounded-full bg-ok/70" />
              <span className="ml-2 text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
                cybershield — boot.log
              </span>
            </div>
            <div className="space-y-1.5 px-4 py-4 text-xs leading-5">
              {BOOT_LINES.slice(0, bootCount).map((line, i) => (
                <div
                  key={i}
                  className={
                    line.startsWith("$")
                      ? "text-foreground"
                      : line.includes("ONLINE")
                        ? "font-semibold text-ok"
                        : "text-muted-foreground"
                  }
                >
                  {line}
                </div>
              ))}
              {bootCount >= BOOT_LINES.length && (
                <div className="flex items-center gap-2 pt-1 text-ok">
                  <span className="inline-block h-3.5 w-2 animate-pulse bg-ok" />
                  <span className="text-muted-foreground">
                    dashboard ready — awaiting operator
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* feature manifest */}
      <section className="border-b border-border bg-card">
        <div className="mx-auto max-w-6xl px-4 py-14">
          <p className="mb-1 text-[11px] uppercase tracking-[0.25em] text-muted-foreground">
            // capabilities
          </p>
          <h2 className="mb-8 text-xl font-semibold tracking-tight">
            What the console does on day one
          </h2>
          <div className="grid gap-px overflow-hidden rounded-md border border-border bg-border sm:grid-cols-2">
            {FEATURES.map((f) => (
              <div key={f.cmd} className="bg-card p-5">
                <div className="mb-2 flex items-center gap-2">
                  <span className="text-ok">$</span>
                  <code className="text-xs font-semibold tracking-tight">{f.cmd}</code>
                </div>
                <p className="text-xs leading-5 text-muted-foreground">{f.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* live strip */}
      <section className="border-b border-border bg-scan">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4 text-[11px] text-muted-foreground">
          <span className="flex items-center gap-2">
            <span className="relative flex size-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-ok/60" />
              <span className="relative inline-flex size-2 rounded-full bg-ok" />
            </span>
            feed status: <span className="text-ok">LIVE</span>
          </span>
          <span>events triaged automatically · enforcement at the edge · PII masked</span>
        </div>
      </section>

      {/* final CTA */}
      <section className="mx-auto max-w-6xl px-4 py-16 text-center">
        <h2 className="text-xl font-semibold tracking-tight">
          Ready when you are.
        </h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-muted-foreground">
          Sign in and the console comes up with a live feed in seconds.
        </p>
        <Button
          asChild
          className="mt-6 h-9 gap-2 rounded-sm px-5 text-xs uppercase tracking-wider"
        >
          <Link to={primary.to}>
            {primary.label} <ArrowRight className="size-3.5" />
          </Link>
        </Button>
      </section>

      <footer className="border-t border-border">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-4 text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
          <span>cybershield-ai</span>
          <span>v1 · demo telemetry</span>
        </div>
      </footer>
    </main>
  );
}
