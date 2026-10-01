/**
 * PasswordAdvisor — "Password Security Advisor" (dashboard feature).
 *
 * Guidance-first by design: it NEVER asks for or stores a real password.
 * Three tabs:
 *   Create  — passphrase recipe + client-side generator with strength readout
 *   Hygiene — password-hygiene do's / don'ts + breach response steps
 *   MFA     — what multi-factor authentication is, ranked methods, quick start
 *
 * Reuses the existing security library (guide.ts) — nothing is sent anywhere.
 */
import {
  Check,
  ClipboardCopy,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  estimatePasswordStrength,
  generatePassphrase,
  type PasswordStrength,
} from "@/lib/security/guide";
import { cn } from "@/lib/utils";
import { toast } from "sonner";

/* --------------------------------- content --------------------------------- */

const RULES: { title: string; detail: string }[] = [
  {
    title: "Length beats complexity",
    detail: "16+ characters, or 4–5 random words. \"harbor-cactus-raven-pixel42!\" outclasses \"P@ssw0rd1\".",
  },
  {
    title: "One password per account",
    detail: "Reuse is how a single breach becomes ten compromised accounts.",
  },
  {
    title: "Let a password manager hold them",
    detail: "You only memorize one strong master passphrase — the manager generates the rest.",
  },
  {
    title: "No personal information",
    detail: "Names, birthdays, pet names and keyboard patterns are the first things attackers try.",
  },
  {
    title: "Never share it — with anyone",
    detail: "No legitimate support agent, bank or admin will ever ask for your password.",
  },
  {
    title: "Rotate after a breach",
    detail: "If a service reports a leak — or you click a suspicious link — change it immediately.",
  },
];

const HYGIENE_DO = [
  "Store passwords in a reputable password manager",
  "Use a long, unique passphrase for every important account",
  "Save MFA backup codes offline (printed or in your vault)",
  "Change passwords right after any breach notification",
  "Treat security-question answers as secondary passwords — randomize them",
  "Lock your vault with one strong master passphrase + MFA",
];

const HYGIENE_DONT = [
  "Reuse the same password across different sites",
  "Share passwords by email, chat or sticky note",
  "Enter your password after clicking a link in a message",
  "Use easily guessed patterns: name123, SeasonYear, qwerty",
  "Type real passwords into random \"strength tester\" websites",
  "Save passwords in plain text files or browser notes",
];

const BREACH_STEPS = [
  "Change the password on the affected account immediately.",
  "Change it everywhere else you reused that password.",
  "Sign out all sessions and update recovery email/phone.",
  "Enable MFA on the account if it isn't already on.",
  "Watch for follow-up phishing — breaches are followed by scams.",
];

const MFA_TIERS: { name: string; badge: string; tone: "ok" | "warn"; detail: string }[] = [
  {
    name: "Hardware security key",
    badge: "Best",
    tone: "ok",
    detail: "FIDO2 / passkeys — physically phishing-resistant. Perfect for email and admin accounts.",
  },
  {
    name: "Authenticator app (TOTP)",
    badge: "Strong",
    tone: "ok",
    detail: "Time-based codes from an app. Great everyday default; works offline.",
  },
  {
    name: "SMS text codes",
    badge: "Fallback",
    tone: "warn",
    detail: "Better than nothing, but SIM-swap attacks can intercept texts. Upgrade when you can.",
  },
];

const MFA_STEPS = [
  "Open the account's Settings → Security (or \"Two-factor authentication\").",
  "Pick your method: app first, hardware key if you have one, SMS as a last resort.",
  "Save the backup codes somewhere offline — never inside your email inbox.",
  "Sign out unused devices and confirm only yours remain in active sessions.",
];

const STRENGTH_TINT: Record<PasswordStrength["label"], string> = {
  "Very weak": "bg-crit",
  Weak: "bg-crit/70",
  Fair: "bg-warn",
  Strong: "bg-ok/70",
  Excellent: "bg-ok",
};

/* -------------------------------- component -------------------------------- */

export function PasswordAdvisor() {
  const [words, setWords] = useState(4);
  const [withNums, setWithNums] = useState(true);
  const [withSyms, setWithSyms] = useState(true);
  const [suggestion, setSuggestion] = useState(() => generatePassphrase(4));
  const [copied, setCopied] = useState(false);

  const strength = useMemo(() => estimatePasswordStrength(suggestion), [suggestion]);

  function regenerate(nextWords = words, nums = withNums, syms = withSyms) {
    setSuggestion(generatePassphrase(nextWords, { numbers: nums, symbols: syms }));
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(suggestion);
      setCopied(true);
      toast.success("Copied — store it in your password manager.");
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      toast.error("Could not copy — select the text and copy it manually.");
    }
  }

  return (
    <Card className="rounded-2xl border-border shadow-soft">
      <CardHeader className="flex-row items-start justify-between space-y-0">
        <div className="flex items-start gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/15">
            <KeyRound className="size-5 text-primary" />
          </div>
          <div>
            <CardTitle className="text-base">Password Security Advisor</CardTitle>
            <CardDescription>
              Guidance for creating strong, unique passwords — this advisor never asks for your
              real ones.
            </CardDescription>
          </div>
        </div>
        <Badge
          variant="outline"
          className="hidden shrink-0 rounded-full border-ok/25 bg-ok/10 px-2.5 py-0.5 text-[10px] text-ok sm:flex"
        >
          <Lock className="size-3" /> Never asks for passwords
        </Badge>
      </CardHeader>

      <CardContent>
        <Tabs defaultValue="create">
          <TabsList className="mb-4">
            <TabsTrigger value="create">Create a password</TabsTrigger>
            <TabsTrigger value="hygiene">Password hygiene</TabsTrigger>
            <TabsTrigger value="mfa">MFA explained</TabsTrigger>
          </TabsList>

          {/* ------------------------------- CREATE ------------------------------ */}
          <TabsContent value="create">
            <div className="grid gap-4 lg:grid-cols-2">
              {/* generator */}
              <div className="space-y-4 rounded-2xl border border-border bg-scan/50 p-4">
                <div className="flex items-start gap-2.5 rounded-xl border border-primary/25 bg-primary/5 p-3 text-xs leading-5 text-muted-foreground">
                  <Lock className="mt-0.5 size-3.5 shrink-0 text-primary" />
                  <span>
                    <span className="font-semibold text-foreground">Don't enter your real password.</span>{" "}
                    Generate a fresh suggestion below, then store it in your password manager —
                    nothing here is sent or saved.
                  </span>
                </div>

                {/* controls */}
                <div className="flex flex-wrap items-center gap-4">
                  <div className="flex items-center gap-1.5">
                    <span className="text-xs text-muted-foreground">Words</span>
                    {[3, 4, 5].map((n) => (
                      <button
                        key={n}
                        type="button"
                        aria-pressed={words === n}
                        aria-label={`${n} words`}
                        onClick={() => {
                          setWords(n);
                          regenerate(n);
                        }}
                        className={cn(
                          "flex size-7 items-center justify-center rounded-lg border text-xs font-semibold transition-colors cursor-pointer",
                          words === n
                            ? "border-primary/50 bg-primary/15 text-primary"
                            : "border-border text-muted-foreground hover:bg-accent",
                        )}
                      >
                        {n}
                      </button>
                    ))}
                  </div>
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                    <input
                      type="checkbox"
                      checked={withNums}
                      onChange={(e) => {
                        setWithNums(e.target.checked);
                        regenerate(words, e.target.checked, withSyms);
                      }}
                      className="size-4 accent-primary"
                    />
                    Numbers
                  </label>
                  <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                    <input
                      type="checkbox"
                      checked={withSyms}
                      onChange={(e) => {
                        setWithSyms(e.target.checked);
                        regenerate(words, withNums, e.target.checked);
                      }}
                      className="size-4 accent-primary"
                    />
                    Symbols
                  </label>
                </div>

                {/* suggestion */}
                <div className="rounded-xl border border-border bg-background p-3.5">
                  <p
                    className="font-mono text-sm leading-6 break-all select-all"
                    aria-label="Generated passphrase example"
                  >
                    {suggestion}
                  </p>
                </div>

                <div className="flex gap-2">
                  <Button
                    size="sm"
                    className="h-9 flex-1 rounded-xl shadow-soft"
                    onClick={() => regenerate()}
                  >
                    <RefreshCw className="size-3.5" /> Generate another
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-9 flex-1 rounded-xl"
                    onClick={() => void copy()}
                  >
                    {copied ? (
                      <Check className="size-3.5 text-ok" />
                    ) : (
                      <ClipboardCopy className="size-3.5" />
                    )}
                    {copied ? "Copied" : "Copy"}
                  </Button>
                </div>

                {/* strength readout of the suggestion */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-muted-foreground">Estimated strength of this example</span>
                    <span className="font-semibold">
                      {strength.label} · {strength.entropyBits} bits
                    </span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-scan">
                    <div
                      className={cn(
                        "h-full rounded-full transition-all duration-500",
                        STRENGTH_TINT[strength.label],
                      )}
                      style={{ width: `${strength.score}%` }}
                    />
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    Offline crack estimate at ~10¹¹ guesses/s: <span className="font-medium text-foreground/80">{strength.crackTime}</span>
                  </p>
                </div>
              </div>

              {/* rules */}
              <div className="space-y-2.5">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  The rules of a strong password
                </p>
                {RULES.map((r) => (
                  <div
                    key={r.title}
                    className="flex gap-3 rounded-xl border border-border p-3 transition-colors hover:bg-accent/40"
                  >
                    <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-ok/15">
                      <Check className="size-3 text-ok" />
                    </span>
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{r.title}</p>
                      <p className="mt-0.5 text-xs leading-5 text-muted-foreground">{r.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </TabsContent>

          {/* ------------------------------ HYGIENE ----------------------------- */}
          <TabsContent value="hygiene">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2.5 rounded-2xl border border-ok/20 bg-ok/5 p-4">
                <p className="flex items-center gap-2 text-sm font-semibold text-ok">
                  <ShieldCheck className="size-4" /> Do
                </p>
                <ul className="space-y-2.5">
                  {HYGIENE_DO.map((d) => (
                    <li key={d} className="flex gap-2.5 text-xs leading-5">
                      <Check className="mt-0.5 size-3.5 shrink-0 text-ok" />
                      <span>{d}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2.5 rounded-2xl border border-crit/20 bg-crit/5 p-4">
                <p className="flex items-center gap-2 text-sm font-semibold text-crit">
                  <X className="size-4" /> Don't
                </p>
                <ul className="space-y-2.5">
                  {HYGIENE_DONT.map((d) => (
                    <li key={d} className="flex gap-2.5 text-xs leading-5">
                      <X className="mt-0.5 size-3.5 shrink-0 text-crit" />
                      <span>{d}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="mt-4 rounded-2xl border border-border bg-scan/50 p-4">
              <p className="flex items-center gap-2 text-sm font-semibold">
                <TriangleAlert className="size-4 text-warn" />
                If a password leaks — respond in this order
              </p>
              <ol className="mt-3 space-y-2">
                {BREACH_STEPS.map((s, i) => (
                  <li key={s} className="flex gap-3 text-xs leading-5">
                    <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-warn/15 text-[10px] font-bold text-warn">
                      {i + 1}
                    </span>
                    <span>{s}</span>
                  </li>
                ))}
              </ol>
            </div>
          </TabsContent>

          {/* -------------------------------- MFA -------------------------------- */}
          <TabsContent value="mfa">
            <div className="space-y-4">
              <div className="rounded-2xl border border-primary/25 bg-primary/5 p-4 text-xs leading-5 text-muted-foreground">
                <span className="font-semibold text-foreground">Multi-factor authentication (MFA)</span>{" "}
                asks for a second proof of identity after your password — a code, an app prompt or a
                physical key. Even if an attacker steals your password, they can't get in without the
                second factor. It blocks the vast majority of automated account-takeover attacks and
                costs nothing.
              </div>

              <div className="space-y-2.5">
                <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Methods, ranked
                </p>
                {MFA_TIERS.map((t) => (
                  <div
                    key={t.name}
                    className="flex gap-3 rounded-xl border border-border p-3.5 transition-colors hover:bg-accent/40"
                  >
                    <span
                      className={cn(
                        "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full",
                        t.tone === "ok" ? "bg-ok/15" : "bg-warn/15",
                      )}
                    >
                      <ShieldCheck className={cn("size-3", t.tone === "ok" ? "text-ok" : "text-warn")} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                        {t.name}
                        <Badge
                          variant="outline"
                          className={cn(
                            "rounded-full px-2 py-0 text-[10px] font-semibold",
                            t.tone === "ok"
                              ? "border-ok/25 bg-ok/10 text-ok"
                              : "border-warn/25 bg-warn/10 text-warn",
                          )}
                        >
                          {t.badge}
                        </Badge>
                      </p>
                      <p className="mt-0.5 text-xs leading-5 text-muted-foreground">{t.detail}</p>
                    </div>
                  </div>
                ))}
              </div>

              <div className="rounded-2xl border border-border bg-scan/50 p-4">
                <p className="text-sm font-semibold">Turn on MFA in four steps</p>
                <ol className="mt-3 space-y-2">
                  {MFA_STEPS.map((s, i) => (
                    <li key={s} className="flex gap-3 text-xs leading-5">
                      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-primary/15 text-[10px] font-bold text-primary">
                        {i + 1}
                      </span>
                      <span>{s}</span>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="flex items-start gap-2.5 rounded-xl border border-warn/25 bg-warn/10 p-3.5 text-xs leading-5 text-warn">
                <TriangleAlert className="mt-0.5 size-4 shrink-0" />
                <span>
                  <span className="font-semibold">Never approve a prompt you didn't start.</span> An
                  unexpected MFA push means someone already has your password — deny it and change
                  your password. And no legitimate person will ever ask you to read a code aloud.
                </span>
              </div>
            </div>
          </TabsContent>
        </Tabs>

        {/* footer links */}
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border pt-4">
          <Button asChild variant="outline" size="sm" className="h-8 rounded-xl text-xs">
            <Link to="/security">
              <ShieldCheck className="size-3.5" /> Full lessons &amp; quiz in Security Center
            </Link>
          </Button>
          <Button asChild variant="outline" size="sm" className="h-8 rounded-xl text-xs">
            <Link
              to={`/assistant?prompt=${encodeURIComponent(
                "Explain password hygiene and how to set up multi-factor authentication, in plain language for a beginner.",
              )}`}
            >
              Ask CyberShield AI about passwords &amp; MFA
            </Link>
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
