import { AppShell, PageHeading } from "@/components/app/AppShell";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import {
  ACCOUNT_CHECKLIST,
  LESSONS,
  QUIZ,
  estimatePasswordStrength,
  generatePassphrase,
  type PasswordStrength,
} from "@/lib/security/guide";
import { cn } from "@/lib/utils";
import {
  BookOpenCheck,
  Check,
  ClipboardCopy,
  Eye,
  EyeOff,
  GraduationCap,
  KeyRound,
  ListChecks,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";

/* ------------------------------ password tab ------------------------------ */

const STRENGTH_TINT: Record<PasswordStrength["label"], string> = {
  "Very weak": "bg-crit",
  Weak: "bg-crit/70",
  Fair: "bg-warn",
  Strong: "bg-ok/70",
  Excellent: "bg-ok",
};

function PasswordTab() {
  const [pw, setPw] = useState("");
  const [show, setShow] = useState(false);
  const strength = useMemo(() => estimatePasswordStrength(pw), [pw]);

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* analyzer */}
      <Card className="rounded-2xl border-border shadow-soft">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRound className="size-4 text-primary" /> Password strength analyzer
          </CardTitle>
          <CardDescription>
            Runs entirely in your browser — nothing you type is sent anywhere or stored.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="relative">
            <Input
              type={show ? "text" : "password"}
              value={pw}
              onChange={(e) => setPw(e.target.value)}
              placeholder="Type a password to test…"
              className="h-11 rounded-xl bg-scan pr-10"
              autoComplete="off"
              aria-label="Password to analyze"
            />
            <button
              type="button"
              onClick={() => setShow((s) => !s)}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground cursor-pointer"
              aria-label={show ? "Hide password" : "Show password"}
            >
              {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
            </button>
          </div>

          {pw && (
            <>
              <div>
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-semibold">{strength.label}</span>
                  <span className="tabular-nums text-muted-foreground">
                    {strength.score}/100 · {strength.entropyBits} bits entropy
                  </span>
                </div>
                <div className="h-2.5 overflow-hidden rounded-full bg-scan">
                  <div
                    className={cn("h-full rounded-full transition-all duration-500", STRENGTH_TINT[strength.label])}
                    style={{ width: `${Math.max(4, strength.score)}%` }}
                  />
                </div>
                <p className="mt-1.5 text-xs text-muted-foreground">
                  Estimated offline crack time: <span className="font-semibold text-foreground">{strength.crackTime}</span>
                </p>
              </div>

              {strength.suggestions.length > 0 && (
                <ul className="space-y-1.5">
                  {strength.suggestions.map((s, i) => (
                    <li key={i} className="flex items-start gap-2 text-xs leading-5 text-muted-foreground">
                      <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-warn" />
                      {s}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {/* generator + checklist intro */}
      <div className="space-y-4">
        <Card className="rounded-2xl border-border shadow-soft">
          <CardHeader>
            <CardTitle className="text-base">Passphrase generator</CardTitle>
            <CardDescription>Memorable and strong — four random words plus a number and symbol.</CardDescription>
          </CardHeader>
          <CardContent>
            <PassphraseBox />
          </CardContent>
        </Card>

        <Card className="rounded-2xl border-border shadow-soft">
          <CardHeader>
            <CardTitle className="text-base">Why length wins</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-xs leading-5 text-muted-foreground">
            <p>Each extra character multiplies the search space. A 4-word random passphrase typically carries 50+ bits of entropy — far beyond short "complex" passwords.</p>
            <p>Never reuse passwords across accounts: credential-stuffing attacks try breached passwords on every service you use.</p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function PassphraseBox() {
  const [phrase, setPhrase] = useState(() => generatePassphrase());
  return (
    <div className="flex items-center gap-2">
      <code className="min-w-0 flex-1 truncate rounded-xl border border-border bg-scan px-3.5 py-3 text-sm">
        {phrase}
      </code>
      <Button
        variant="outline"
        size="icon"
        className="size-11 shrink-0 rounded-xl cursor-pointer"
        onClick={() => setPhrase(generatePassphrase())}
        aria-label="Generate new passphrase"
      >
        <RefreshCw className="size-4" />
      </Button>
      <Button
        size="icon"
        className="size-11 shrink-0 rounded-xl shadow-soft cursor-pointer"
        onClick={() => {
          void navigator.clipboard?.writeText(phrase);
          toast.success("Passphrase copied to clipboard.");
        }}
        aria-label="Copy passphrase"
      >
        <ClipboardCopy className="size-4" />
      </Button>
    </div>
  );
}

/* ------------------------------ checklist tab ------------------------------ */

function ChecklistTab() {
  const [done, setDone] = useState<Record<string, boolean>>({});
  const totalWeight = ACCOUNT_CHECKLIST.reduce((a, i) => a + i.weight, 0);
  const earned = ACCOUNT_CHECKLIST.filter((i) => done[i.id]).reduce((a, i) => a + i.weight, 0);
  const pct = Math.round((earned / totalWeight) * 100);

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Card className="rounded-2xl border-border shadow-soft lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ListChecks className="size-4 text-primary" /> Account hardening checklist
          </CardTitle>
          <CardDescription>
            Work through these to materially raise your real-world security. Stored locally in this session.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2.5">
          {ACCOUNT_CHECKLIST.map((item) => {
            const checked = !!done[item.id];
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setDone((d) => ({ ...d, [item.id]: !d[item.id] }))}
                className={cn(
                  "flex w-full items-start gap-3 rounded-xl border p-3.5 text-left transition-colors cursor-pointer",
                  checked ? "border-ok/30 bg-ok/5" : "border-border bg-scan/40 hover:bg-scan",
                )}
                aria-pressed={checked}
              >
                <span
                  className={cn(
                    "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-md border transition-colors",
                    checked ? "border-ok bg-ok text-white" : "border-border",
                  )}
                >
                  {checked && <Check className="size-3.5" />}
                </span>
                <span className="min-w-0">
                  <span className={cn("block text-sm font-medium", checked && "text-muted-foreground line-through decoration-ok/50")}>
                    {item.title}
                  </span>
                  <span className="mt-0.5 block text-xs leading-5 text-muted-foreground">{item.detail}</span>
                </span>
                <Badge variant="outline" className="ml-auto shrink-0 rounded-full border-border text-[10px] text-muted-foreground">
                  +{item.weight}
                </Badge>
              </button>
            );
          })}
        </CardContent>
      </Card>

      <Card className="h-fit rounded-2xl border-border shadow-soft">
        <CardHeader>
          <CardTitle className="text-base">Your security score</CardTitle>
          <CardDescription>Weighted from the checklist</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col items-center gap-4 py-6">
          <div className="relative flex size-32 items-center justify-center">
            <svg viewBox="0 0 100 100" className="absolute size-full -rotate-90">
              <circle cx="50" cy="50" r="42" fill="none" stroke="var(--grid-line)" strokeWidth="10" />
              <circle
                cx="50"
                cy="50"
                r="42"
                fill="none"
                stroke={pct >= 70 ? "var(--ok)" : pct >= 40 ? "var(--warn)" : "var(--crit)"}
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={`${(pct / 100) * 264} 264`}
                style={{ transition: "stroke-dasharray 500ms ease" }}
              />
            </svg>
            <span className="text-3xl font-bold tabular-nums">{pct}%</span>
          </div>
          <p className="max-w-[220px] text-center text-xs leading-5 text-muted-foreground">
            {pct >= 80
              ? "Excellent — you're harder to hack than most."
              : pct >= 50
                ? "Good start. Close the remaining gaps for full protection."
                : "You have meaningful exposure. Start with MFA on email and unique passwords."}
          </p>
        </CardContent>
      </Card>
    </div>
  );
}

/* ------------------------------- lessons tab ------------------------------- */

function LessonsTab() {
  const [answers, setAnswers] = useState<Record<string, number>>({});
  const correct = QUIZ.filter((q) => answers[q.id] === q.correct).length;
  const answered = Object.keys(answers).length;

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* lessons */}
      <Card className="rounded-2xl border-border shadow-soft">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <BookOpenCheck className="size-4 text-primary" /> Security lessons
          </CardTitle>
          <CardDescription>Short, practical modules — 2–3 minutes each.</CardDescription>
        </CardHeader>
        <CardContent>
          <Accordion type="single" collapsible className="w-full">
            {LESSONS.map((l) => (
              <AccordionItem key={l.id} value={l.id}>
                <AccordionTrigger className="text-sm">
                  <span className="flex items-center gap-2">
                    <GraduationCap className="size-4 text-muted-foreground" />
                    {l.title}
                    <span className="ml-1 text-[10px] font-normal text-muted-foreground">{l.minutes} min</span>
                  </span>
                </AccordionTrigger>
                <AccordionContent className="space-y-2">
                  {l.points.map((p, i) => (
                    <p key={i} className="flex items-start gap-2 text-xs leading-5 text-muted-foreground">
                      <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-primary/60" />
                      {p}
                    </p>
                  ))}
                </AccordionContent>
              </AccordionItem>
            ))}
          </Accordion>
        </CardContent>
      </Card>

      {/* quiz */}
      <Card className="rounded-2xl border-border shadow-soft">
        <CardHeader>
          <CardTitle className="text-base">Knowledge check</CardTitle>
          <CardDescription>
            {answered === 0
              ? "Answer to test your instincts."
              : `${correct}/${answered} correct${answered === QUIZ.length ? " — quiz complete!" : ""}`}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {QUIZ.map((q) => {
            const picked = answers[q.id];
            const has = picked !== undefined;
            return (
              <div key={q.id} className="rounded-xl border border-border p-3.5">
                <p className="text-sm font-medium">{q.question}</p>
                <div className="mt-2.5 grid gap-1.5">
                  {q.options.map((opt, i) => {
                    const isPicked = picked === i;
                    const isCorrect = q.correct === i;
                    return (
                      <button
                        key={i}
                        type="button"
                        disabled={has}
                        onClick={() => setAnswers((a) => ({ ...a, [q.id]: i }))}
                        className={cn(
                          "flex items-center gap-2 rounded-lg border px-3 py-2 text-left text-xs transition-colors cursor-pointer disabled:cursor-default",
                          !has && "border-border bg-scan/40 hover:border-primary/40 hover:bg-scan",
                          has && isCorrect && "border-ok/40 bg-ok/10 text-ok",
                          has && isPicked && !isCorrect && "border-crit/40 bg-crit/10 text-crit",
                          has && !isCorrect && !isPicked && "border-border opacity-50",
                        )}
                      >
                        {has && isCorrect && <Check className="size-3.5 shrink-0" />}
                        {has && isPicked && !isCorrect && <X className="size-3.5 shrink-0" />}
                        {opt}
                      </button>
                    );
                  })}
                </div>
                {has && (
                  <p className="mt-2 rounded-lg bg-scan/60 px-3 py-2 text-[11px] leading-5 text-muted-foreground">
                    {q.explain}
                  </p>
                )}
              </div>
            );
          })}
        </CardContent>
      </Card>
    </div>
  );
}

/* --------------------------------- page ------------------------------------ */

export default function SecurityCenter() {
  const [tab, setTab] = useState<"password" | "checklist" | "lessons">("password");

  const TABS = [
    { key: "password" as const, label: "Password & account security", icon: KeyRound },
    { key: "checklist" as const, label: "Hardening checklist", icon: ListChecks },
    { key: "lessons" as const, label: "Security education", icon: GraduationCap },
  ];

  return (
    <AppShell>
      <PageHeading
        title="Security Center"
        subtitle="Strengthen your accounts and learn the habits that stop attacks."
      />

      {/* tab bar */}
      <div className="mb-5 flex flex-wrap gap-2">
        {TABS.map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => setTab(t.key)}
            className={cn(
              "flex items-center gap-2 rounded-xl border px-4 py-2.5 text-sm font-medium transition-colors cursor-pointer",
              tab === t.key
                ? "border-primary/40 bg-primary/15 text-primary"
                : "border-border bg-scan/50 text-muted-foreground hover:bg-scan hover:text-foreground",
            )}
            aria-pressed={tab === t.key}
          >
            <t.icon className="size-4" />
            {t.label}
          </button>
        ))}
      </div>

      {tab === "password" && <PasswordTab />}
      {tab === "checklist" && <ChecklistTab />}
      {tab === "lessons" && <LessonsTab />}

      <p className="mt-6 flex items-center gap-1.5 text-[11px] text-muted-foreground">
        <ShieldCheck className="size-3.5 text-ok" />
        Everything on this page runs locally in your browser — passwords are never transmitted or stored.
      </p>
    </AppShell>
  );
}
