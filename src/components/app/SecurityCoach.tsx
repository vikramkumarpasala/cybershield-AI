/**
 * SecurityCoach — Personalized Security Coach (dashboard feature).
 *
 * The coach asks 5 quick habit questions (MFA, software updates, session
 * reviews, privacy settings, unique passwords) and turns the answers into a
 * prioritized defensive checklist with "why" and "how" for every item.
 *
 * State lives only in this browser (localStorage) — no secrets, no network.
 * A deep link hands a personalized prompt to the CyberShield AI assistant.
 */
import type { LucideIcon } from "lucide-react";
import {
  ArrowUpRight,
  Bot,
  Check,
  ChevronLeft,
  Eye,
  KeyRound,
  Lock,
  MonitorSmartphone,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { Donut } from "@/components/app/charts";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";

/* --------------------------------- model ----------------------------------- */

type Answer = "yes" | "unsure" | "no";
type Stage = "intro" | "asking" | "plan";

interface Habit {
  id: string;
  icon: LucideIcon;
  question: string;
  hint: string;
  covered: string;
  action: string;
  priority: "high" | "medium";
  why: string;
  how: string;
}

const HABITS: Habit[] = [
  {
    id: "mfa",
    icon: KeyRound,
    question: "Do you use multi-factor authentication (MFA) on your important accounts?",
    hint: "An authenticator app or security key counts. Email and banking matter most.",
    covered: "MFA enabled on important accounts",
    action: "Enable MFA",
    priority: "high",
    why: "MFA blocks the vast majority of automated account-takeover attacks, even when a password leaks.",
    how: "Start with email: Settings → Security → enable an authenticator app or hardware key. Then banking and social media.",
  },
  {
    id: "updates",
    icon: RefreshCw,
    question: "Do you keep your phone, computer and browser up to date?",
    hint: "Automatic updates switched on counts as a yes.",
    covered: "Software auto-updates enabled",
    action: "Update software",
    priority: "medium",
    why: "Most attacks exploit known vulnerabilities that patches already fix — outdated software leaves the door open.",
    how: "Turn on automatic updates in your OS settings and keep your browser on its latest release.",
  },
  {
    id: "sessions",
    icon: MonitorSmartphone,
    question: "Do you review the signed-in devices and active sessions on your accounts?",
    hint: "Usually under Settings → Security → Active sessions.",
    covered: "Active sessions reviewed regularly",
    action: "Review account sessions",
    priority: "medium",
    why: "Stale sessions keep old devices — or an attacker — logged in even after you change your password.",
    how: "Open Settings → Security → active sessions on email and social accounts, and sign out anything you don't recognize.",
  },
  {
    id: "privacy",
    icon: Eye,
    question: "Do you review app permissions and privacy settings?",
    hint: "Location, contacts, camera, microphone and public-post defaults.",
    covered: "App permissions & privacy settings reviewed",
    action: "Check privacy settings",
    priority: "medium",
    why: "Excessive permissions expose your location, contacts and messages to apps that never needed them.",
    how: "Audit app permissions on your phone and set social accounts to private — revoke anything an app doesn't genuinely need.",
  },
  {
    id: "passwords",
    icon: Lock,
    question: "Do you use a unique password for every important account?",
    hint: "A password manager makes this effortless.",
    covered: "Unique password for every important account",
    action: "Use unique passwords",
    priority: "high",
    why: "Password reuse turns a single breached site into many compromised accounts.",
    how: "Use a password manager to generate a long unique passphrase per account — start with email, banking and social.",
  },
];

const ANSWER_LABEL: Record<Answer, string> = { yes: "Yes", unsure: "Not sure", no: "No" };

/* -------------------------------- persistence ------------------------------ */

interface CoachState {
  stage: Stage;
  qIndex: number;
  answers: Record<string, Answer>;
  completed: string[];
}

const STORAGE_KEY = "cybershield.coach.v1";
const INITIAL_STATE: CoachState = { stage: "intro", qIndex: 0, answers: {}, completed: [] };

function loadState(): CoachState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return INITIAL_STATE;
    const p = JSON.parse(raw) as Partial<CoachState>;
    const stage: Stage = p.stage === "asking" || p.stage === "plan" ? p.stage : "intro";
    const answers: Record<string, Answer> = {};
    if (p.answers && typeof p.answers === "object") {
      for (const h of HABITS) {
        const a = (p.answers as Record<string, unknown>)[h.id];
        if (a === "yes" || a === "no" || a === "unsure") answers[h.id] = a;
      }
    }
    return {
      stage,
      qIndex:
        typeof p.qIndex === "number" ? Math.min(Math.max(0, p.qIndex), HABITS.length) : 0,
      answers,
      completed: Array.isArray(p.completed)
        ? p.completed.filter((x): x is string => typeof x === "string")
        : [],
    };
  } catch {
    return INITIAL_STATE;
  }
}

/* -------------------------------- component -------------------------------- */

export function SecurityCoach({ userName }: { userName?: string }) {
  const [state, setState] = useState<CoachState>(loadState);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      /* storage unavailable — coach keeps working in memory */
    }
  }, [state]);

  const { checklist, covered, gaps, score } = useMemo(() => {
    const isDone = (h: Habit) =>
      state.answers[h.id] === "yes" || state.completed.includes(h.id);
    const coveredList = HABITS.filter((h) => state.answers[h.id] === "yes");
    const checklist = HABITS.filter((h) => state.answers[h.id] !== "yes");
    const gaps = HABITS.filter((h) => !isDone(h));
    return {
      checklist,
      covered: coveredList,
      gaps,
      score: Math.round((HABITS.filter(isDone).length / HABITS.length) * 100),
    };
  }, [state]);

  /* safety: a stale "asking" index lands on the plan */
  const stage: Stage =
    state.stage === "asking" && state.qIndex >= HABITS.length ? "plan" : state.stage;

  const habit = HABITS[Math.min(state.qIndex, HABITS.length - 1)];
  const scoreColor = score >= 80 ? "#34d399" : score >= 50 ? "#fbbf24" : "#f87171";
  const scoreClass =
    score >= 80
      ? "border-ok/25 bg-ok/10 text-ok"
      : score >= 50
        ? "border-warn/25 bg-warn/10 text-warn"
        : "border-crit/25 bg-crit/10 text-crit";

  const summary =
    score >= 100
      ? "All five fundamentals are in place — outstanding. Re-run the questions after any big account or device change."
      : score >= 60
        ? "Solid foundation. Close the remaining gaps below and your everyday exposure drops sharply."
        : score >= 30
          ? "Real exposure here — attackers automate exactly these gaps. Work through the high-priority items first."
          : "High priority: your accounts are exposed on several fronts. Enable MFA and unique passwords today.";

  function coachPrompt() {
    const lines = HABITS.map((h) => {
      const a = state.answers[h.id];
      const status = a ? ANSWER_LABEL[a] : "Not assessed";
      const done = state.completed.includes(h.id);
      return `- ${h.action}: ${status}${done ? " (completed)" : ""}`;
    });
    const gapNames = gaps.map((g) => g.action);
    return [
      "Act as my personal security coach.",
      `My current security-habit assessment (score ${score}/100):`,
      ...lines,
      `My checklist gaps: ${
        gapNames.length
          ? gapNames.join(", ")
          : "none — please review my setup and suggest advanced steps"
      }.`,
      "Give me a short, prioritized, step-by-step plan in plain language, and explain the risk each step addresses.",
    ].join("\n");
  }

  /* ------------------------------- interactions ---------------------------- */

  function start() {
    const firstUnanswered = HABITS.findIndex((h) => !state.answers[h.id]);
    if (firstUnanswered === -1) setState({ ...state, stage: "plan", qIndex: HABITS.length });
    else setState({ ...state, stage: "asking", qIndex: firstUnanswered });
  }

  function answer(a: Answer) {
    const current = HABITS[state.qIndex];
    if (!current) return;
    const answers = { ...state.answers, [current.id]: a };
    const nextIndex = state.qIndex + 1;
    setState({
      stage: nextIndex >= HABITS.length ? "plan" : "asking",
      qIndex: Math.min(nextIndex, HABITS.length),
      answers,
      completed: state.completed,
    });
  }

  function back() {
    if (state.qIndex <= 0) setState({ ...state, stage: "intro", qIndex: 0 });
    else setState({ ...state, qIndex: state.qIndex - 1 });
  }

  function toggleDone(id: string) {
    setState((s) => ({
      ...s,
      completed: s.completed.includes(id)
        ? s.completed.filter((x) => x !== id)
        : [...s.completed, id],
    }));
  }

  const greeting = userName ? `Hi ${userName}! ` : "Hi! ";

  const allClearBanner = (title: string, sub: string) => (
    <div className="flex items-center gap-3 rounded-xl border border-ok/25 bg-ok/10 p-4 text-sm text-ok">
      <ShieldCheck className="size-5 shrink-0" />
      <div>
        <p className="font-semibold">{title}</p>
        <p className="mt-0.5 text-xs opacity-90">{sub}</p>
      </div>
    </div>
  );

  /* ---------------------------------- UI ----------------------------------- */

  const headerBadge =
    stage === "intro" ? (
      <Badge variant="outline" className="rounded-full border-border px-2.5 py-0.5 text-[10px] text-muted-foreground">
        Not started
      </Badge>
    ) : stage === "asking" ? (
      <Badge variant="outline" className="rounded-full border-primary/30 bg-primary/10 px-2.5 py-0.5 text-[10px] text-primary">
        Question {state.qIndex + 1} of {HABITS.length}
      </Badge>
    ) : (
      <Badge variant="outline" className={cn("rounded-full px-2.5 py-0.5 text-[10px]", scoreClass)}>
        {score}% posture
      </Badge>
    );

  return (
    <Card className="rounded-2xl border-border shadow-soft">
      <CardHeader className="flex-row items-start justify-between space-y-0">
        <div className="flex items-start gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/15">
            <Sparkles className="size-5 text-primary" />
          </div>
          <div>
            <CardTitle className="text-base">Personalized Security Coach</CardTitle>
            <CardDescription>
              {stage === "plan"
                ? "Your defensive checklist, prioritized by your answers."
                : "Answer 5 quick habit questions — I'll build your personal defensive checklist."}
            </CardDescription>
          </div>
        </div>
        {headerBadge}
      </CardHeader>

      <CardContent>
        {/* -------------------------------- intro ----------------------------- */}
        {stage === "intro" && (
          <div className="flex items-start gap-3">
            <div className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-primary/15">
              <Bot className="size-5 text-primary" />
            </div>
            <div className="min-w-0 max-w-2xl rounded-2xl rounded-tl-sm border border-border bg-scan px-4 py-3.5">
              <p className="text-sm leading-6">
                {greeting}I'm your CyberShield security coach. I'll ask you 5 quick questions
                about your everyday habits, then build a personalized defensive checklist
                covering <span className="font-semibold">MFA</span>,{" "}
                <span className="font-semibold">software updates</span>,{" "}
                <span className="font-semibold">account sessions</span>,{" "}
                <span className="font-semibold">privacy settings</span> and{" "}
                <span className="font-semibold">unique passwords</span> — prioritized by your
                biggest risks.
              </p>
              <p className="mt-2 text-xs text-muted-foreground">
                Takes about 30 seconds · answers stay in this browser · no passwords or codes
                please.
              </p>
              <div className="mt-3.5 flex flex-wrap gap-2">
                <Button size="sm" className="h-9 rounded-xl shadow-soft" onClick={start}>
                  {Object.keys(state.answers).length > 0 ? "Continue assessment" : "Start assessment"}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-9 rounded-xl text-muted-foreground"
                  onClick={() => setState(INITIAL_STATE)}
                >
                  <RotateCcw className="size-3.5" /> Start over
                </Button>
              </div>
            </div>
          </div>
        )}

        {/* ------------------------------- asking ----------------------------- */}
        {stage === "asking" && (
          <div>
            {/* progress dots */}
            <div className="mb-4 flex items-center gap-1.5">
              {HABITS.map((h, i) => (
                <span
                  key={h.id}
                  className={cn(
                    "h-1.5 rounded-full transition-all duration-300",
                    i < state.qIndex
                      ? "w-6 bg-primary"
                      : i === state.qIndex
                        ? "w-6 bg-primary/60"
                        : "w-3 bg-border",
                  )}
                />
              ))}
              <span className="ml-2 text-xs text-muted-foreground">
                Question {state.qIndex + 1} of {HABITS.length}
              </span>
            </div>

            <div className="flex items-start gap-3">
              <div className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-primary/15">
                <Bot className="size-5 text-primary" />
              </div>
              <div className="min-w-0 max-w-2xl rounded-2xl rounded-tl-sm border border-border bg-scan px-4 py-3.5">
                <div className="mb-1.5 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wide text-primary">
                  <habit.icon className="size-3.5" />
                  {habit.action}
                </div>
                <p className="text-sm leading-6">{habit.question}</p>
                <p className="mt-1 text-xs text-muted-foreground">{habit.hint}</p>
              </div>
            </div>

            <div
              role="group"
              aria-label={`Answer options for: ${habit.question}`}
              className="mt-4 flex flex-wrap items-center gap-2 pl-12"
            >
              <Button
                variant="outline"
                size="sm"
                className="h-9 rounded-xl border-ok/30 text-ok hover:bg-ok/10 hover:text-ok"
                onClick={() => answer("yes")}
              >
                Yes
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="h-9 rounded-xl border-warn/30 text-warn hover:bg-warn/10 hover:text-warn"
                onClick={() => answer("unsure")}
              >
                Not sure
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="h-9 rounded-xl border-crit/30 text-crit hover:bg-crit/10 hover:text-crit"
                onClick={() => answer("no")}
              >
                No
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="h-9 rounded-xl ml-auto text-muted-foreground"
                onClick={back}
              >
                <ChevronLeft className="size-3.5" /> Previous
              </Button>
            </div>
          </div>
        )}

        {/* -------------------------------- plan ------------------------------ */}
        {stage === "plan" && (
          <div className="grid gap-5 lg:grid-cols-3">
            {/* summary sidebar */}
            <div className="space-y-4">
              <div className="flex items-center gap-4 rounded-xl border border-border bg-scan/50 p-4">
                <Donut
                  segments={[
                    { value: score, color: scoreColor },
                    { value: Math.max(0, 100 - score), color: "#334155" },
                  ]}
                  size={104}
                  centerLabel={`${score}%`}
                  centerSub="score"
                />
                <div className="min-w-0">
                  <p className="text-sm font-semibold">
                    {score >= 80
                      ? "Strong posture"
                      : score >= 50
                        ? "Needs attention"
                        : "High risk"}
                  </p>
                  <p className="mt-1 text-xs leading-5 text-muted-foreground">{summary}</p>
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <Button asChild className="h-9 rounded-xl shadow-soft">
                  <Link
                    to={`/assistant?prompt=${encodeURIComponent(coachPrompt())}`}
                    aria-label="Ask CyberShield AI about my personalized security plan"
                  >
                    <Sparkles className="size-4" /> Ask AI about my plan
                    <ArrowUpRight className="size-3.5" />
                  </Link>
                </Button>
                <Button
                  variant="outline"
                  className="h-9 rounded-xl"
                  onClick={() => setState({ ...state, stage: "asking", qIndex: 0 })}
                >
                  <RotateCcw className="size-3.5" /> Retake questions
                </Button>
              </div>

              <p className="text-[11px] leading-4 text-muted-foreground">
                Stored only in this browser. Confidence in any guidance is not proof of a
                threat — when in doubt, verify through official channels.
              </p>
            </div>

            {/* checklist */}
            <div className="space-y-4 lg:col-span-2">
              {checklist.length === 0 ? (
                allClearBanner(
                  "All five habits confirmed — nothing to fix.",
                  "Re-run the questions after any device or account change to keep it current.",
                )
              ) : (
                <div className="space-y-2.5">
                  <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Your defensive checklist
                  </p>
                  {checklist.map((h) => {
                    const done = state.completed.includes(h.id);
                    return (
                      <div
                        key={h.id}
                        className={cn(
                          "flex gap-3 rounded-xl border p-3.5 transition-colors",
                          done ? "border-ok/25 bg-ok/5" : "border-border",
                        )}
                      >
                        <button
                          type="button"
                          role="checkbox"
                          aria-checked={done}
                          aria-label={`${done ? "Mark not done" : "Mark done"}: ${h.action}`}
                          onClick={() => toggleDone(h.id)}
                          className={cn(
                            "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-md border transition-colors cursor-pointer",
                            done
                              ? "border-ok bg-ok text-white"
                              : "border-input hover:border-primary/60 hover:bg-accent",
                          )}
                        >
                          {done && <Check className="size-3.5" />}
                        </button>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={cn(
                                "text-sm font-medium",
                                done && "text-muted-foreground line-through",
                              )}
                            >
                              {h.action}
                            </span>
                            <Badge
                              variant="outline"
                              className={cn(
                                "rounded-full px-2 py-0 text-[10px] font-semibold",
                                h.priority === "high"
                                  ? "border-crit/25 bg-crit/10 text-crit"
                                  : "border-warn/25 bg-warn/10 text-warn",
                              )}
                            >
                              {h.priority === "high" ? "High priority" : "Medium priority"}
                            </Badge>
                            <span className="ml-auto flex items-center gap-1 text-[10px] uppercase tracking-wide text-muted-foreground">
                              <h.icon className="size-3" /> {state.answers[h.id] === "unsure" ? "Not sure" : "No"}
                            </span>
                          </div>
                          <p className="mt-1.5 text-xs leading-5 text-muted-foreground">
                            <span className="font-semibold text-foreground/80">Why: </span>
                            {h.why}
                          </p>
                          <p className="mt-1 text-xs leading-5 text-muted-foreground">
                            <span className="font-semibold text-foreground/80">How: </span>
                            {h.how}
                          </p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {checklist.length > 0 && gaps.length === 0 &&
                allClearBanner(
                  "Checklist complete — all five habits covered.",
                  "Every gap has been closed. Re-run the questions after any device or account change.",
                )}

              {covered.length > 0 && (
                <div className="space-y-2.5">
                  <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Already covered
                  </p>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {covered.map((h) => (
                      <div
                        key={h.id}
                        className="flex items-center gap-2.5 rounded-xl border border-ok/20 bg-ok/5 p-3 text-xs"
                      >
                        <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-ok/15">
                          <Check className="size-3 text-ok" />
                        </span>
                        <span className="font-medium text-foreground/90">{h.covered}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
