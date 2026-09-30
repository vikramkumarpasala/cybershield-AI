import { AppShell, PageHeading } from "@/components/app/AppShell";
import { AnalysisCard, type SecurityAnalysis } from "@/components/app/AnalysisCard";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { api } from "@/convex/_generated/api";
import type { Id } from "@/convex/_generated/dataModel";
import { useAction, useMutation, useQuery } from "convex/react";
import {
  ArrowUp,
  Bot,
  CircleUserRound,
  FlaskConical,
  History,
  Link2,
  Lock,
  MailWarning,
  MessageSquareText,
  RotateCcw,
  ScanSearch,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
  Trash2,
  TriangleAlert,
  UserRoundSearch,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";

interface ChatMsg {
  role: "user" | "assistant";
  content: string;
  ts: number;
  source?: "openai" | "local";
  analysis?: SecurityAnalysis;
}

/* ------------------------------ quick actions ------------------------------- */

const QUICK_ACTIONS = [
  {
    icon: MessageSquareText,
    label: "Analyze a suspicious message",
    prompt:
      "Is this message phishing? Please analyze it:\n\n",
  },
  {
    icon: Link2,
    label: "Check a suspicious URL",
    prompt: "Is this URL safe to visit? Please analyze it:\n\n",
  },
  {
    icon: FlaskConical,
    label: "Is this a scam?",
    prompt: "Could this be a scam? Please analyze:\n\n",
  },
  {
    icon: UserRoundSearch,
    label: "My account may be compromised",
    prompt:
      "I received a suspicious login alert and I think my account may be compromised. What should I do?",
  },
  {
    icon: Lock,
    label: "How do I protect my account?",
    prompt:
      "How do I protect my account? Cover strong passwords, multi-factor authentication and safe habits.",
  },
  {
    icon: ShieldQuestion,
    label: "Privacy help",
    prompt:
      "I'm worried about my privacy — what app permissions and data-sharing settings should I review?",
  },
] as const;

/* --------------------------------- demo mode -------------------------------- */

const DEMOS = [
  {
    label: "Phishing message",
    icon: MailWarning,
    tone: "text-crit",
    text:
      "SECURITY ALERT: Your account will be permanently closed today because we detected unusual activity. You must verify your identity within 24 hours by clicking http://paypa1-secure.top/login — failure to comply will result in permanent loss. Enter your password and card details to confirm.",
  },
  {
    label: "Fake prize message",
    icon: Sparkles,
    tone: "text-warn",
    text:
      "CONGRATULATIONS!!! You have won a $950 gift card in our monthly prize draw! Claim your reward now at bit.ly/free-prize-9x — just pay a small $2 processing fee with your card to receive it. Act now, offer expires today!",
  },
  {
    label: "Suspicious account alert",
    icon: TriangleAlert,
    tone: "text-warn",
    text:
      "Dear customer, we detected a sign-in from an unknown device. Your account has been locked. Confirm your login credentials immediately at http://192.168.44.10:8443/verify or your account will be deleted within 24 hours.",
  },
  {
    label: "Safe normal message",
    icon: ShieldCheck,
    tone: "text-ok",
    text:
      "Hi Alex, quick reminder that our team meeting moved to Thursday at 3pm. The agenda and notes are in the shared doc. See you there!",
  },
  {
    label: "Suspicious URL",
    icon: Link2,
    tone: "text-crit",
    text:
      "http://secure-appleid.xn--pple-43d.com/signin?redirect=verify-account",
  },
] as const;

/* --------------------------------- helpers ---------------------------------- */

function fmtTime(ts: number) {
  return new Date(ts).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  });
}

const WELCOME: ChatMsg = {
  role: "assistant",
  content:
    "Welcome to CyberShield AI — your defensive cybersecurity assistant.\n\nI help you understand and respond safely to suspicious messages, links, scams and account-security problems. Paste anything suspicious below and I'll analyze it and give you safe next steps.\n\nI will never ask for your passwords, OTP codes or banking details.",
  ts: Date.now(),
  source: undefined,
};

const RATE_LIMIT_MSG =
  "You're sending messages very quickly. Please wait a moment and try again.";

/* --------------------------------- page -------------------------------------- */

export default function Assistant() {
  const ask = useAction(api.assistant.ask);
  const listSessions = useQuery(api.chat.listMine, {});
  const createSession = useMutation(api.chat.createSession);
  const saveMessages = useMutation(api.chat.saveMessages);
  const clearSession = useMutation(api.chat.clearSession);
  const deleteSession = useMutation(api.chat.deleteSession);

  const [messages, setMessages] = useState<ChatMsg[]>([WELCOME]);
  const [sessionId, setSessionId] = useState<Id<"chatSessions"> | null>(null);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retriable, setRetriable] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  /* loading an existing conversation: reactive query, applied once when ready */
  const [loadingId, setLoadingId] = useState<Id<"chatSessions"> | null>(null);
  const loadedSession = useQuery(api.chat.get, loadingId ? { id: loadingId } : "skip");

  useEffect(() => {
    if (!loadedSession || !loadingId) return;
    setSessionId(loadedSession._id);
    setMessages([
      { ...WELCOME, ts: Date.now() },
      ...loadedSession.messages.map((m) => ({
        role: m.role,
        content: m.content,
        ts: m.ts,
        source: m.source,
        analysis: m.analysis as SecurityAnalysis | undefined,
      })),
    ]);
    setError(null);
    setRetriable(null);
    setLoadingId(null);
  }, [loadedSession, loadingId]);

  /* auto-scroll to newest message */
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, busy]);

  /* ------------------------------ persistence ------------------------------- */

  async function persist(next: ChatMsg[]) {
    try {
      if (sessionId) {
        await saveMessages({ id: sessionId, messages: next.slice(1).map(stripAnalysisTypes) });
      } else if (next.length > 1) {
        const title =
          next.find((m) => m.role === "user")?.content.slice(0, 60) ?? "New conversation";
        const id = await createSession({
          title,
          messages: next.slice(1).map(stripAnalysisTypes),
        });
        if (id) setSessionId(id);
      }
    } catch {
      /* history is best-effort; chat continues without it */
    }
  }

  type StoredMsg = {
    role: "user" | "assistant";
    content: string;
    ts: number;
    source?: "openai" | "local";
    analysis?: SecurityAnalysis;
  };

  function stripAnalysisTypes(m: ChatMsg): StoredMsg {
    return {
      role: m.role,
      content: m.content,
      ts: m.ts,
      ...(m.source ? { source: m.source } : {}),
      ...(m.analysis ? { analysis: m.analysis } : {}),
    };
  }

  /* -------------------------------- sending --------------------------------- */

  async function send(text: string) {
    const question = text.trim();
    if (!question || busy) return;

    setError(null);
    setRetriable(null);
    setInput("");
    const userMsg: ChatMsg = { role: "user", content: question, ts: Date.now() };
    const next: ChatMsg[] = [...messages, userMsg];
    setMessages(next);
    setBusy(true);

    try {
      const res = await ask({
        messages: next
          .filter((m) => m.content !== WELCOME.content)
          .map((m) => ({ role: m.role, content: m.content })),
      });
      const reply: ChatMsg = {
        role: "assistant",
        content: res.reply,
        ts: Date.now(),
        source: res.source,
        analysis: (res.analysis as SecurityAnalysis | undefined) ?? undefined,
      };
      const updated = [...next, reply];
      setMessages(updated);
      void persist(updated);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg === "RATE_LIMITED") {
        setError(RATE_LIMIT_MSG);
      } else {
        setError("CyberShield AI is temporarily unavailable. Please try again in a moment.");
        setRetriable(question);
      }
    } finally {
      setBusy(false);
    }
  }

  /* ----------------------------- conversation mgmt --------------------------- */

  function newConversation() {
    setMessages([{ ...WELCOME, ts: Date.now() }]);
    setSessionId(null);
    setLoadingId(null);
    setInput("");
    setError(null);
    setRetriable(null);
  }

  async function clearCurrent() {
    setMessages([{ ...WELCOME, ts: Date.now() }]);
    setError(null);
    setRetriable(null);
    if (sessionId) {
      try {
        await clearSession({ id: sessionId });
      } catch {
        /* best-effort */
      }
    }
  }

  function openSession(id: Id<"chatSessions">) {
    setLoadingId(id);
  }

  async function removeSession(id: Id<"chatSessions">) {
    try {
      await deleteSession({ id });
      if (sessionId === id) newConversation();
      toast.success("Conversation deleted.");
    } catch {
      toast.error("Could not delete conversation.");
    }
  }

  const empty = messages.length <= 1;

  /* ---------------------------------- UI ------------------------------------- */

  return (
    <AppShell>
      <PageHeading
        title="CyberShield AI"
        subtitle="Your defensive cybersecurity assistant — analyze threats and respond safely."
      >
        <div className="flex items-center gap-2">
          {/* history dialog */}
          <Dialog>
            <DialogTrigger asChild>
              <Button variant="outline" size="sm" className="h-9 rounded-xl">
                <History className="size-3.5" /> History
                {listSessions && listSessions.length > 0 && (
                  <span className="ml-1 rounded-full bg-primary/15 px-1.5 text-[10px] font-bold text-primary">
                    {listSessions.length}
                  </span>
                )}
              </Button>
            </DialogTrigger>
            <DialogContent className="rounded-2xl border-border sm:max-w-md">
              <DialogHeader>
                <DialogTitle>Conversation history</DialogTitle>
                <DialogDescription>
                  Saved to your account. Clear current keeps the session; delete removes it.
                </DialogDescription>
              </DialogHeader>
              <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
                {(listSessions ?? []).length === 0 && (
                  <p className="py-8 text-center text-sm text-muted-foreground">
                    No saved conversations yet.
                  </p>
                )}
                {(listSessions ?? []).map((s) => (
                  <div
                    key={s._id}
                    className={
                      "flex items-center gap-2 rounded-xl border p-3 " +
                      (sessionId === s._id ? "border-primary/40 bg-primary/5" : "border-border")
                    }
                  >
                    <button
                      type="button"
                      className="min-w-0 flex-1 text-left cursor-pointer"
                      onClick={() => void openSession(s._id)}
                    >
                      <p className="truncate text-sm font-medium">{s.title}</p>
                      <p className="text-xs text-muted-foreground">
                        {s.messageCount} messages · {new Date(s.ts).toLocaleString()}
                      </p>
                    </button>
                    {sessionId === s._id && (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 rounded-lg text-xs"
                        onClick={() => void clearCurrent()}
                      >
                        Clear
                      </Button>
                    )}
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7 rounded-lg text-muted-foreground hover:text-destructive cursor-pointer"
                          aria-label={`Delete conversation: ${s.title}`}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent className="rounded-2xl border-border">
                        <AlertDialogHeader>
                          <AlertDialogTitle>Delete conversation?</AlertDialogTitle>
                          <AlertDialogDescription>
                            This permanently removes "{s.title}" and its messages.
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel className="rounded-xl">Cancel</AlertDialogCancel>
                          <AlertDialogAction
                            className="rounded-xl bg-destructive text-white hover:bg-destructive/90"
                            onClick={() => void removeSession(s._id)}
                          >
                            Delete
                          </AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  </div>
                ))}
              </div>
            </DialogContent>
          </Dialog>

          <Button variant="outline" size="sm" className="h-9 rounded-xl" onClick={newConversation}>
            <RotateCcw className="size-3.5" /> New
          </Button>
        </div>
      </PageHeading>

      <Card className="flex h-[calc(100vh-13rem)] min-h-[480px] flex-col rounded-2xl border-border shadow-soft">
        {/* header strip: identity + clear */}
        <div className="flex items-center gap-3 border-b border-border px-4 py-3">
          <div className="flex size-9 items-center justify-center rounded-xl bg-primary/15">
            <ShieldCheck className="size-5 text-primary" />
          </div>
          <div className="min-w-0">
            <p className="flex items-center gap-2 text-sm font-semibold">
              CyberShield AI
              <span className="flex items-center gap-1 rounded-full bg-ok/10 px-1.5 py-0.5 text-[10px] font-semibold text-ok">
                <span className="size-1.5 rounded-full bg-ok" /> Online
              </span>
            </p>
            <p className="truncate text-[11px] text-muted-foreground">
              Defensive security guidance · never asks for secrets
            </p>
          </div>
          <Button
            variant="ghost"
            size="sm"
            className="ml-auto h-8 shrink-0 rounded-lg text-xs text-muted-foreground hover:text-foreground"
            onClick={() => void clearCurrent()}
          >
            <RotateCcw className="size-3.5" /> Clear
          </Button>
        </div>

        {/* message area */}
        <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 sm:p-6">
          {empty ? (
            <div className="flex h-full flex-col items-center justify-center gap-5 text-center">
              <div className="flex size-14 items-center justify-center rounded-2xl bg-primary/10 glow-primary">
                <Sparkles className="size-7 text-primary" />
              </div>
              <div>
                <p className="text-base font-semibold">
                  Ask me anything about staying safe online
                </p>
                <p className="mx-auto mt-1 max-w-md text-sm leading-6 text-muted-foreground">
                  I analyze suspicious messages and URLs, explain the risk, and give you safe
                  next steps. Paste content straight into the chat.
                </p>
              </div>
            </div>
          ) : (
            <div className="space-y-5">
              {messages.map((m, i) => (
                <div
                  key={i}
                  className={"flex items-start gap-3 " + (m.role === "user" ? "flex-row-reverse" : "")}
                >
                  <div
                    className={
                      "flex size-8 shrink-0 items-center justify-center rounded-xl " +
                      (m.role === "user" ? "bg-secondary" : "bg-primary/15")
                    }
                  >
                    {m.role === "user" ? (
                      <CircleUserRound className="size-5 text-secondary-foreground" />
                    ) : (
                      <Bot className="size-5 text-primary" />
                    )}
                  </div>
                  <div className={"max-w-[88%] " + (m.role === "user" ? "items-end" : "")}>
                    <div
                      className={
                        "rounded-2xl border px-4 py-3 text-sm leading-6 whitespace-pre-wrap " +
                        (m.role === "user"
                          ? "border-primary/25 bg-primary/10"
                          : "border-border bg-scan")
                      }
                    >
                      {m.content}
                    </div>

                    {m.role === "assistant" && m.analysis && <AnalysisCard analysis={m.analysis} />}

                    {/* meta row */}
                    <div
                      className={
                        "mt-1.5 flex items-center gap-2 text-[10px] text-muted-foreground " +
                        (m.role === "user" ? "justify-end" : "")
                      }
                    >
                      <span>{fmtTime(m.ts)}</span>
                      {m.role === "assistant" && m.source && (
                        <Badge
                          variant="outline"
                          className={
                            "rounded-full px-2 py-0 text-[9px] font-semibold " +
                            (m.source === "openai"
                              ? "border-ok/25 bg-ok/10 text-ok"
                              : "border-border bg-muted text-muted-foreground")
                          }
                        >
                          {m.source === "openai" ? "OpenAI-powered" : "Built-in advisor"}
                        </Badge>
                      )}
                    </div>
                  </div>
                </div>
              ))}

              {busy && (
                <div className="flex items-start gap-3">
                  <div className="flex size-8 shrink-0 items-center justify-center rounded-xl bg-primary/15">
                    <Bot className="size-5 animate-pulse text-primary" />
                  </div>
                  <div className="rounded-2xl border border-border bg-scan px-4 py-3">
                    <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                      <span className="size-1.5 animate-bounce rounded-full bg-primary [animation-delay:0ms]" />
                      <span className="size-1.5 animate-bounce rounded-full bg-primary [animation-delay:150ms]" />
                      <span className="size-1.5 animate-bounce rounded-full bg-primary [animation-delay:300ms]" />
                      Analyzing your question…
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* quick actions + demo + composer */}
        <div className="border-t border-border p-3 sm:p-4">
          {/* quick actions */}
          <div className="mb-3 flex gap-2 overflow-x-auto pb-1 [scrollbar-width:thin]">
            {QUICK_ACTIONS.map((qa) => (
              <button
                key={qa.label}
                type="button"
                disabled={busy}
                onClick={() => {
                  setInput(qa.prompt);
                  if (qa.prompt.endsWith("\n\n")) {
                    // paste-style prompts leave the textarea ready for content
                  } else {
                    void send(qa.prompt);
                  }
                }}
                className="flex shrink-0 items-center gap-1.5 rounded-full border border-border bg-scan/60 px-3 py-1.5 text-[11px] font-medium text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground disabled:opacity-50 cursor-pointer"
              >
                <qa.icon className="size-3.5 text-primary" />
                {qa.label}
              </button>
            ))}
          </div>

          {/* demo examples */}
          <div className="mb-3 rounded-xl border border-dashed border-warn/30 bg-warn/5 p-2.5">
            <p className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold text-warn">
              <FlaskConical className="size-3.5" /> DEMO examples — safe to try
            </p>
            <div className="flex flex-wrap gap-1.5">
              {DEMOS.map((d) => (
                <button
                  key={d.label}
                  type="button"
                  disabled={busy}
                  onClick={() => void send(`Please analyze this DEMO example:\n\n${d.text}`)}
                  className="flex items-center gap-1.5 rounded-full border border-border bg-background px-2.5 py-1 text-[11px] transition-colors hover:border-primary/40 disabled:opacity-50 cursor-pointer"
                >
                  <d.icon className={"size-3 " + d.tone} />
                  {d.label}
                </button>
              ))}
            </div>
          </div>

          {error && (
            <div className="mb-2 flex flex-wrap items-center gap-2 rounded-xl border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              <TriangleAlert className="size-3.5 shrink-0" />
              <span className="flex-1">{error}</span>
              {retriable && (
                <Button
                  variant="outline"
                  size="sm"
                  className="h-7 rounded-lg border-destructive/40 text-xs text-destructive hover:bg-destructive/10"
                  onClick={() => {
                    const q = retriable;
                    setRetriable(null);
                    setError(null);
                    void send(q);
                  }}
                >
                  Retry
                </Button>
              )}
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void send(input);
            }}
            className="flex items-end gap-2"
          >
            <label htmlFor="cs-chat-input" className="sr-only">
              Message CyberShield AI
            </label>
            <textarea
              id="cs-chat-input"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void send(input);
                }
              }}
              rows={1}
              placeholder="Ask a security question, or paste a suspicious message / URL…"
              className="max-h-40 min-h-11 flex-1 resize-none rounded-xl border border-input bg-scan px-3.5 py-3 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
              disabled={busy}
            />
            <Button
              type="submit"
              size="icon"
              className="size-11 shrink-0 rounded-xl shadow-soft glow-primary cursor-pointer"
              disabled={busy || !input.trim()}
              aria-label="Send message"
            >
              <ArrowUp className="size-4" />
            </Button>
          </form>
          <p className="mt-2 flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <ScanSearch className="size-3" />
            Enter to send · Shift+Enter for a new line. Heuristic analysis only — not proof of
            maliciousness. Never share passwords or codes.
          </p>
        </div>
      </Card>
    </AppShell>
  );
}
