import { AppShell, PageHeading } from "@/components/app/AppShell";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/convex/_generated/api";
import { useAction } from "convex/react";
import {
  ArrowUp,
  Bot,
  CircleUserRound,
  RotateCcw,
  ScanSearch,
  Sparkles,
  TriangleAlert,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";

interface ChatMsg {
  role: "user" | "assistant";
  content: string;
  source?: "openai" | "local";
}

const SUGGESTIONS = [
  "How can I spot a phishing email?",
  "I clicked a suspicious link — what should I do?",
  "Is it safe to use public Wi-Fi for banking?",
  "What makes a password strong in 2026?",
];

export default function Assistant() {
  const ask = useAction(api.assistant.ask);
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, busy]);

  async function send(text: string) {
    const question = text.trim();
    if (!question || busy) return;

    setError(null);
    setInput("");
    const next: ChatMsg[] = [...messages, { role: "user", content: question }];
    setMessages(next);
    setBusy(true);

    try {
      const res = await ask({
        messages: next.map((m) => ({ role: m.role, content: m.content })),
      });
      setMessages((prev) => [
        ...prev,
        { role: "assistant", content: res.reply, source: res.source },
      ]);
    } catch (err) {
      console.error("Assistant error:", err);
      setError("The assistant is unavailable right now. Please try again.");
      setMessages((prev) => prev.slice(0, prev.length - 1));
      setInput(question);
    } finally {
      setBusy(false);
    }
  }

  function reset() {
    setMessages([]);
    setInput("");
    setError(null);
  }

  const empty = messages.length === 0;

  return (
    <AppShell>
      <PageHeading
        title="AI Security Assistant"
        subtitle="Expert guidance on phishing, scams and everyday cyber safety."
      >
        {!empty && (
          <Button variant="outline" size="sm" className="h-9 rounded-xl" onClick={reset}>
            <RotateCcw className="size-3.5" /> New chat
          </Button>
        )}
      </PageHeading>

      <Card className="flex h-[calc(100vh-13rem)] min-h-[480px] flex-col rounded-2xl border-border shadow-soft">
        {/* message area */}
        <div ref={scrollRef} className="flex-1 overflow-y-auto p-4 sm:p-6">
          {empty ? (
            <div className="flex h-full flex-col items-center justify-center gap-5 text-center">
              <div className="flex size-14 items-center justify-center rounded-2xl bg-primary/10 glow-primary">
                <Sparkles className="size-7 text-primary" />
              </div>
              <div>
                <p className="text-base font-semibold">Ask me anything about staying safe</p>
                <p className="mx-auto mt-1 max-w-md text-sm leading-6 text-muted-foreground">
                  I can walk you through red flags in a message, tell you what to do after a bad
                  click, or review a URL. Paste content straight into the chat.
                </p>
              </div>
              <div className="grid w-full max-w-lg gap-2 sm:grid-cols-2">
                {SUGGESTIONS.map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => void send(s)}
                    className="rounded-xl border border-border bg-scan/50 px-3.5 py-3 text-left text-xs leading-5 transition-colors hover:border-primary/40 hover:bg-scan cursor-pointer"
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-5">
              {messages.map((m, i) => (
                <div
                  key={i}
                  className={
                    "flex items-start gap-3 " + (m.role === "user" ? "flex-row-reverse" : "")
                  }
                >
                  <div
                    className={
                      "flex size-8 shrink-0 items-center justify-center rounded-xl " +
                      (m.role === "user" ? "bg-secondary" : "bg-primary/15")
                    }
                  >
                    {m.role === "user" ? (
                      <CircleUserRound className="size-4.5 text-secondary-foreground" />
                    ) : (
                      <Bot className="size-4.5 text-primary" />
                    )}
                  </div>
                  <div
                    className={
                      "max-w-[85%] rounded-2xl border px-4 py-3 text-sm leading-6 whitespace-pre-wrap " +
                      (m.role === "user"
                        ? "border-primary/25 bg-primary/10"
                        : "border-border bg-scan")
                    }
                  >
                    {m.content}
                    {m.role === "assistant" && m.source && (
                      <div className="mt-2.5">
                        <Badge
                          variant="outline"
                          className={
                            "rounded-full px-2 py-0.5 text-[10px] font-semibold " +
                            (m.source === "openai"
                              ? "border-ok/25 bg-ok/10 text-ok"
                              : "border-border bg-muted text-muted-foreground")
                          }
                        >
                          {m.source === "openai" ? "OpenAI-powered" : "Built-in advisor"}
                        </Badge>
                      </div>
                    )}
                  </div>
                </div>
              ))}
              {busy && (
                <div className="flex items-start gap-3">
                  <div className="flex size-8 shrink-0 items-center justify-center rounded-xl bg-primary/15">
                    <Bot className="size-4.5 animate-pulse text-primary" />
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

        {/* composer */}
        <div className="border-t border-border p-3 sm:p-4">
          {error && (
            <p className="mb-2 flex items-center gap-1.5 text-xs text-destructive">
              <TriangleAlert className="size-3.5" /> {error}
            </p>
          )}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void send(input);
            }}
            className="flex items-end gap-2"
          >
            <textarea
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
              className="size-11 shrink-0 rounded-xl shadow-soft glow-primary"
              disabled={busy || !input.trim()}
            >
              <ArrowUp className="size-4" />
            </Button>
          </form>
          <p className="mt-2 flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <ScanSearch className="size-3" />
            For a structured risk score, use the URL or Message scanner — this chat is advisory.
          </p>
        </div>
      </Card>
    </AppShell>
  );
}
