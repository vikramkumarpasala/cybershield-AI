import { AppShell, PageHeading } from "@/components/app/AppShell";
import { ScanResultCard, ScanLoadingPanel } from "@/components/app/ScanWidgets";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/convex/_generated/api";
import type { Id } from "@/convex/_generated/dataModel";
import { scanMessage, type ScanResult } from "@/lib/scanner/engine";
import { submitScanLog } from "@/lib/api";
import { useMutation } from "convex/react";
import { ArrowRight, MessageSquareWarning, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

const SAMPLES = [
  {
    label: "Fake delivery fee SMS",
    text:
      "USPS: Your package is on hold. A $1.99 delivery fee is required to resume shipping. Pay now to avoid return: http://usps-track.buzz/pay?id=9931",
  },
  {
    label: "Account suspension email",
    text:
      "Dear Customer,\n\nWe detected unusual activity on your account. Your account will be suspended within 24 hours unless you verify your identity immediately.\n\nConfirm your login credentials here: http://secure-verify-apple.top/login\n\nThank you,\nSecurity Team",
  },
  {
    label: "Bank refund scam",
    text:
      "URGENT!!! You are eligible for a tax refund of $870.50. Claim your prize within 24 hours!! Process your wire instructions at bit.ly/refund-9x2 — failure to comply will result in cancellation.",
  },
  {
    label: "Legitimate newsletter",
    text:
      "Hi Alex,\n\nYour weekly product digest is ready. This week: 3 new integrations, a deep dive on our API rate limits, and the Q3 roadmap summary.\n\nRead online: https://updates.linear.app/weekly-42\n\nYou're receiving this because you subscribed. Unsubscribe anytime.",
  },
];

const CHECKS = [
  "Urgency, threats and pressure language",
  "Requests for passwords, codes, cards, SSN",
  "Money lures: refunds, prizes, gift cards, crypto",
  "Executable and archive attachments",
  "Embedded links re-scored by the URL engine",
  "Generic greetings and brand lookalikes",
];

export default function MessageScanner() {
  const record = useMutation(api.scans.record);
  const [input, setInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scannedInput, setScannedInput] = useState("");
  const [recordId, setRecordId] = useState<Id<"scans"> | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runScan(value: string) {
    const text = value.trim();
    if (!text) {
      setError("Paste a message to analyze first.");
      return;
    }
    setError(null);
    setScanning(true);
    setResult(null);
    setScannedInput(text);

    try {
      await new Promise((r) => setTimeout(r, 800));
      const res = scanMessage(text);
      setResult(res);

      try {
        const id = await record({
          type: "message",
          input: text,
          score: res.score,
          level: res.level,
          indicators: res.indicators,
        });
        setRecordId(id ?? null);
      } catch {
        toast.error("Scan completed but could not be saved to history.");
      }

      void submitScanLog({ type: "message", input: text, score: res.score, level: res.level });
    } finally {
      setScanning(false);
    }
  }

  return (
    <AppShell>
      <PageHeading
        title="Message Scanner"
        subtitle="Analyze suspicious emails, SMS and DMs for phishing patterns."
      />

      <div className="grid gap-6 lg:grid-cols-5">
        {/* input column */}
        <div className="space-y-4 lg:col-span-2">
          <Card className="rounded-2xl border-border shadow-soft">
            <CardContent className="p-5">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runScan(input);
                }}
                className="space-y-3"
              >
                <label htmlFor="msg-input" className="text-sm font-medium">
                  Message to analyze
                </label>
                <textarea
                  id="msg-input"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="Paste the suspicious email, SMS or DM here…"
                  rows={7}
                  className="w-full resize-none rounded-xl border border-input bg-scan px-3.5 py-3 text-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40 disabled:opacity-50"
                  disabled={scanning}
                />
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>{input.trim().length > 0 ? `${input.length} chars` : "No content yet"}</span>
                  {input && !scanning && (
                    <button
                      type="button"
                      className="hover:text-foreground cursor-pointer"
                      onClick={() => setInput("")}
                    >
                      Clear
                    </button>
                  )}
                </div>
                {error && <p className="text-sm text-destructive">{error}</p>}
                <Button
                  type="submit"
                  className="h-11 w-full rounded-xl text-sm shadow-soft glow-primary"
                  disabled={scanning || !input.trim()}
                >
                  {scanning ? "Analyzing…" : "Analyze message"} {!scanning && <ArrowRight className="size-4" />}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card className="rounded-2xl border-border shadow-soft">
            <CardContent className="p-5">
              <p className="text-sm font-medium">Try a sample</p>
              <div className="mt-3 space-y-2">
                {SAMPLES.map((s) => (
                  <button
                    key={s.label}
                    type="button"
                    disabled={scanning}
                    onClick={() => {
                      setInput(s.text);
                      void runScan(s.text);
                    }}
                    className="flex w-full items-center gap-2 rounded-xl border border-border bg-scan/50 px-3 py-2.5 text-left text-xs transition-colors hover:border-primary/40 hover:bg-scan disabled:opacity-50 cursor-pointer"
                  >
                    <MessageSquareWarning className="size-3.5 shrink-0 text-muted-foreground" />
                    <span className="truncate font-medium">{s.label}</span>
                  </button>
                ))}
              </div>
            </CardContent>
          </Card>

          <Card className="rounded-2xl border-border shadow-soft">
            <CardContent className="p-5">
              <p className="flex items-center gap-2 text-sm font-medium">
                <ShieldCheck className="size-4 text-ok" /> What the engine checks
              </p>
              <ul className="mt-3 space-y-1.5 text-xs leading-5 text-muted-foreground">
                {CHECKS.map((c) => (
                  <li key={c}>· {c}</li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>

        {/* result column */}
        <div className="lg:col-span-3">
          {scanning ? (
            <ScanLoadingPanel message="Analyzing message content…" />
          ) : result ? (
            <div className="space-y-4">
              <ScanResultCard result={result} inputLabel={truncateMsg(scannedInput)} />
              {recordId && (
                <p className="text-xs text-muted-foreground">
                  Saved to your scan history. Ask the{" "}
                  <a href="/assistant" className="text-primary underline-offset-2 hover:underline">
                    AI Security Assistant
                  </a>{" "}
                  how to respond.
                </p>
              )}
            </div>
          ) : (
            <Card className="rounded-2xl border-dashed border-border shadow-soft">
              <CardContent className="flex flex-col items-center gap-3 py-20 text-center">
                <div className="flex size-14 items-center justify-center rounded-2xl bg-warn/10">
                  <MessageSquareWarning className="size-7 text-warn" />
                </div>
                <p className="text-sm font-medium">No analysis yet</p>
                <p className="max-w-sm text-xs leading-5 text-muted-foreground">
                  Paste a suspicious message on the left — or pick a sample — and the engine will
                  flag urgency tactics, credential requests, lures, and risky links.
                </p>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </AppShell>
  );
}

function truncateMsg(s: string, n = 90) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}
