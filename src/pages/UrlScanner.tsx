import { AppShell, PageHeading } from "@/components/app/AppShell";
import { ScanResultCard, ScanLoadingPanel } from "@/components/app/ScanWidgets";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/convex/_generated/api";
import type { Id } from "@/convex/_generated/dataModel";
import { scanUrl, type ScanResult } from "@/lib/scanner/engine";
import { submitScanLog } from "@/lib/api";
import { useMutation } from "@/lib/convex-client";
import { ArrowRight, Link2, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

const SAMPLES = [
  "http://paypal-verify.tk/login?id=8812",
  "https://bit.ly/3xKq2Zm",
  "http://192.168.13.44:8443/secure/signin",
  "https://github.com/openai",
];

const EXAMPLES = [
  "http://paypa1-support.top/webscr/verify-account",
  "https://apple-id.xn--pple-43d.com/signin",
];

export default function UrlScanner() {
  const record = useMutation(api.scans.record);
  const [input, setInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scannedInput, setScannedInput] = useState("");
  const [recordId, setRecordId] = useState<Id<"scans"> | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runScan(value: string) {
    const url = value.trim();
    if (!url) {
      setError("Enter a URL to scan first.");
      return;
    }
    setError(null);
    setScanning(true);
    setResult(null);
    setScannedInput(url);

    try {
      // small staged delay so the analysis state is visible and honest
      await new Promise((r) => setTimeout(r, 700));
      const res = scanUrl(url);
      setResult(res);

      try {
        const id = await record({
          type: "url",
          input: url,
          score: res.score,
          level: res.level,
          indicators: res.indicators,
        });
        setRecordId(id ?? null);
      } catch {
        toast.error("Scan completed but could not be saved to history.");
      }

      void submitScanLog({ type: "url", input: url, score: res.score, level: res.level });
    } finally {
      setScanning(false);
    }
  }

  return (
    <AppShell>
      <PageHeading
        title="URL Scanner"
        subtitle="Paste any link for an explainable phishing risk score."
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
                <label htmlFor="url-input" className="text-sm font-medium">
                  URL to analyze
                </label>
                <div className="relative">
                  <Link2 className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    id="url-input"
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    placeholder="https://example.com/login"
                    className="h-11 rounded-xl bg-scan pl-9 text-sm"
                    disabled={scanning}
                    autoComplete="off"
                    spellCheck={false}
                  />
                </div>
                {error && <p className="text-sm text-destructive">{error}</p>}
                <Button
                  type="submit"
                  className="h-11 w-full rounded-xl text-sm shadow-soft glow-primary"
                  disabled={scanning || !input.trim()}
                >
                  {scanning ? "Scanning…" : "Scan URL"} {!scanning && <ArrowRight className="size-4" />}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card className="rounded-2xl border-border shadow-soft">
            <CardContent className="p-5">
              <p className="text-sm font-medium">Try a sample</p>
              <p className="mt-1 text-xs text-muted-foreground">
                Safe and malicious examples to see how the engine scores links.
              </p>
              <div className="mt-3 space-y-2">
                {SAMPLES.map((s) => (
                  <button
                    key={s}
                    type="button"
                    disabled={scanning}
                    onClick={() => {
                      setInput(s);
                      void runScan(s);
                    }}
                    className="flex w-full items-center gap-2 rounded-xl border border-border bg-scan/50 px-3 py-2.5 text-left text-xs transition-colors hover:border-primary/40 hover:bg-scan disabled:opacity-50 cursor-pointer"
                  >
                    <Link2 className="size-3.5 shrink-0 text-muted-foreground" />
                    <span className="truncate font-medium">{s}</span>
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
                <li>· HTTPS / encryption and embedded credentials</li>
                <li>· Raw IP hosts, punycode and non-ASCII lookalikes</li>
                <li>· Brand impersonation (PayPal, Apple, Microsoft, banks…)</li>
                <li>· Shorteners, suspicious TLDs, nested subdomains</li>
                <li>· Credential-bait keywords and encoded redirects</li>
              </ul>
            </CardContent>
          </Card>
        </div>

        {/* result column */}
        <div className="lg:col-span-3">
          {scanning ? (
            <ScanLoadingPanel message={`Scanning ${truncateUrl(scannedInput)}…`} />
          ) : result ? (
            <div className="space-y-4">
              <ScanResultCard result={result} inputLabel={scannedInput} />
              {recordId && (
                <p className="text-xs text-muted-foreground">
                  Saved to your scan history. Ask the{" "}
                  <a href="/assistant" className="text-primary underline-offset-2 hover:underline">
                    AI Security Assistant
                  </a>{" "}
                  what to do next.
                </p>
              )}
            </div>
          ) : (
            <Card className="rounded-2xl border-dashed border-border shadow-soft">
              <CardContent className="flex flex-col items-center gap-3 py-20 text-center">
                <div className="flex size-14 items-center justify-center rounded-2xl bg-primary/10">
                  <Link2 className="size-7 text-primary" />
                </div>
                <p className="text-sm font-medium">No scan yet</p>
                <p className="max-w-sm text-xs leading-5 text-muted-foreground">
                  Enter a URL on the left — or pick a sample — and the engine will produce a
                  risk score with every signal it detected.
                </p>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </AppShell>
  );
}

function truncateUrl(s: string, n = 42) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

// keep imports used
void EXAMPLES;
