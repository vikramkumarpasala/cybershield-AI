import { AppShell, PageHeading } from "@/components/app/AppShell";
import { ScanResultCard, ScanLoadingPanel } from "@/components/app/ScanWidgets";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/convex/_generated/api";
import type { Id } from "@/convex/_generated/dataModel";
import { scanMessage, type ScanResult } from "@/lib/scanner/engine";
import {
  PHOTO_ACCEPT_ATTR,
  compressPhotoForScan,
  formatBytes,
  validatePhotoFile,
} from "@/lib/scanner/photo";
import { submitScanLog } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useAction, useMutation } from "@/lib/convex-client";
import { ArrowRight, Camera, ImagePlus, MessageSquareWarning, ShieldCheck, X } from "lucide-react";
import { useRef, useState } from "react";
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
  "Screenshot photos read with AI vision (OCR)",
];

/** What the screenshot reader saw (or why it could not read the photo). */
interface PhotoNote {
  source: "gemini" | "openai" | "local";
  signals: string[];
}

type ScanKind = "text" | "photo";

export default function MessageScanner() {
  const record = useMutation(api.scans.record);
  const readPhoto = useAction(api.imageScan.readPhoto);
  const [input, setInput] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanKind, setScanKind] = useState<ScanKind>("text");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scannedInput, setScannedInput] = useState("");
  const [scannedFile, setScannedFile] = useState<string | null>(null);
  const [recordId, setRecordId] = useState<Id<"scans"> | null>(null);
  const [error, setError] = useState<string | null>(null);

  // photo upload state
  const [photo, setPhoto] = useState<{ file: File; url: string } | null>(null);
  const [photoNote, setPhotoNote] = useState<PhotoNote | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  /* ------------------------------ photo upload ------------------------------ */

  function attachPhoto(file?: File | null) {
    if (!file) return;
    const err = validatePhotoFile(file);
    if (err) {
      setError(err);
      return;
    }
    setError(null);
    setPhotoNote(null);
    if (photo) URL.revokeObjectURL(photo.url);
    setPhoto({ file, url: URL.createObjectURL(file) });
  }

  function removePhoto() {
    if (photo) URL.revokeObjectURL(photo.url);
    setPhoto(null);
    setPhotoNote(null);
  }

  /* -------------------------------- scanning -------------------------------- */

  async function runScan(value: string) {
    const text = value.trim();
    if (!text) {
      setError("Paste a message to analyze first.");
      return;
    }
    setError(null);
    setScanning(true);
    setScanKind("text");
    setResult(null);
    setPhotoNote(null);
    setScannedFile(null);
    setRecordId(null);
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

  async function runPhotoScan() {
    const attached = photo;
    if (!attached) {
      await runScan(input);
      return;
    }
    const typedText = input.trim();
    setError(null);
    setScanning(true);
    setScanKind("photo");
    setResult(null);
    setPhotoNote(null);
    setScannedFile(null);
    setRecordId(null);

    try {
      // 1) compress the screenshot and read its text via AI vision
      let extracted = "";
      let note: PhotoNote | null = null;
      try {
        const { base64, mimeType } = await compressPhotoForScan(attached.file);
        const res = await readPhoto({
          image: base64,
          mimeType,
          fileName: attached.file.name,
        });
        extracted = res.extractedText.trim();
        note = { source: res.source, signals: res.signals };
      } catch (err) {
        const msg = err instanceof Error ? err.message : "";
        if (msg === "RATE_LIMITED") {
          setError("Too many photo scans in the last minute — wait a moment and try again.");
        } else if (msg === "PHOTO_TOO_LARGE") {
          setError("This photo is too large to upload — try a smaller screenshot.");
        } else {
          setError("Screenshot analysis failed. Try again, or paste the message text instead.");
        }
        return;
      }
      setPhotoNote(note);

      // 2) score the extracted text (fall back to anything the user pasted)
      const scanText = extracted || typedText;
      if (!scanText) {
        setError(
          note?.signals[0] ??
            "No readable text found in this photo — paste the message text instead.",
        );
        return;
      }

      await new Promise((r) => setTimeout(r, 700));
      const readFromPhoto = extracted.length > 0;
      const res = scanMessage(scanText);
      setResult(res);
      setScannedInput(scanText);
      // Only claim the screenshot as the source when its text was actually read.
      setScannedFile(readFromPhoto ? attached.file.name : null);

      try {
        const id = await record({
          type: "message",
          input: scanText,
          score: res.score,
          level: res.level,
          indicators: res.indicators,
          ...(readFromPhoto ? { attachment: attached.file.name } : {}),
        });
        setRecordId(id ?? null);
      } catch {
        toast.error("Scan completed but could not be saved to history.");
      }

      void submitScanLog({ type: "message", input: scanText, score: res.score, level: res.level });
    } finally {
      setScanning(false);
    }
  }

  const resultLabel =
    scanKind === "photo" && scannedFile
      ? `Screenshot "${scannedFile}" — ${truncateMsg(scannedInput)}`
      : truncateMsg(scannedInput);

  return (
    <AppShell>
      <PageHeading
        title="Message Scanner"
        subtitle="Analyze suspicious emails, SMS and DMs — pasted text or a screenshot — for phishing patterns."
      />

      <div className="grid gap-6 lg:grid-cols-5">
        {/* input column */}
        <div className="space-y-4 lg:col-span-2">
          <Card className="rounded-2xl border-border shadow-soft">
            <CardContent className="p-5">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (photo) void runPhotoScan();
                  else void runScan(input);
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
                  rows={6}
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

                {/* divider: text OR screenshot */}
                <div className="flex items-center gap-3 text-[10px] font-medium uppercase tracking-widest text-muted-foreground">
                  <span className="h-px flex-1 bg-border" />
                  or attach a screenshot
                  <span className="h-px flex-1 bg-border" />
                </div>

                {/* photo upload */}
                {photo ? (
                  <div className="flex items-center gap-3 rounded-xl border border-primary/30 bg-primary/5 p-2.5">
                    <img
                      src={photo.url}
                      alt="Screenshot preview"
                      className="size-12 shrink-0 rounded-lg border border-border object-cover"
                    />
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-xs font-medium">{photo.file.name}</p>
                      <p className="text-[11px] text-muted-foreground">
                        {formatBytes(photo.file.size)} · ready to analyze
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={removePhoto}
                      disabled={scanning}
                      aria-label="Remove screenshot"
                      className="flex size-7 shrink-0 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors hover:bg-destructive/10 hover:text-destructive disabled:opacity-50"
                    >
                      <X className="size-4" />
                    </button>
                  </div>
                ) : (
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      if (!scanning) setDragOver(true);
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setDragOver(false);
                      if (scanning) return;
                      attachPhoto(e.dataTransfer.files?.[0]);
                    }}
                    className={cn(
                      "rounded-xl border border-dashed p-3 transition-colors",
                      dragOver ? "border-primary/60 bg-primary/5" : "border-border bg-scan/50",
                    )}
                  >
                    <button
                      type="button"
                      disabled={scanning}
                      onClick={() => fileInputRef.current?.click()}
                      className="flex w-full cursor-pointer flex-col items-center gap-1 py-1 disabled:opacity-50"
                    >
                      <ImagePlus className={cn("size-5", dragOver ? "text-primary" : "text-muted-foreground")} />
                      <span className="text-xs font-medium">Upload a screenshot of the message</span>
                      <span className="text-[11px] text-muted-foreground">
                        Drag &amp; drop or click · PNG, JPG, WEBP · up to 5 MB
                      </span>
                    </button>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept={PHOTO_ACCEPT_ATTR}
                      className="hidden"
                      onChange={(e) => {
                        attachPhoto(e.target.files?.[0]);
                        e.target.value = "";
                      }}
                    />
                  </div>
                )}

                {error && <p className="text-sm text-destructive">{error}</p>}
                <Button
                  type="submit"
                  className="h-11 w-full rounded-xl text-sm shadow-soft glow-primary"
                  disabled={scanning || (!photo && !input.trim())}
                >
                  {scanning
                    ? "Analyzing…"
                    : photo
                      ? "Analyze screenshot"
                      : "Analyze message"}{" "}
                  {!scanning && <ArrowRight className="size-4" />}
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
        <div className="space-y-4 lg:col-span-3">
          {photoNote && !scanning && (
            <div className="rounded-2xl border border-border bg-scan p-4">
              <p className="flex items-center gap-2 text-xs font-semibold">
                <Camera className="size-3.5 text-primary" />
                {photoNote.source !== "local"
                  ? "Screenshot reader"
                  : "Screenshot reader unavailable"}
                <span className="ml-auto font-normal text-muted-foreground">
                  {photoNote.source !== "local" ? "Gemini-powered" : "Built-in"}
                </span>
              </p>
              <ul className="mt-2 space-y-1 text-xs leading-5 text-muted-foreground">
                {photoNote.signals.map((s, i) => (
                  <li key={i}>· {s}</li>
                ))}
              </ul>
            </div>
          )}

          {scanning ? (
            <ScanLoadingPanel
              message={
                scanKind === "photo"
                  ? "Reading screenshot text…"
                  : "Analyzing message content…"
              }
            />
          ) : result ? (
            <div className="space-y-4">
              <ScanResultCard result={result} inputLabel={resultLabel} />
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
          ) : !photoNote ? (
            <Card className="rounded-2xl border-dashed border-border shadow-soft">
              <CardContent className="flex flex-col items-center gap-3 py-20 text-center">
                <div className="flex size-14 items-center justify-center rounded-2xl bg-warn/10">
                  <MessageSquareWarning className="size-7 text-warn" />
                </div>
                <p className="text-sm font-medium">No analysis yet</p>
                <p className="max-w-sm text-xs leading-5 text-muted-foreground">
                  Paste a suspicious message — or upload a screenshot of one — and the engine will
                  flag urgency tactics, credential requests, lures, and risky links.
                </p>
              </CardContent>
            </Card>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}

function truncateMsg(s: string, n = 90) {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}
