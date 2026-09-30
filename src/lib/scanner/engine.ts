/**
 * ml/ — Phishing detection engine (v1 heuristic model).
 *
 * Pure, dependency-free module. Two analyzers share one scoring pipeline:
 *   - scanUrl()      structural analysis of a link (host, TLD, encoding, brand…)
 *   - scanMessage()  linguistic analysis of a message body (+ embedded links,
 *                    which are re-run through scanUrl())
 *
 * Deterministic: same input → same output, so every verdict is explainable via
 * its indicator list. A trained model can slot in behind the same signatures.
 */

/* ---------------------------------- types --------------------------------- */

export type RiskLevel = "HIGH" | "MEDIUM" | "LOW" | "SAFE";
export type ScanType = "url" | "message";

export interface Indicator {
  /** Short display name, e.g. "Brand impersonation (paypal)". */
  label: string;
  /** One-line human explanation of the signal. */
  detail: string;
  /** Points contributed to the 0–100 risk score. */
  weight: number;
}

export interface ScanResult {
  score: number; // 0–100
  level: RiskLevel;
  indicators: Indicator[];
  explanation: string;
  recommendation: string;
}

export const SCAN_LEVELS: readonly RiskLevel[] = ["HIGH", "MEDIUM", "LOW", "SAFE"];

/** Same thresholds as the network-threat classifier family. */
export function scoreToLevel(score: number): RiskLevel {
  if (score >= 65) return "HIGH";
  if (score >= 40) return "MEDIUM";
  if (score >= 18) return "LOW";
  return "SAFE";
}

const RECOMMENDATIONS: Record<RiskLevel, string> = {
  HIGH:
    "Do not open this link or reply to the sender. Report it to your security team or email provider, warn anyone who received it, then delete it.",
  MEDIUM:
    "Proceed with caution. Verify the sender through an official channel before clicking anything, and never enter credentials from a link you did not initiate.",
  LOW: "Minor signals only — no immediate action needed. Stay alert for follow-ups and double-check the domain before signing in.",
  SAFE: "No structural phishing indicators found. Standard caution still applies to unexpected links and messages.",
};

const round = (n: number) => Math.min(100, Math.max(0, Math.round(n)));

function finish(indicators: Indicator[]): ScanResult {
  const score = round(indicators.reduce((acc, i) => acc + i.weight, 0));
  const level = scoreToLevel(score);
  const top = [...indicators]
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 3)
    .map((i) => i.label.toLowerCase());

  const plural = (n: number) => (n === 1 ? "" : "s");
  let explanation: string;
  if (indicators.length === 0) {
    explanation = "Structural and linguistic analysis found no phishing indicators.";
  } else if (level === "HIGH") {
    explanation = `${indicators.length} risk signal${plural(indicators.length)} detected — this closely matches known phishing patterns. Leading signals: ${top.join(", ")}.`;
  } else if (level === "MEDIUM") {
    explanation = `${indicators.length} suspicious signal${plural(indicators.length)} found. Leading signals: ${top.join(", ")}.`;
  } else {
    explanation = `${indicators.length} weak signal${plural(indicators.length)} found: ${top.join(", ")}. Nothing conclusive on its own.`;
  }

  return { score, level, indicators, explanation, recommendation: RECOMMENDATIONS[level] };
}

/* ------------------------------ URL analyzer ------------------------------- */

const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz",
  "click", "link", "rest", "cam", "quest", "country", "work", "loan",
]);

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
  "ow.ly", "buff.ly", "rebrand.ly", "shorturl.at", "s.id",
]);

/** brand keyword → official registrable domain */
const OFFICIAL_BRAND_DOMAINS: Record<string, string> = {
  paypal: "paypal.com",
  apple: "apple.com",
  icloud: "icloud.com",
  microsoft: "microsoft.com",
  office365: "microsoft.com",
  outlook: "outlook.com",
  google: "google.com",
  gmail: "gmail.com",
  amazon: "amazon.com",
  netflix: "netflix.com",
  facebook: "facebook.com",
  instagram: "instagram.com",
  whatsapp: "whatsapp.com",
  linkedin: "linkedin.com",
  coinbase: "coinbase.com",
  binance: "binance.com",
  metamask: "metamask.io",
  chase: "chase.com",
  wellsfargo: "wellsfargo.com",
  revolut: "revolut.com",
  dhl: "dhl.com",
  fedex: "fedex.com",
  usps: "usps.com",
};

const LOOKALIKE_RE =
  /paypa1|g00gle|g[o0]{2}g1e|amaz0n|arnazon|micr0s0ft|faceb00k|netfl1x|app1e|1cloud|paypa1support/i;

const SUSPICIOUS_PATH_RE =
  /\b(login|log-?in|signin|sign-?in|verify|verification|secure|security|account|update|confirm|password|banking|webscr|wallet|invoice|payment|bonus|refund|unlock|limited|free|prize|winner)\b/gi;

const ENCODED_RE = /%(?:40|3A|2F|5C|2E|3D)/;
const IP_HOST_RE = /^(\d{1,3}\.){3}\d{1,3}$/;

/** Scan a URL (scheme optional) and return an explainable verdict. */
export function scanUrl(rawInput: string): ScanResult {
  const input = rawInput.trim();
  if (!input) return finish([]);

  const indicators: Indicator[] = [];
  const add = (label: string, weight: number, detail: string) => {
    if (weight > 0) indicators.push({ label, weight, detail });
  };

  // Default to http:// so schemeless input parses; missing HTTPS is itself a signal.
  let url: URL;
  try {
    url = new URL(/^https?:\/\//i.test(input) ? input : `http://${input}`);
  } catch {
    return finish([
      {
        label: "Unparseable URL",
        weight: 25,
        detail: "The input could not be parsed as a valid URL — malformed links are common in phishing.",
      },
    ]);
  }

  const host = url.hostname.toLowerCase();
  const isHttps = url.protocol === "https:";

  if (!isHttps) {
    add("No HTTPS encryption", 25, "The connection is not encrypted. Legitimate sign-in pages are essentially always HTTPS.");
  }
  if (url.username || url.password) {
    add("Credentials embedded in URL", 30, "A username/password (or '@' trick) sits before the real host — a classic disguise for the true destination.");
  }
  if (IP_HOST_RE.test(host)) {
    add("IP-literal host", 45, `The link points at a raw IP address (${host}) instead of a named domain.`);
  }
  if (host.includes("xn--")) {
    add("Punycode host", 28, "Internationalized/punycode encoding can render lookalike characters that mimic real brands.");
  } else if (/[^\u0000-\u007F]/.test(input)) {
    add("Non-ASCII characters", 20, "Unicode lookalike characters appear in the link — often used to spoof trusted domains.");
  }

  const tld = host.split(".").pop() ?? "";
  if (SUSPICIOUS_TLDS.has(tld)) {
    add(`Suspicious TLD ".${tld}"`, 20, `The ".${tld}" domain is heavily abused for phishing and malware campaigns.`);
  }

  // Brand impersonation: brand keyword present but domain is not the official one.
  for (const [brand, official] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    if (!host.includes(brand)) continue;
    const legit = host === official || host.endsWith(`.${official}`);
    if (!legit) {
      add(`Brand impersonation (${brand})`, 30, `"${brand}" appears in the host, but the domain is not ${official}.`);
      break;
    }
  }
  if (LOOKALIKE_RE.test(host)) {
    add("Lookalike brand spelling", 35, "Digit/letter swaps imitate a well-known brand (e.g. paypa1, amaz0n).");
  }

  if (SHORTENERS.has(host)) {
    add("Link shortener", 15, "The true destination is hidden behind a shortener — expand it before trusting the link.");
  }

  const labels = host.split(".");
  if (!IP_HOST_RE.test(host) && labels.length >= 5) {
    add("Deeply nested subdomains", 12, "Many subdomain levels push the real brand deep into the URL to confuse quick reads.");
  }
  const registrable = labels.slice(-2).join(".");
  if ((registrable.match(/-/g) ?? []).length >= 2) {
    add("Hyphen-heavy domain", 10, "Multiple hyphens in the core domain are common in throwaway phishing hosts.");
  }
  if (host.length > 40) {
    add("Unusually long host", 8, "Long hostnames hide the destination from quick visual inspection.");
  }

  const pathHits = new Set((url.href.match(SUSPICIOUS_PATH_RE) ?? []).map((m) => m.toLowerCase()));
  if (pathHits.size > 0) {
    add(
      "Credential-bait keywords",
      Math.min(18, pathHits.size * 6),
      `Path/query contains lure terms: ${[...pathHits].slice(0, 4).join(", ")}.`,
    );
  }
  if (ENCODED_RE.test(input)) {
    add("Encoded characters", 10, "Percent-encoded characters can conceal redirects or '@' tricks from casual reading.");
  }
  if (url.port && url.port !== "80" && url.port !== "443") {
    add("Non-standard port", 10, `Traffic on port ${url.port} is unusual for a normal website.`);
  }
  if (url.href.length > 110) {
    add("Very long URL", 8, "Excessive length often hides tracking or redirect chains.");
  }

  return finish(indicators);
}

/* ---------------------------- Message analyzer ----------------------------- */

const URGENCY_PHRASES = [
  "urgent", "act now", "immediately", "right away", "final notice", "last warning",
  "expires today", "within 24 hours", "24 hours", "account suspended", "will be suspended",
  "account locked", "unusual activity", "security alert", "verify your account",
  "confirm your identity", "avoid interruption", "failure to comply", "immediate action",
];

const CREDENTIAL_PHRASES = [
  "password", "passcode", "one-time code", "otp", "pin", "social security", "ssn",
  "card number", "cvv", "cvc", "bank details", "sort code", "login credentials",
  "seed phrase", "recovery phrase", "wire instructions",
];

const GREED_PHRASES = [
  "gift card", "itunes card", "steam card", "google play card", "cryptocurrency",
  "bitcoin", "crypto wallet", "wire transfer", "western union", "processing fee",
  "advance fee", "inheritance", "lottery", "you have won", "you've won",
  "claim your prize", "prize winner", "exclusive deal", "tax refund", "refund pending",
];

const ATTACHMENT_RE = /\b[\w.-]+\.(?:exe|scr|vbs|bat|cmd|js|jar|apk|iso|img)\b/i;
const ARCHIVE_RE = /\b[\w.-]+\.(?:zip|rar|7z|gz)\b/i;
const CLICKBAIT_RE = /\b(?:click (?:here|the link)|open the attachment|follow this link|tap here)\b/gi;
const GENERIC_GREETING_RE = /\bdear (?:customer|user|client|member|account holder|sir|madam)\b|valued customer/i;
const SHOUTY_CAPS_RE = /\b[A-Z]{5,}\b/g;
const ABS_URL_RE = /https?:\/\/[^\s<>"')\]]+/gi;
const BARE_WWW_RE = /(?:^|[\s(])((?:www\.)[a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi;

/** Boundary-aware phrase matching so short words like "pin" don't match "shipping". */
function includesPhrase(text: string, phrase: string): boolean {
  if (/^[a-z0-9 -]+$/.test(phrase)) {
    const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`\\b${escaped}\\b`).test(text);
  }
  return text.includes(phrase);
}

/* ---------------------------- shared helpers -------------------------------- */

/** Extract candidate URLs (absolute, plus bare www. hosts) from free text. */
export function extractUrls(text: string): string[] {
  const abs = text.match(ABS_URL_RE) ?? [];
  const bare = [...text.matchAll(BARE_WWW_RE)].map((m) => m[1]);
  return [...new Set([...abs, ...bare.map((b) => `http://${b}`)])].slice(0, 5);
}

/** Best-effort hostname extraction for display purposes; null if unparseable. */
export function hostOf(rawUrl: string): string | null {
  try {
    return new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : `http://${rawUrl}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function phraseIndicator(
  phrases: string[],
  text: string,
  label: string,
  perHit: number,
  cap: number,
  detail: (matched: string[]) => string,
): Indicator | null {
  const matched = phrases.filter((p) => includesPhrase(text, p)).slice(0, 4);
  if (matched.length === 0) return null;
  return { label, weight: Math.min(cap, matched.length * perHit), detail: detail(matched) };
}

/** Scan a message body (SMS, email, DM…) and return an explainable verdict. */
export function scanMessage(rawInput: string): ScanResult {
  const text = rawInput.trim();
  if (!text) return finish([]);

  const lower = text.toLowerCase();
  const indicators: Indicator[] = [];
  const push = (i: Indicator | null) => {
    if (i && i.weight > 0) indicators.push(i);
  };

  // Embedded links → run the URL engine and fold in the worst verdict.
  const bare = [...lower.matchAll(BARE_WWW_RE)].map((m) => m[1]);
  const candidates = [...(text.match(ABS_URL_RE) ?? []), ...bare.map((b) => `http://${b}`)].slice(0, 5);
  let worstUrl: ScanResult | null = null;
  for (const c of candidates) {
    const r = scanUrl(c);
    if (!worstUrl || r.score > worstUrl.score) worstUrl = r;
  }
  if (worstUrl && worstUrl.score >= 40) {
    indicators.push({
      label: "High-risk link inside",
      weight: 35,
      detail: `An embedded link scored ${worstUrl.score}/100 (${worstUrl.level}) on structural analysis.`,
    });
  } else if (worstUrl && worstUrl.score >= 18) {
    indicators.push({
      label: "Suspicious link inside",
      weight: 20,
      detail: `An embedded link scored ${worstUrl.score}/100 (${worstUrl.level}) on structural analysis.`,
    });
  } else if (candidates.length > 0) {
    indicators.push({
      label: "Message contains links",
      weight: 6,
      detail: "The message pushes you toward an external link — inspect the domain before clicking.",
    });
  }

  push(phraseIndicator(URGENCY_PHRASES, lower, "Urgency & pressure tactics", 12, 36, (m) => `Pressure language found: ${m.join(", ")}.`));
  push(phraseIndicator(CREDENTIAL_PHRASES, lower, "Asks for sensitive data", 16, 40, (m) => `Requests for: ${m.join(", ")}.`));
  push(phraseIndicator(GREED_PHRASES, lower, "Too-good-to-be-true offer", 12, 30, (m) => `Lures found: ${m.join(", ")}.`));

  if (LOOKALIKE_RE.test(lower)) {
    push({ label: "Brand lookalike spelling", weight: 30, detail: "Digit/letter swaps imitating a well-known brand." });
  }
  if (GENERIC_GREETING_RE.test(text)) {
    push({ label: "Generic greeting", weight: 10, detail: "Mass-mail style greeting instead of your name." });
  }
  if (ATTACHMENT_RE.test(text)) {
    push({ label: "Dangerous attachment type", weight: 22, detail: "Executable/script attachment — never open these from unknown senders." });
  } else if (ARCHIVE_RE.test(text)) {
    push({ label: "Archive attachment", weight: 14, detail: "Compressed attachments commonly smuggle malware past filters." });
  }

  const clicks = lower.match(CLICKBAIT_RE);
  if (clicks && clicks.length > 0) {
    push({ label: "Click-bait instruction", weight: Math.min(16, clicks.length * 8), detail: "The message pushes you to click without verifying first." });
  }

  const caps = text.match(SHOUTY_CAPS_RE);
  if (caps && caps.length >= 3) {
    push({ label: "Aggressive capitalization", weight: 6, detail: `${caps.length} shouted words — typical of mass phishing runs.` });
  }
  if (/!{2,}/.test(text) || (text.match(/!/g) ?? []).length >= 3) {
    push({ label: "Alarmist punctuation", weight: 6, detail: "Excessive exclamation marks manufacture false urgency." });
  }

  return finish(indicators);
}
