"use node";

/**
 * backend/ — CyberShield AI assistant (Convex node action).
 *
 * Behavior:
 *  1. Strong defensive system instruction (never asks for secrets, refuses
 *     offensive-security requests, distinguishes confirmed info / indicators /
 *     uncertainty, redirects off-topic questions).
 *  2. Client-side heuristic pre-analysis of the user's message (URL checks +
 *     phishing/scam indicators) that is injected as evidence for the model AND
 *     used directly for the built-in fallback when GEMINI_API_KEY is absent
 *     or the API fails. Heuristic results are always labeled as heuristics —
 *     threat-intelligence results are never fabricated.
 *  3. Per-user rate limiting (token bucket) to protect the Gemini quota.
 *  4. Conversation memory is limited to the messages the client sends
 *     (current conversation only).
 *
 * Response: { reply, source: "gemini" | "local", analysis? }
 * `analysis` is a structured verdict object the UI renders with dedicated
 * components (risk level, threat type, why, indicators, actions, confidence).
 */

import { action } from "./_generated/server";
import { v } from "convex/values";
import { getAuthUserId } from "@convex-dev/auth/server";
import { scanMessage, scanUrl, extractUrls, hostOf } from "../lib/scanner/engine";
import type { ScanResult } from "../lib/scanner/engine";

const MODEL = "gemini-3.8-flash";
const MAX_HISTORY = 12;
const RATE_LIMIT = 20; // requests per window per user
const RATE_WINDOW_MS = 60_000;

/* ------------------------------ system prompt ------------------------------- */

export const SYSTEM_PROMPT = `You are CyberShield AI, a defensive cybersecurity assistant.

Your purpose is to help users identify and respond safely to common digital threats such as phishing, scams, suspicious messages, suspicious URLs, account-security problems, privacy risks, and social engineering.

Give practical defensive advice in simple language.

Never ask users for passwords, OTPs, authentication codes, API keys, banking credentials, or other secrets, and tell users never to share them.

Do not claim that something is definitely malicious unless there is sufficient evidence. Clearly distinguish:
- CONFIRMED information (facts visible in what the user shared),
- INDICATORS (patterns commonly associated with threats),
- UNCERTAINTY (what you cannot know without verification).

For suspicious messages or URLs, explain WHY something may be risky.

Prioritize safe actions such as:
- do not click suspicious links
- do not provide credentials
- verify through an official channel
- contact the relevant organization through its official website or app
- change credentials through legitimate account settings when appropriate
- enable multi-factor authentication

Do not provide instructions for breaking into systems, stealing credentials, creating malware, bypassing security controls, or harming systems. If asked, briefly refuse and redirect to defensive advice.

If the user asks something outside cybersecurity, answer briefly and redirect toward the purpose of CyberShield AI.

Response style:
- Keep answers under ~200 words unless the user pastes content to analyze.
- Use plain text with short "Label: value" lines and "-" bullets (no markdown headers or tables).`;

/* ----------------------------- shared validators ---------------------------- */

const chatMessage = v.object({
  role: v.union(v.literal("user"), v.literal("assistant")),
  content: v.string(),
});

const analysisValidator = v.object({
  riskLevel: v.union(v.literal("LOW"), v.literal("MEDIUM"), v.literal("HIGH"), v.literal("UNKNOWN")),
  threatType: v.string(),
  why: v.string(),
  indicators: v.array(v.string()),
  actions: v.array(v.string()),
  confidence: v.union(v.literal("LOW"), v.literal("MEDIUM"), v.literal("HIGH")),
});

/* -------------------------------- rate limit -------------------------------- */

// In-memory token bucket per user (per Convex node instance — good enough to
// throttle accidental floods / runaway loops; not a hard security boundary).
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkRate(key: string): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }
  bucket.count++;
  return bucket.count <= RATE_LIMIT;
}

/* --------------------------------- intents ---------------------------------- */

type Intent =
  | "PHISHING"
  | "SCAM"
  | "URL_SAFETY"
  | "ACCOUNT_SECURITY"
  | "PRIVACY"
  | "SOCIAL_ENGINEERING"
  | "GENERAL";

function detectIntent(text: string): Intent {
  const q = text.toLowerCase();
  const hasUrl = extractUrls(text).length > 0;

  if (
    hasUrl ||
    /\b(is|check|verify|trust)\b.{0,24}\b(url|link|website|site|domain)\b/.test(q) ||
    /\b(url|link|website|site|domain)\b.{0,24}\b(safe|scam|fake|legit|malicious|suspicious)\b/.test(q)
  ) {
    return "URL_SAFETY";
  }
  if (/\b(compromis|hack(ed)?|stolen|breach|suspicious (login|activity|sign)|locked out|recover)/.test(q)) {
    return "ACCOUNT_SECURITY";
  }
  if (/\b(privacy|permission|data (collection|sharing)|tracking|personal (data|info))/.test(q)) {
    return "PRIVACY";
  }
  if (/\b(scam|fake (offer|prize|support|invoice|job|investment)|prize|lottery|crypto|investment|gift card|wire)/.test(q)) {
    return "SCAM";
  }
  if (/\b(phish|suspicious (message|email|sms|text|dm)|is this (message|email|sms))/.test(q)) {
    return "PHISHING";
  }
  if (/\b(urgent|threat|pressure|impersonat|pretend|ceo|boss|secrecy|social engineer)/.test(q)) {
    return "SOCIAL_ENGINEERING";
  }
  return "GENERAL";
}

const INTENT_HINTS: Record<Intent, string> = {
  PHISHING:
    "Analyze for: urgency, impersonation, suspicious links, credential requests, financial requests, unusual rewards, threats, and suspicious sender behavior.",
  SCAM:
    "Analyze for: fake offers, fake prizes, investment promises, impersonation, payment requests, fake support messages.",
  URL_SAFETY:
    "Identify the domain, explain suspicious URL characteristics (protocol, lookalike patterns, subdomains, shorteners, encoding), state limitations, and never claim maliciousness without evidence.",
  ACCOUNT_SECURITY:
    "Cover: strong passwords, MFA, account recovery, suspicious login alerts, device/session security.",
  PRIVACY:
    "Cover: excessive app permissions, suspicious data requests, privacy settings, safe sharing practices.",
  SOCIAL_ENGINEERING:
    "Cover: urgency, authority impersonation, emotional manipulation, requests for secrecy, unusual payment or credential requests.",
  GENERAL: "Give practical defensive advice relevant to the question.",
};

/* --------------------------- heuristic evidence ------------------------------ */

function scoreToRisk(score: number): "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN" {
  if (score >= 65) return "HIGH";
  if (score >= 40) return "MEDIUM";
  if (score >= 18) return "LOW";
  return "UNKNOWN";
}

interface Evidence {
  summary: string;
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN";
  threatType: string;
  why: string;
  indicators: string[];
  actions: string[];
  confidence: "LOW" | "MEDIUM" | "HIGH";
  heuristicLabel: string;
}

/** Run the local phishing engine over the user's content as neutral evidence. */
function gatherEvidence(text: string): Evidence | null {
  const urls = extractUrls(text);
  const hasLongText = text.trim().length >= 40;

  let urlResult: ScanResult | null = null;
  for (const u of urls) {
    const r = scanUrl(u);
    if (!urlResult || r.score > urlResult.score) urlResult = r;
  }

  const msgResult = hasLongText ? scanMessage(text) : null;

  if (!urlResult && !msgResult) return null;

  const parts: string[] = [];
  const indicators: string[] = [];
  let best: ScanResult = urlResult ?? msgResult!;

  if (urlResult) {
    const host = hostOf(urls[0]) ?? "unknown host";
    parts.push(`URL check for ${host}: heuristics scored it ${urlResult.score}/100 (${urlResult.level}).`);
    for (const ind of urlResult.indicators) indicators.push(`${ind.label} — ${ind.detail}`);
    if (urlResult.score < 18) {
      parts.push("No structural red flags found in the URL itself (heuristic analysis only).");
    }
  }
  if (msgResult) {
    parts.push(`Message check: heuristics scored it ${msgResult.score}/100 (${msgResult.level}).`);
    for (const ind of msgResult.indicators) indicators.push(`${ind.label} — ${ind.detail}`);
    if (msgResult.score > best.score) best = msgResult;
  }

  const threatType =
    urls.length > 0 && (best.score < 40 || !msgResult)
      ? "Suspicious URL"
      : msgResult && msgResult.score >= 40
        ? "Phishing / Social Engineering"
        : "Suspicious content";

  const riskLevel = scoreToRisk(Math.max(urlResult?.score ?? 0, msgResult?.score ?? 0));

  return {
    summary: parts.join(" "),
    riskLevel,
    threatType,
    why:
      best.indicators.length > 0
        ? `These characteristics are commonly associated with phishing and scam attempts: ${best.indicators
            .slice(0, 3)
            .map((i) => i.label.toLowerCase())
            .join(", ")}.`
        : "No strong red flags found, but heuristics cannot see everything — verify through official channels.",
    indicators: indicators.slice(0, 6),
    actions: best.recommendation
      .split(". ")
      .filter(Boolean)
      .slice(0, 4)
      .map((s) => (s.endsWith(".") ? s : `${s}.`)),
    confidence: best.indicators.length >= 3 ? "MEDIUM" : best.indicators.length > 0 ? "LOW" : "LOW",
    heuristicLabel:
      "Heuristic analysis only — this does not confirm that the website or message is malicious.",
  };
}

function evidenceBlock(e: Evidence): string {
  return [
    "[Automated heuristic pre-analysis — evidence, not ground truth]",
    e.summary,
    ...e.indicators.slice(0, 4).map((i) => `- ${i}`),
    e.heuristicLabel,
  ].join("\n");
}

/* ------------------------------- local fallback ------------------------------ */

function analysisFromEvidence(e: Evidence) {
  return {
    riskLevel: e.riskLevel,
    threatType: e.threatType,
    why: e.why,
    indicators: e.indicators.slice(0, 5),
    actions: e.actions.length > 0 ? e.actions : ["Verify through the organization's official website or app.", "Do not click links or share credentials."],
    confidence: e.confidence,
  };
}

function localFallback(text: string): { reply: string; analysis?: typeof analysisValidator.type } {
  const intent = detectIntent(text);
  const evidence = gatherEvidence(text);

  if (evidence && (evidence.riskLevel === "HIGH" || evidence.riskLevel === "MEDIUM")) {
    return {
      reply: [
        `I analyzed the content you shared using built-in heuristics.`,
        ``,
        `Risk level: ${evidence.riskLevel}`,
        `Threat type: ${evidence.threatType}`,
        `Why: ${evidence.why}`,
        ``,
        `Recommended actions:`,
        ...evidence.actions.slice(0, 4).map((a, i) => `${i + 1}. ${a}`),
        ``,
        `Confidence: ${evidence.confidence}`,
        `Important: this confidence reflects the AI's assessment and is NOT proof that a threat exists. ${evidence.heuristicLabel}`,
      ].join("\n"),
      analysis: analysisFromEvidence(evidence),
    };
  }

  const GENERIC: Record<Intent, string> = {
    PHISHING: [
      "Common phishing indicators:",
      "- Urgency and threats (\"act within 24 hours\", \"account will be closed\").",
      "- Generic greetings instead of your name.",
      "- Requests for passwords, codes, or card details.",
      "- Lookalike sender domains and unexpected links or attachments.",
      "",
      "Safe default: don't click; open the official website or app yourself and check notifications there.",
    ].join("\n"),
    SCAM: [
      "Common scam patterns:",
      "- Fake prizes, refunds, or investment returns that require a fee first.",
      "- Fake support agents asking for remote access or codes.",
      "- Payment via gift cards, crypto, or wire transfer — almost always a scam.",
      "",
      "Safe default: never pay to receive money, and verify identities through official channels.",
    ].join("\n"),
    URL_SAFETY: [
      "How to check a link safely:",
      "- Read the domain just before the first single '/' — that's the real destination.",
      "- Watch for lookalikes (paypa1.com, amaz0n.net), raw IPs, http://, shorteners, and odd TLDs.",
      "",
      "Heuristic analysis only — unusual appearance does not confirm a website is malicious. When unsure, navigate to the service directly.",
    ].join("\n"),
    ACCOUNT_SECURITY: [
      "Account security essentials:",
      "- Use a unique long passphrase per account, ideally in a password manager.",
      "- Enable multi-factor authentication (authenticator app or hardware key).",
      "- If you see a suspicious login alert: change the password from official settings, sign out other sessions, review recovery info.",
      "- Never approve an MFA prompt you didn't start.",
    ].join("\n"),
    PRIVACY: [
      "Privacy protection basics:",
      "- Review app permissions (location, contacts, microphone) and revoke what isn't needed.",
      "- Be suspicious of data requests that create urgency or ask for identity documents.",
      "- Lock down social accounts: private profile, limit audience, remove old posts.",
      "- Share the minimum; treat every unexpected form as a data-collection risk.",
    ].join("\n"),
    SOCIAL_ENGINEERING: [
      "Social engineering relies on pressure, not technology:",
      "- Urgency and threats (\"act now or lose access\").",
      "- Authority impersonation (\"CEO\", \"bank security team\", \"police\").",
      "- Emotional manipulation and requests for secrecy.",
      "- Unusual payment or credential requests.",
      "",
      "Safe default: slow down, verify the person via a known official channel, and never share codes.",
    ].join("\n"),
    GENERAL: [
      "I'm CyberShield AI — I help with phishing, scams, suspicious links, account security, privacy, and social engineering.",
      "",
      "Paste a suspicious message or URL and I'll analyze it, or ask about staying safe online.",
    ].join("\n"),
  };

  const clicked = /\b(click(ed)?|open(ed)?|tap(ped)?)\b.*\b(link|attachment)\b|\balready (click|open)/.test(text.toLowerCase());
  if (clicked) {
    return {
      reply: [
        "If you clicked a suspicious link:",
        "1. Don't enter any credentials — close the page.",
        "2. If you entered a password, change it now via the official site (type the address yourself).",
        "3. If you entered card details, contact your bank immediately.",
        "4. Run a device security scan and enable MFA on the affected account.",
        "",
        "Confidence: HIGH (standard incident response)",
        "Important: acting quickly is what matters — most damage is preventable within minutes.",
      ].join("\n"),
    };
  }

  return { reply: GENERIC[intent] };
}

/* --------------------------------- action ----------------------------------- */

export const ask = action({
  args: {
    messages: v.array(chatMessage),
  },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    const rateKey = userId ?? "anon";
    if (!checkRate(rateKey)) {
      throw new Error("RATE_LIMITED");
    }

    const history = args.messages
      .filter((m) => m.content.trim().length > 0)
      .slice(-MAX_HISTORY);
    const last = history[history.length - 1];
    const question = last?.content ?? "";
    const intent = detectIntent(question);
    const evidence = gatherEvidence(question);

    const userContent = evidence
      ? `${question}\n\n${evidenceBlock(evidence)}`
      : question;

    const apiKey = process.env.GEMINI_API_KEY;
    if (apiKey) {
      try {
        const prompt = [
          SYSTEM_PROMPT,
          ``,
          `Detected user intent: ${intent}. ${INTENT_HINTS[intent]}`,
          evidence
            ? `Automated heuristic pre-analysis of the user's content (evidence you may reference, but verify independently and keep uncertainty explicit):\n${evidenceBlock(evidence)}`
            : `No automated heuristic pre-analysis was available for this message.`,
          ``,
          `If the user's message contains a suspicious message or URL, END YOUR REPLY with a structured block in exactly this format:`,
          `Risk Level: <LOW|MEDIUM|HIGH|UNKNOWN>`,
          `Threat Type: <Phishing|Scam|Social Engineering|Suspicious URL|Account Security|Privacy|Other>`,
          `Why: <one short paragraph>`,
          `Indicators:`,
          `- <indicator>`,
          `Recommended Actions:`,
          `1. <safe action>`,
          `2. <safe action>`,
          `3. <safe action>`,
          `Confidence: <LOW|MEDIUM|HIGH>`,
        ].join("\n");

        const raw = await callGemini(apiKey, [
          ...history.slice(0, -1),
          { role: "user" as const, content: userContent },
        ], prompt);

        const { reply, analysis } = parseAnalysis(raw);
        return { reply, source: "gemini" as const, analysis };
      } catch (err) {
        if (err instanceof Error && err.message === "RATE_LIMITED") throw err;
        // Don't log raw error details (may contain env/account context)
        console.warn("[assistant] AI call failed, using built-in advisor");
      }
    }

    const local = localFallback(question);
    return { reply: local.reply, source: "local" as const, analysis: local.analysis };
  },
});

/* ------------------------------- Gemini call --------------------------------- */

async function callGemini(
  apiKey: string,
  history: { role: "user" | "assistant"; content: string }[],
  systemPrompt: string,
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);
  try {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: history.map((m) => ({
            role: m.role === "user" ? "user" : "model",
            parts: [{ text: m.content }],
          })),
          generationConfig: { temperature: 0.3, maxOutputTokens: 2048 },
        }),
        signal: controller.signal,
      },
    );

    if (!res.ok) {
      // Read body only for status; don't log contents (may include account info)
      throw new Error(`Gemini responded ${res.status}`);
    }

    const data = (await res.json()) as {
      candidates?: { content?: { parts?: { text?: string }[] } }[];
    };
    const reply = data.candidates?.[0]?.content?.parts
      ?.map((p) => p.text ?? "")
      .join("")
      .trim();
    if (!reply) throw new Error("Empty completion");
    return reply;
  } finally {
    clearTimeout(timer);
  }
}

/* --------------------- structured block parsing (LLM) ------------------------ */

const RISK_RE = /Risk Level:\s*(LOW|MEDIUM|HIGH|UNKNOWN)/i;
const THREAT_RE = /Threat Type:\s*([^\n]+)/i;
const WHY_RE = /Why:\s*([\s\S]*?)(?:\n\s*Indicators?:|\n\s*Recommended|$)/i;
const INDICATORS_RE = /Indicators?:\s*\n((?:[-•*]\s*[^\n]+\n?)+)/i;
const ACTIONS_RE = /Recommended Actions?:\s*\n((?:\d+\.\s*[^\n]+\n?)+)/i;
const CONFIDENCE_RE = /Confidence:\s*(LOW|MEDIUM|HIGH)/i;

const bullets = (block: string | undefined) =>
  (block ?? "")
    .split("\n")
    .map((l) => l.replace(/^\s*(?:[-•*]|\d+\.)\s*/, "").trim())
    .filter(Boolean)
    .slice(0, 6);

/** Parse the structured block from an LLM reply (case-tolerant, best effort). */
export function parseAnalysis(raw: string): {
  reply: string;
  analysis?:
    | {
        riskLevel: "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN";
        threatType: string;
        why: string;
        indicators: string[];
        actions: string[];
        confidence: "LOW" | "MEDIUM" | "HIGH";
      }
    | undefined;
} {
  const risk = raw.match(RISK_RE)?.[1]?.toUpperCase() as
    | "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN" | undefined;
  const threat = raw.match(THREAT_RE)?.[1]?.trim();
  const why = raw.match(WHY_RE)?.[1]?.trim();
  const indicators = bullets(raw.match(INDICATORS_RE)?.[1]);
  const actions = bullets(raw.match(ACTIONS_RE)?.[1]);
  const confidence = raw.match(CONFIDENCE_RE)?.[1]?.toUpperCase() as
    | "LOW" | "MEDIUM" | "HIGH" | undefined;

  if (!risk && !threat) return { reply: raw, analysis: undefined };

  return {
    reply: raw,
    analysis: {
      riskLevel: risk ?? "UNKNOWN",
      threatType: threat ?? "Other",
      why: why ?? "",
      indicators,
      actions,
      confidence: confidence ?? "LOW",
    },
  };
}
