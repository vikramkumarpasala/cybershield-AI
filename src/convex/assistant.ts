"use node";

/**
 * backend/ — AI Security Assistant (Convex node action).
 *
 * Calls the OpenAI Chat Completions API with `process.env.OPENAI_API_KEY`
 * (configured in the project's environment, never hardcoded). When the key is
 * missing or the API fails, it falls back to a built-in rule-based expert
 * advisor so the chat is always available. The response reports which source
 * produced the answer ("openai" | "local") so the UI can label it honestly.
 */

import { action } from "./_generated/server";
import { v } from "convex/values";

const MODEL = "gpt-4o-mini";
const MAX_HISTORY = 10;

const SYSTEM_PROMPT = `You are the CyberShield AI Security Assistant, an expert in phishing, scams, and everyday cyber safety.

Rules:
- Give concise, actionable guidance (max ~180 words) using short paragraphs or bullet lists.
- When the user pastes a URL or message, point out the specific red flags and give a clear verdict-style recommendation.
- Prioritize: verifying senders via official channels, safe next steps, and when to escalate.
- Never ask for or repeat passwords, OTP codes, card numbers, or other secrets.
- If something is safe, say so plainly — do not invent risk.

Answer in plain text (no markdown headers).`;

const chatMessage = v.object({
  role: v.union(v.literal("user"), v.literal("assistant")),
  content: v.string(),
});

export const ask = action({
  args: { messages: v.array(chatMessage) },
  handler: async (_ctx, args) => {
    const history = args.messages
      .filter((m) => m.content.trim().length > 0)
      .slice(-MAX_HISTORY);
    const last = history[history.length - 1];
    const question = last?.role === "user" ? last.content : history.map((m) => m.content).join("\n");

    const apiKey = process.env.OPENAI_API_KEY;
    if (apiKey) {
      try {
        const reply = await callOpenAI(apiKey, history);
        return { reply, source: "openai" as const };
      } catch (err) {
        console.warn("[assistant] OpenAI call failed, using built-in advisor:", err);
      }
    }

    return { reply: localAdvice(question), source: "local" as const };
  },
});

/* ------------------------------ OpenAI call -------------------------------- */

async function callOpenAI(
  apiKey: string,
  history: { role: "user" | "assistant"; content: string }[],
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 25_000);
  try {
    const res = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model: MODEL,
        messages: [{ role: "system", content: SYSTEM_PROMPT }, ...history],
        temperature: 0.4,
        max_tokens: 700,
      }),
      signal: controller.signal,
    });

    if (!res.ok) {
      const body = await res.text().catch(() => "");
      throw new Error(`OpenAI responded ${res.status}: ${body.slice(0, 200)}`);
    }

    const data = (await res.json()) as {
      choices?: { message?: { content?: string } }[];
    };
    const reply = data.choices?.[0]?.message?.content?.trim();
    if (!reply) throw new Error("OpenAI returned an empty completion");
    return reply;
  } finally {
    clearTimeout(timer);
  }
}

/* --------------------------- Built-in fallback ----------------------------- */

/**
 * Rule-based expert advisor used when OPENAI_API_KEY is absent or the API is
 * unreachable. Covers the most common security-assistant questions.
 */
function localAdvice(question: string): string {
  const q = question.toLowerCase();

  if (/\b(click(ed)?|pressed|opened|tapped)\b.*\b(link|attachment|url)\b|\balready (click|open)/.test(q)) {
    return [
      "Here's what to do right now if you clicked a suspicious link:",
      "1. Do NOT enter any credentials on the page that opened — close it.",
      "2. If you entered a password, change it immediately on the official site (type the address yourself, don't reuse the link).",
      "3. If you entered card details, call your bank and freeze/replace the card.",
      "4. Run a full antivirus/antimalware scan on your device.",
      "5. Enable or double-check two-factor authentication on the affected account.",
      "6. Watch for follow-up messages claiming to 'help you' — that's usually the same attacker.",
      "",
      "Quick action within minutes prevents nearly all damage from a click.",
    ].join("\n");
  }

  if (/\b(url|link|website|site)\b.*\b(safe|check|trust|verify|scam|fake|legit)/.test(q) || /\bhow.*check.*link/.test(q)) {
    return [
      "How to check whether a link is safe before clicking:",
      "• Hover (or long-press) to preview the real URL — read the domain right before the first single '/' and ignore everything after it.",
      "• Look for lookalike spellings: paypa1.com, amaz0n.com, micros0ft-support.com.",
      "• Be extra careful with http:// (no encryption), raw IP addresses, link shorteners, and free TLDs like .tk, .xyz, .top, .zip.",
      "• Legitimate banks and big brands virtually never ask you to 'verify your account' through a random link.",
      "• When in doubt, don't click — instead, go to the service by typing its official address yourself.",
      "",
      "You can also paste the URL into the CyberShield URL Scanner for a full heuristic breakdown.",
    ].join("\n");
  }

  if (/phish|scam email|suspicious (email|message|sms|text)|spot.*email/.test(q)) {
    return [
      "Classic signs of a phishing message:",
      "• Urgency and threats: 'your account will be suspended within 24 hours'.",
      "• Generic greetings like 'Dear Customer' instead of your name.",
      "• Requests for passwords, OTP codes, card numbers, or a 'verification fee'.",
      "• Mismatched or lookalike sender domains (support@paypa1-help.com).",
      "· Unexpected attachments, especially .exe, .zip, or .html files.",
      "• Too-good-to-be-true offers: refunds, prizes, inheritance, crypto returns.",
      "",
      "Golden rule: navigate to the service through its official site or app and check notifications there — never through the message.",
    ].join("\n");
  }

  if (/\bpassword(s)?\b/.test(q)) {
    return [
      "Password best practices:",
      "• Use a unique password for every important account — reuse is how one breach becomes ten.",
      "• Prefer long passphrases (4–5 random words) over short complex strings.",
      "• Use a reputable password manager; you only need to remember one strong master passphrase.",
      "• Never share codes or passwords with anyone — no legitimate support agent will ask.",
      "• Turn on two-factor authentication everywhere, preferring an authenticator app or hardware key over SMS.",
    ].join("\n");
  }

  if (/\b(2fa|mfa|two[- ]factor|authenticator)\b/.test(q)) {
    return [
      "Two-factor authentication (2FA) advice:",
      "• Enable it on email first — email resets almost everything else.",
      "• Best: hardware security key. Very good: authenticator app (TOTP). Better than nothing: SMS codes.",
      "• Save backup codes offline (printed or in a safe place), not in your inbox.",
      "• Never approve a push notification you didn't initiate — that's an 'MFA fatigue' attack; report it instead.",
    ].join("\n");
  }

  if (/\b(malware|virus|ransomware|infected|trojan)\b/.test(q)) {
    return [
      "If you suspect malware or ransomware:",
      "1. Disconnect the device from the network (pull the cable / turn off Wi-Fi).",
      "2. Do NOT pay a ransom — it funds crime and rarely restores data.",
      "3. Boot into safe mode and run a full scan with a reputable antivirus tool.",
      "4. Change critical passwords from a different, clean device.",
      "5. Restore encrypted files from offline backups if you have them.",
      "6. For business devices, escalate to your IT/security team immediately.",
    ].join("\n");
  }

  if (/\b(wi[- ?]fi|public network|hotel wifi|cafe)\b/.test(q)) {
    return [
      "Staying safe on public Wi-Fi:",
      "• Assume the network is monitored — avoid sign-ins to banking or work accounts.",
      "• Use a trusted VPN to encrypt your traffic on untrusted networks.",
      "• Verify the exact network name with staff; attackers run lookalike hotspots.",
      "• Turn off auto-connect and file sharing, and prefer your phone's mobile hotspot when possible.",
      "• Look for HTTPS/padlock in the browser — and never dismiss certificate warnings.",
    ].join("\n");
  }

  if (/\b(breach|leak|data exposure|pwned)\b/.test(q)) {
    return [
      "If your data appeared in a breach:",
      "1. Change the password on that service immediately, then anywhere you reused it.",
      "2. Enable 2FA on the affected account and your email.",
      "3. Check your bank/card statements for unfamiliar activity.",
      "4. Beware of targeted follow-up phishing that references the leaked data.",
      "5. You can check exposure at haveibeenpwned.com by entering your email.",
    ].join("\n");
  }

  return [
    "I'm the CyberShield Security Assistant (running on the built-in expert advisor right now).",
    "",
    "I can help with:",
    "• How to spot phishing emails, SMS, and scam messages.",
    "• Checking whether a link or website is safe — paste it in and ask.",
    "• What to do after clicking a suspicious link or entering credentials.",
    "• Passwords, two-factor authentication, malware, public Wi-Fi, and breach response.",
    "",
    "Ask me a specific question — or paste a suspicious message/URL and I'll walk through the red flags with you.",
  ].join("\n");
}
