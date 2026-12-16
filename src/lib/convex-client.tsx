import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";
import {
  ConvexReactClient as RealConvexReactClient,
  useAction as realUseAction,
  useConvexAuth as realUseConvexAuth,
  useMutation as realUseMutation,
  useQuery as realUseQuery,
} from "convex/react";
import {
  ConvexAuthProvider as RealConvexAuthProvider,
  useAuthActions as realUseAuthActions,
} from "@convex-dev/auth/react";
import {
  getFunctionName,
  type FunctionArgs,
  type FunctionReference,
  type FunctionReturnType,
  type OptionalRestArgs,
} from "convex/server";
import type { Doc, Id } from "@/convex/_generated/dataModel";
import { extractUrls, hostOf, scanMessage, scanUrl, type RiskLevel, type ScanResult } from "@/lib/scanner/engine";
import { classify, severityCounts, type Severity } from "@/lib/threat-engine/classifier";

const CONVEX_URL = (import.meta.env.VITE_CONVEX_URL as string | undefined)?.trim() ?? "";
export const HAS_CONVEX = CONVEX_URL.length > 0;

/* -------------------------------------------------------------------------- */
/* Local in-memory + localStorage store for standalone / preview execution    */
/* -------------------------------------------------------------------------- */

const AUTH_KEY = "cybershield.local.auth.v1";
const SCANS_KEY = "cybershield.local.scans.v1";
const CHATS_KEY = "cybershield.local.chats.v1";

type Listener = () => void;
const listeners = new Set<Listener>();
let storeVersion = 0;

function notify() {
  storeVersion++;
  for (const l of listeners) l();
}

function makeId<T extends string>(prefix: string): Id<T> {
  return `${prefix}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}` as Id<T>;
}

function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* ignore quota/storage errors */
  }
}

/* ------------------------------- Auth store ------------------------------- */

function getStoredUser(): Doc<"users"> | null {
  return readJson<Doc<"users"> | null>(AUTH_KEY, null);
}

function setStoredUser(user: Doc<"users"> | null) {
  writeJson(AUTH_KEY, user);
  notify();
}

/* ------------------------------- Scan store ------------------------------- */

interface ScansState {
  initialized: boolean;
  items: Doc<"scans">[];
}

function defaultScans(userId: Id<"users">): Doc<"scans">[] {
  const now = Date.now();
  return [
    {
      _id: "scan_seed_1" as Id<"scans">,
      _creationTime: now - 1000 * 60 * 18,
      ts: now - 1000 * 60 * 18,
      type: "url",
      input: "http://paypal-verify.tk/login?id=8812",
      score: 92,
      level: "HIGH",
      indicators: [
        { label: "No HTTPS encryption", detail: "The connection is not encrypted.", weight: 25 },
        { label: "Suspicious TLD \".tk\"", detail: "Heavily abused for phishing campaigns.", weight: 20 },
        { label: "Brand impersonation (paypal)", detail: "\"paypal\" appears in the host, but domain is not paypal.com.", weight: 30 },
      ],
      userId,
    },
    {
      _id: "scan_seed_2" as Id<"scans">,
      _creationTime: now - 1000 * 60 * 75,
      ts: now - 1000 * 60 * 75,
      type: "message",
      input: "USPS: Your package is on hold. Pay $1.99 delivery fee at http://usps-track.buzz/pay",
      score: 78,
      level: "HIGH",
      indicators: [
        { label: "Urgency & delivery lure", detail: "Pressures immediate payment to release a package.", weight: 35 },
        { label: "Suspicious embedded URL", detail: "Uses unencrypted HTTP on a .buzz domain.", weight: 43 },
      ],
      userId,
    },
    {
      _id: "scan_seed_3" as Id<"scans">,
      _creationTime: now - 1000 * 60 * 190,
      ts: now - 1000 * 60 * 190,
      type: "url",
      input: "https://bit.ly/3xKq2Zm",
      score: 42,
      level: "MEDIUM",
      indicators: [
        { label: "URL shortener", detail: "Hides the true destination domain until clicked.", weight: 25 },
      ],
      userId,
    },
    {
      _id: "scan_seed_4" as Id<"scans">,
      _creationTime: now - 1000 * 60 * 320,
      ts: now - 1000 * 60 * 320,
      type: "url",
      input: "https://github.com/openai",
      score: 0,
      level: "SAFE",
      indicators: [],
      userId,
    },
  ];
}

function getScans(): Doc<"scans">[] {
  const user = getStoredUser();
  const state = readJson<ScansState>(SCANS_KEY, { initialized: false, items: [] });
  if (!state.initialized) {
    const uid = user?._id ?? ("local_guest" as Id<"users">);
    const seeded = defaultScans(uid);
    writeJson(SCANS_KEY, { initialized: true, items: seeded });
    return seeded;
  }
  return state.items;
}

function saveScans(items: Doc<"scans">[]) {
  writeJson(SCANS_KEY, { initialized: true, items });
  notify();
}

/* ------------------------------- Chat store ------------------------------- */

function getChats(): Doc<"chatSessions">[] {
  return readJson<Doc<"chatSessions">[]>(CHATS_KEY, []);
}

function saveChats(items: Doc<"chatSessions">[]) {
  writeJson(CHATS_KEY, items);
  notify();
}

/* ------------------------------ Threat store ------------------------------ */

const EVENT_TYPES = [
  "PORT_SCAN",
  "SQL_INJECT",
  "XSS_ATTEMPT",
  "BRUTE_FORCE",
  "DDOS_BURST",
  "MALWARE_C2",
  "CRED_STUFF",
  "DNS_TUNNEL",
  "PATH_TRAVERSAL",
  "BOT_SWEEP",
] as const;

const SOURCES = [
  "edge-gw-01",
  "edge-gw-02",
  "waf-nginx-a",
  "waf-nginx-b",
  "ids-sensor-3",
  "ids-sensor-7",
  "api-gateway",
  "mail-relay",
] as const;

const ATTACKER_HOSTS = [
  "203.0.113.44",
  "198.51.100.99",
  "192.0.2.17",
  "185.220.101.5",
  "45.155.205.211",
  "91.240.118.29",
  "146.70.123.6",
  "2a00:1730:fff1::3",
] as const;

const rand = (n: number) => Math.floor(Math.random() * n);
const pick = <T,>(arr: readonly T[]): T => arr[rand(arr.length)];

let localThreatEvents: Doc<"threatEvents">[] | null = null;

function makeSyntheticThreat(ts: number): Doc<"threatEvents"> {
  const classified = classify({
    ts,
    type: pick(EVENT_TYPES),
    source: pick(SOURCES),
    attackerHost: pick(ATTACKER_HOSTS),
    targetHost: `10.${rand(255)}.${rand(255)}.${rand(255)}`,
    rule: rand(900) + 100,
  });
  return {
    _id: makeId<"threatEvents">("threat"),
    _creationTime: ts,
    ...classified,
  };
}

function ensureThreats(): Doc<"threatEvents">[] {
  if (!localThreatEvents) {
    const now = Date.now();
    localThreatEvents = Array.from({ length: 18 }, (_, i) =>
      makeSyntheticThreat(now - i * 6500),
    );
  }
  return localThreatEvents;
}

/* --------------------------- Local Assistant Logic ------------------------ */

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

function scoreToRisk(score: number): "LOW" | "MEDIUM" | "HIGH" | "UNKNOWN" {
  if (score >= 65) return "HIGH";
  if (score >= 40) return "MEDIUM";
  if (score >= 18) return "LOW";
  return "UNKNOWN";
}

function runLocalAssistant(text: string) {
  const intent = detectIntent(text);
  const urls = extractUrls(text);
  const hasLongText = text.trim().length >= 40;

  let urlResult: ScanResult | null = null;
  for (const u of urls) {
    const r = scanUrl(u);
    if (!urlResult || r.score > urlResult.score) urlResult = r;
  }
  const msgResult = hasLongText ? scanMessage(text) : null;

  if (urlResult || msgResult) {
    const indicators: string[] = [];
    let best: ScanResult = urlResult ?? msgResult!;
    if (urlResult) {
      const host = hostOf(urls[0]) ?? "unknown host";
      if (urlResult.indicators.length === 0) {
        indicators.push(`Checked ${host}: no structural red flags found.`);
      } else {
        for (const ind of urlResult.indicators) indicators.push(`${ind.label} — ${ind.detail}`);
      }
    }
    if (msgResult) {
      for (const ind of msgResult.indicators) indicators.push(`${ind.label} — ${ind.detail}`);
      if (msgResult.score > best.score) best = msgResult;
    }

    const riskLevel = scoreToRisk(Math.max(urlResult?.score ?? 0, msgResult?.score ?? 0));
    const threatType =
      urls.length > 0 && (best.score < 40 || !msgResult)
        ? "Suspicious URL"
        : msgResult && msgResult.score >= 40
          ? "Phishing / Social Engineering"
          : "Suspicious content";

    const why =
      best.indicators.length > 0
        ? `These characteristics are commonly associated with phishing and scam attempts: ${best.indicators
            .slice(0, 3)
            .map((i) => i.label.toLowerCase())
            .join(", ")}.`
        : "No strong red flags found, but heuristics cannot see everything — verify through official channels.";

    const actions = best.recommendation
      .split(". ")
      .filter(Boolean)
      .slice(0, 4)
      .map((s) => (s.endsWith(".") ? s : `${s}.`));

    const confidence: "LOW" | "MEDIUM" | "HIGH" =
      best.indicators.length >= 3 ? "MEDIUM" : "LOW";

    const analysis = {
      riskLevel,
      threatType,
      why,
      indicators: indicators.slice(0, 5),
      actions:
        actions.length > 0
          ? actions
          : [
              "Verify through the organization's official website or app.",
              "Do not click links or share credentials.",
            ],
      confidence,
    };

    if (riskLevel === "HIGH" || riskLevel === "MEDIUM") {
      return {
        reply: [
          "I analyzed the content you shared using built-in heuristics.",
          "",
          `Risk level: ${riskLevel}`,
          `Threat type: ${threatType}`,
          `Why: ${why}`,
          "",
          "Recommended actions:",
          ...analysis.actions.map((a, i) => `${i + 1}. ${a}`),
          "",
          `Confidence: ${confidence}`,
          "Important: heuristic analysis is NOT proof that a threat exists — verify through official channels.",
        ].join("\n"),
        source: "local" as const,
        analysis,
      };
    }

    return {
      reply: [
        "I ran built-in heuristic checks on the content you shared.",
        "",
        `Risk level: ${riskLevel}`,
        `Why: ${why}`,
        "",
        "Safe reminder: when unsure, navigate to the official website directly instead of following links.",
      ].join("\n"),
      source: "local" as const,
      analysis,
    };
  }

  const clicked = /\b(click(ed)?|open(ed)?|tap(ped)?)\b.*\b(link|attachment)\b|\balready (click|open)/.test(
    text.toLowerCase(),
  );
  if (clicked) {
    return {
      reply: [
        "If you clicked a suspicious link:",
        "1. Don't enter any credentials — close the page.",
        "2. If you entered a password, change it now via the official site (type the address yourself).",
        "3. If you entered card details, contact your bank immediately.",
        "4. Run a device security scan and enable MFA on the affected account.",
      ].join("\n"),
      source: "local" as const,
      analysis: undefined,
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
      "When unsure, navigate to the service directly or paste the URL into the URL Scanner.",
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
    ].join("\n"),
    SOCIAL_ENGINEERING: [
      "Social engineering relies on pressure, not technology:",
      "- Urgency and threats (\"act now or lose access\").",
      "- Authority impersonation (\"CEO\", \"bank security team\", \"police\").",
      "- Emotional manipulation and requests for secrecy.",
      "",
      "Safe default: slow down, verify the person via a known official channel, and never share codes.",
    ].join("\n"),
    GENERAL: [
      "I'm CyberShield AI — I help with phishing, scams, suspicious links, account security, privacy, and social engineering.",
      "",
      "Paste a suspicious message or URL and I'll analyze it, or ask about staying safe online.",
    ].join("\n"),
  };

  return { reply: GENERIC[intent], source: "local" as const, analysis: undefined };
}

/* --------------------------- Query / Mutation / Action -------------------- */

function executeLocalQuery(name: string, args: Record<string, unknown>): unknown {
  const user = getStoredUser();

  switch (name) {
    case "users:currentUser":
      return user;

    case "scans:listMine": {
      const limit = typeof args.limit === "number" ? args.limit : 200;
      const all = getScans();
      if (!user) return [];
      return all
        .filter((s) => !s.userId || s.userId === user._id)
        .sort((a, b) => b.ts - a.ts)
        .slice(0, limit);
    }

    case "scans:recent": {
      const limit = typeof args.limit === "number" ? args.limit : 8;
      return [...getScans()].sort((a, b) => b.ts - a.ts).slice(0, limit);
    }

    case "scans:stats": {
      const all = getScans();
      const byLevel: Record<RiskLevel, number> = { HIGH: 0, MEDIUM: 0, LOW: 0, SAFE: 0 };
      let urlCount = 0;
      let messageCount = 0;
      let scoreSum = 0;

      const now = Date.now();
      const windowMs = 24 * 60 * 60 * 1000;
      const bucketCount = 12;
      const buckets = new Array<number>(bucketCount).fill(0);

      for (const s of all) {
        byLevel[s.level] = (byLevel[s.level] ?? 0) + 1;
        if (s.type === "url") urlCount++;
        else messageCount++;
        scoreSum += s.score;

        const age = now - s.ts;
        if (age >= 0 && age <= windowMs) {
          const slot = Math.floor(age / (windowMs / bucketCount));
          if (slot >= 0 && slot < bucketCount) buckets[bucketCount - 1 - slot]++;
        }
      }

      return {
        total: all.length,
        byLevel,
        byType: { url: urlCount, message: messageCount },
        avgScore: all.length > 0 ? Math.round(scoreSum / all.length) : 0,
        activity: buckets,
      };
    }

    case "chat:listMine": {
      if (!user) return [];
      return getChats()
        .filter((c) => !c.userId || c.userId === user._id)
        .sort((a, b) => b.ts - a.ts)
        .map((d) => ({
          _id: d._id,
          title: d.title,
          ts: d.ts,
          messageCount: d.messages.length,
        }));
    }

    case "chat:get": {
      const id = args.id as string | undefined;
      if (!id) return null;
      const doc = getChats().find((c) => c._id === id);
      if (!doc) return null;
      return { _id: doc._id, title: doc.title, messages: doc.messages };
    }

    case "threats:recent": {
      const limit = typeof args.limit === "number" ? args.limit : 60;
      return [...ensureThreats()].sort((a, b) => b.ts - a.ts).slice(0, limit);
    }

    case "threats:summary": {
      const windowMs = typeof args.windowMs === "number" ? args.windowMs : 3600_000;
      const now = Date.now();
      const since = now - windowMs;
      const events = ensureThreats().filter((e) => e.ts >= since);
      const bySeverity = severityCounts(events as never);
      const typeCounts = new Map<string, number>();
      for (const e of events) typeCounts.set(e.type, (typeCounts.get(e.type) ?? 0) + 1);
      const topTypes = [...typeCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
      const count = 12;
      const bucketMs = 10_000;
      const buckets = new Array<number>(count).fill(0);
      for (const e of events) {
        const age = now - e.ts;
        if (age >= 0 && age <= count * bucketMs) {
          const slot = Math.floor(age / bucketMs);
          if (slot >= 0 && slot < count) buckets[count - 1 - slot]++;
        }
      }
      return {
        total: events.length,
        bySeverity: bySeverity as Record<Severity, number>,
        topTypes,
        buckets,
      };
    }

    case "threats:countOfflinePending":
      return ensureThreats().length;

    default:
      return null;
  }
}

async function executeLocalMutation(name: string, args: Record<string, unknown>): Promise<unknown> {
  const user = getStoredUser();

  switch (name) {
    case "scans:record": {
      const now = Date.now();
      const id = makeId<"scans">("scan");
      const doc: Doc<"scans"> = {
        _id: id,
        _creationTime: now,
        ts: now,
        type: args.type as "url" | "message",
        input: String(args.input ?? "").slice(0, 4000),
        score: Number(args.score ?? 0),
        level: args.level as RiskLevel,
        indicators: (args.indicators as Doc<"scans">["indicators"]) ?? [],
        ...(args.attachment ? { attachment: String(args.attachment).slice(0, 200) } : {}),
        ...(user?._id ? { userId: user._id } : {}),
      };
      saveScans([doc, ...getScans()]);
      return id;
    }

    case "scans:clearMine": {
      if (!user) return;
      saveScans(getScans().filter((s) => s.userId && s.userId !== user._id));
      return;
    }

    case "scans:clearAll": {
      saveScans([]);
      return;
    }

    case "chat:createSession": {
      const now = Date.now();
      const id = makeId<"chatSessions">("chat");
      const messages = ((args.messages as Doc<"chatSessions">["messages"]) ?? []).slice(-100);
      const doc: Doc<"chatSessions"> = {
        _id: id,
        _creationTime: now,
        ...(user?._id ? { userId: user._id } : {}),
        title: String(args.title ?? "New conversation").slice(0, 80),
        ts: now,
        messages,
      };
      saveChats([doc, ...getChats()]);
      return id;
    }

    case "chat:saveMessages": {
      const id = args.id as string;
      const messages = ((args.messages as Doc<"chatSessions">["messages"]) ?? []).slice(-100);
      saveChats(
        getChats().map((c) => (c._id === id ? { ...c, messages, ts: Date.now() } : c)),
      );
      return;
    }

    case "chat:clearSession": {
      const id = args.id as string;
      saveChats(
        getChats().map((c) => (c._id === id ? { ...c, messages: [], ts: Date.now() } : c)),
      );
      return;
    }

    case "chat:deleteSession": {
      const id = args.id as string;
      saveChats(getChats().filter((c) => c._id !== id));
      return;
    }

    case "threats:purgeAll": {
      localThreatEvents = [];
      notify();
      return;
    }

    case "threats:removeOfflineEvent": {
      const id = args.id as string;
      localThreatEvents = ensureThreats().filter((e) => e._id !== id);
      notify();
      return;
    }

    default:
      return null;
  }
}

async function executeLocalAction(name: string, args: Record<string, unknown>): Promise<unknown> {
  switch (name) {
    case "assistant:ask": {
      const messages = (args.messages as { role: "user" | "assistant"; content: string }[]) ?? [];
      const last = [...messages].reverse().find((m) => m.content.trim().length > 0);
      await new Promise((r) => setTimeout(r, 250));
      return runLocalAssistant(last?.content ?? "");
    }

    case "imageScan:readPhoto": {
      await new Promise((r) => setTimeout(r, 250));
      return {
        source: "local" as const,
        extractedText: "",
        signals: [
          "AI vision OCR requires a GEMINI_API_KEY configured on a backend server. Paste the message text below to scan it normally.",
        ],
      };
    }

    case "threats:tick": {
      const now = Date.now();
      const count = 1 + rand(2);
      const next = [...ensureThreats()];
      for (let i = 0; i < count; i++) {
        next.unshift(makeSyntheticThreat(now - i * 900));
      }
      localThreatEvents = next.slice(0, 120);
      notify();
      return;
    }

    default:
      return null;
  }
}

/* --------------------------- Local React Context -------------------------- */

const LocalVersionContext = createContext<number>(0);

function LocalConvexProvider({ children }: { children: React.ReactNode }) {
  const [version, setVersion] = useState(storeVersion);
  useEffect(() => {
    const onChange = () => setVersion(storeVersion);
    listeners.add(onChange);
    return () => {
      listeners.delete(onChange);
    };
  }, []);

  return (
    <LocalVersionContext.Provider value={version}>
      {children}
    </LocalVersionContext.Provider>
  );
}

/* ----------------------------- Exported Surface --------------------------- */

export function createConvexClient(): RealConvexReactClient | null {
  if (!HAS_CONVEX) return null;
  return new RealConvexReactClient(CONVEX_URL);
}

export function ConvexAuthProvider({
  client,
  children,
}: {
  client: RealConvexReactClient | null;
  children: React.ReactNode;
}) {
  if (HAS_CONVEX && client) {
    return <RealConvexAuthProvider client={client}>{children}</RealConvexAuthProvider>;
  }
  return <LocalConvexProvider>{children}</LocalConvexProvider>;
}

function useLocalConvexAuth() {
  useContext(LocalVersionContext);
  const user = getStoredUser();
  return { isLoading: false, isAuthenticated: user !== null };
}

function useLocalAuthActions() {
  const signIn = useCallback(
    async (provider: string, params?: FormData | Record<string, unknown>) => {
      const now = Date.now();
      if (provider === "anonymous") {
        setStoredUser({
          _id: "local_guest" as Id<"users">,
          _creationTime: now,
          name: "Guest Operator",
          isAnonymous: true,
        });
        return { signingIn: true };
      }

      if (provider === "email-otp") {
        const readField = (key: string): string => {
          if (!params) return "";
          if (params instanceof FormData) {
            const v = params.get(key);
            return typeof v === "string" ? v.trim() : "";
          }
          const v = params[key];
          return typeof v === "string" ? v.trim() : "";
        };

        const email = readField("email");
        const code = readField("code");
        if (!code) {
          // Step 1: OTP code entry screen follows
          return { signingIn: false };
        }
        if (!email) {
          throw new Error("Email is required");
        }
        setStoredUser({
          _id: `local_${email.toLowerCase()}` as Id<"users">,
          _creationTime: now,
          name: email.split("@")[0] || "Operator",
          email,
          isAnonymous: false,
        });
        return { signingIn: true };
      }

      throw new Error(`Unsupported auth provider: ${provider}`);
    },
    [],
  );

  const signOut = useCallback(async () => {
    setStoredUser(null);
  }, []);

  return { signIn, signOut };
}

function useLocalQuery<Query extends FunctionReference<"query">>(
  query: Query,
  ...args: OptionalRestArgs<Query>
): FunctionReturnType<Query> | undefined {
  const version = useContext(LocalVersionContext);
  const arg = args[0];
  const fnName = getFunctionName(query);
  const serializedArgs = arg === "skip" ? "skip" : JSON.stringify(arg ?? {});

  return useMemo(() => {
    if (arg === "skip" || serializedArgs === "skip") return undefined;
    const parsed = JSON.parse(serializedArgs) as Record<string, unknown>;
    return executeLocalQuery(fnName, parsed) as FunctionReturnType<Query>;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [version, fnName, serializedArgs]);
}

function useLocalMutation<Mutation extends FunctionReference<"mutation">>(
  mutation: Mutation,
): (
  ...args: OptionalRestArgs<Mutation>
) => Promise<FunctionReturnType<Mutation>> {
  const fnName = getFunctionName(mutation);
  return useCallback(
    async (...args: OptionalRestArgs<Mutation>) => {
      const payload = (args[0] ?? {}) as FunctionArgs<Mutation> & Record<string, unknown>;
      return (await executeLocalMutation(fnName, payload)) as FunctionReturnType<Mutation>;
    },
    [fnName],
  );
}

function useLocalAction<Action extends FunctionReference<"action">>(
  action: Action,
): (
  ...args: OptionalRestArgs<Action>
) => Promise<FunctionReturnType<Action>> {
  const fnName = getFunctionName(action);
  return useCallback(
    async (...args: OptionalRestArgs<Action>) => {
      const payload = (args[0] ?? {}) as FunctionArgs<Action> & Record<string, unknown>;
      return (await executeLocalAction(fnName, payload)) as FunctionReturnType<Action>;
    },
    [fnName],
  );
}

export const useConvexAuth = HAS_CONVEX ? realUseConvexAuth : useLocalConvexAuth;
export const useAuthActions = HAS_CONVEX ? realUseAuthActions : useLocalAuthActions;
export const useQuery: typeof realUseQuery = HAS_CONVEX
  ? realUseQuery
  : (useLocalQuery as unknown as typeof realUseQuery);
export const useMutation: typeof realUseMutation = HAS_CONVEX
  ? realUseMutation
  : (useLocalMutation as unknown as typeof realUseMutation);
export const useAction: typeof realUseAction = HAS_CONVEX
  ? realUseAction
  : (useLocalAction as unknown as typeof realUseAction);
