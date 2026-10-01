/**
 * education/ — Account security utilities + security education content.
 *
 * Pure, dependency-free. Powers the Security Center page:
 *  - estimatePasswordStrength(): charset-entropy estimation (zxcvbn-lite)
 *  - ACCOUNT_CHECKLIST: actionable account-hardening items
 *  - LESSONS: short security-education modules
 *  - QUIZ: knowledge check questions
 */

/* ---------------------------- password strength ----------------------------- */

export type StrengthLabel = "Very weak" | "Weak" | "Fair" | "Strong" | "Excellent";

export interface PasswordStrength {
  score: number; // 0–100
  label: StrengthLabel;
  entropyBits: number;
  crackTime: string;
  suggestions: string[];
}

const COMMON_PASSWORDS = new Set([
  "password", "123456", "12345678", "qwerty", "abc123", "password1", "iloveyou",
  "admin", "welcome", "monkey", "dragon", "letmein", "football", "sunshine",
  "princess", "superman", "trustno1", "master", "qwerty123", "password123",
]);

const KEYBOARD_SEQS = ["qwerty", "asdf", "zxcv", "1234", "abcd"];

function charsetSize(pw: string): number {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/\d/.test(pw)) size += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) size += 33;
  return Math.max(size, 1);
}

function humanTime(seconds: number): string {
  if (seconds < 1) return "instantly";
  const units: [number, string][] = [
    [60, "seconds"],
    [60, "minutes"],
    [24, "hours"],
    [365, "days"],
    [1000, "years"],
  ];
  let value = seconds;
  let name = "seconds";
  for (const [factor, label] of units) {
    name = label;
    if (value < factor) break;
    value /= factor;
    name = label;
  }
  // recompute properly
  value = seconds;
  name = "second";
  const ladder: [number, string][] = [
    [1, "second"],
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
    [2_592_000, "month"],
    [31_536_000, "year"],
  ];
  let best = ladder[0];
  for (const step of ladder) if (seconds >= step[0]) best = step;
  value = seconds / best[0];
  name = best[1];
  const plural = Math.round(value) === 1 ? "" : "s";
  if (name === "year" && value > 1000) {
    const exp = Math.floor(Math.log10(value));
    return `~10^${exp} years`;
  }
  return `~${Math.round(value).toLocaleString()} ${name}${plural}`;
}

/** Estimate password strength via charset entropy + heuristics (offline only — nothing is sent anywhere). */
export function estimatePasswordStrength(pw: string): PasswordStrength {
  const suggestions: string[] = [];
  if (!pw) {
    return { score: 0, label: "Very weak", entropyBits: 0, crackTime: "instantly", suggestions: [] };
  }

  const lower = pw.toLowerCase();
  const entropyBits = pw.length * Math.log2(charsetSize(pw));
  let score = Math.min(100, Math.round((entropyBits / 100) * 100));

  // common password → cap hard
  if (COMMON_PASSWORDS.has(lower)) {
    score = Math.min(score, 8);
    suggestions.push("This is one of the most commonly breached passwords — never use it.");
  }

  // keyboard sequences
  if (KEYBOARD_SEQS.some((seq) => lower.includes(seq))) {
    score = Math.min(score, 30);
    suggestions.push("Avoid keyboard patterns like “qwerty” or “1234”.");
  }

  // repeats
  if (/(.)\1{2,}/.test(pw)) {
    score = Math.min(score, 45);
    suggestions.push("Avoid repeated characters (aaa, 111).");
  }

  // looks like a single dictionary word + digits
  if (/^[a-z]+\d{1,4}[!?.]?$/i.test(pw)) {
    score = Math.min(score, 40);
    suggestions.push("Word-plus-number patterns are cracked quickly — use a longer passphrase.");
  }

  if (pw.length < 12) suggestions.push("Use at least 12–16 characters (a 4–5 word passphrase works great).");
  if (!/[A-Z]/.test(pw) && !/[0-9]/.test(pw) && !/[^a-zA-Z0-9]/.test(pw)) {
    suggestions.push("Mix character types: uppercase, digits, and symbols.");
  }
  if (/^(?:password|passwort|contrasena|motdepasse)/i.test(pw)) {
    score = Math.min(score, 10);
    suggestions.push("Never base your password on the word “password”.");
  }

  score = Math.max(0, Math.min(100, score));
  const label: StrengthLabel =
    score >= 85 ? "Excellent" : score >= 65 ? "Strong" : score >= 45 ? "Fair" : score >= 20 ? "Weak" : "Very weak";

  // offline attack at ~10^11 guesses/sec
  const guesses = Math.pow(2, entropyBits);
  const crackTime = humanTime(guesses / 1e11);

  return {
    score,
    label,
    entropyBits: Math.round(entropyBits),
    crackTime,
    suggestions: suggestions.slice(0, 4),
  };
}

/** Generate a memorable passphrase from word lists (client-side only). */
const WORDS = [
  "harbor", "cactus", "raven", "pixel", "meadow", "falcon", "cobalt", "ember",
  "willow", "quartz", "saffron", "nomad", "beacon", "summit", "orchid", "tundra",
  "zephyr", "marble", "cinder", "lotus", "onyx", "prism", "vertex", "lagoon",
];

export interface PassphraseOptions {
  numbers?: boolean;
  symbols?: boolean;
}

export function generatePassphrase(words = 4, opts: PassphraseOptions = {}): string {
  const { numbers = true, symbols = true } = opts;
  const pick = () => WORDS[Math.floor(Math.random() * WORDS.length)];
  const parts: string[] = [];
  for (let i = 0; i < words; i++) parts.push(pick());
  let out = parts.join("-");
  if (numbers) out += Math.floor(Math.random() * 90 + 10);
  if (symbols) out += "!@#$%&*?"[Math.floor(Math.random() * 8)];
  return out;
}

/* ---------------------------- account checklist ------------------------------ */

export interface ChecklistItem {
  id: string;
  title: string;
  detail: string;
  weight: number; // toward security score
  category: "credentials" | "mfa" | "hygiene" | "privacy";
}

export const ACCOUNT_CHECKLIST: ChecklistItem[] = [
  {
    id: "unique-passwords",
    title: "Unique password for every important account",
    detail: "Reuse is how one breach becomes ten. Use a password manager so you only memorize one passphrase.",
    weight: 20,
    category: "credentials",
  },
  {
    id: "mfa-email",
    title: "MFA enabled on your email account",
    detail: "Email is the master key — it can reset almost everything else. Protect it first.",
    weight: 20,
    category: "mfa",
  },
  {
    id: "mfa-app",
    title: "MFA via authenticator app or hardware key",
    detail: "App-based codes (TOTP) or security keys are far safer than SMS, which can be SIM-swapped.",
    weight: 15,
    category: "mfa",
  },
  {
    id: "backup-codes",
    title: "MFA backup codes saved offline",
    detail: "Print them or store them safely — not in your email inbox.",
    weight: 10,
    category: "mfa",
  },
  {
    id: "updates",
    title: "Device OS and browser set to auto-update",
    detail: "Most attacks exploit known, already-patched vulnerabilities.",
    weight: 10,
    category: "hygiene",
  },
  {
    id: "password-manager",
    title: "Using a reputable password manager",
    detail: "Generates and stores unique passwords so you don't have to remember them.",
    weight: 10,
    category: "credentials",
  },
  {
    id: "session-hygiene",
    title: "Review active sessions and sign out unused devices",
    detail: "Check account settings → security → active sessions periodically.",
    weight: 5,
    category: "hygiene",
  },
  {
    id: "recovery-info",
    title: "Recovery email/phone are current",
    detail: "Outdated recovery info can lock you out — or let an attacker in.",
    weight: 5,
    category: "hygiene",
  },
  {
    id: "permissions",
    title: "App permissions reviewed (location, contacts, mic)",
    detail: "Revoke anything an app doesn't genuinely need to function.",
    weight: 5,
    category: "privacy",
  },
];

/* ------------------------------- lessons ------------------------------------- */

export interface Lesson {
  id: string;
  title: string;
  minutes: number;
  points: string[];
}

export const LESSONS: Lesson[] = [
  {
    id: "phishing-101",
    title: "Phishing 101: read before you click",
    minutes: 3,
    points: [
      "Phishing is a message impersonating someone you trust to steal credentials or money.",
      "Check the sender's actual domain, not the display name — support@paypa1-help.com is not PayPal.",
      "Urgency (\"within 24 hours\"), threats, and generic greetings are classic pressure tactics.",
      "Golden rule: never use the links in the message — open the official site or app yourself and check notifications there.",
    ],
  },
  {
    id: "mfa",
    title: "Multi-factor authentication: your best $0 defense",
    minutes: 2,
    points: [
      "MFA blocks the vast majority of automated account-takeover attacks.",
      "Best → worst: hardware key > authenticator app (TOTP) > SMS codes.",
      "Save backup codes offline; never approve a push prompt you didn't initiate.",
      "Enable it first on email, then banking, then everything else.",
    ],
  },
  {
    id: "passwords",
    title: "Passphrases beat passwords",
    minutes: 2,
    points: [
      "Length beats complexity: \"harbor-cactus-raven-pixel42!\" outclasses \"P@ssw0rd1\".",
      "Use a unique password per account — a password manager makes this effortless.",
      "Never share codes or passwords; no legitimate support agent will ask.",
      "Change immediately if a service you use reports a breach.",
    ],
  },
  {
    id: "social-engineering",
    title: "Social engineering: the human exploit",
    minutes: 3,
    points: [
      "Attackers use urgency, authority (\"IT department\"), and secrecy (\"don't tell anyone\") to bypass technology.",
      "Emotional manipulation — fear, excitement, sympathy — is the tell, not the story.",
      "Verify identities through a known, official channel before acting.",
      "Unexpected payment requests (gift cards, crypto, wires) are almost always fraud.",
    ],
  },
  {
    id: "device-hygiene",
    title: "Device & session hygiene",
    minutes: 2,
    points: [
      "Keep OS and browser on auto-update — patches close the holes attackers use.",
      "Only install apps from official stores; review permission requests.",
      "Sign out of unused sessions and remove devices you no longer own.",
      "On public Wi-Fi, use a VPN and avoid sign-ins to sensitive accounts.",
    ],
  },
];

/* -------------------------------- quiz --------------------------------------- */

export interface QuizQuestion {
  id: string;
  question: string;
  options: string[];
  correct: number;
  explain: string;
}

export const QUIZ: QuizQuestion[] = [
  {
    id: "q1",
    question: "Which password is strongest?",
    options: [
      "P@ssw0rd1",
      "harbor-cactus-raven-pixel42!",
      "qwerty12345",
      "sunshine2024",
    ],
    correct: 1,
    explain: "Length beats complexity. A long random passphrase has far more entropy than a short jumbled word.",
  },
  {
    id: "q2",
    question: "An email says your account closes in 24h unless you click a link. First move?",
    options: [
      "Click the link quickly",
      "Reply asking if it's real",
      "Ignore links; open the official site/app yourself",
      "Forward it to friends to warn them",
    ],
    correct: 2,
    explain: "Urgency is the pressure tactic. Always verify through the official channel you navigate to yourself.",
  },
  {
    id: "q3",
    question: "Which MFA method is strongest?",
    options: ["SMS codes", "Email codes", "Authenticator app (TOTP)", "Hardware security key"],
    correct: 3,
    explain: "Hardware keys are phishing-resistant. TOTP apps are a strong everyday choice; SMS is the weakest (SIM-swap risk).",
  },
  {
    id: "q4",
    question: "A \"support agent\" calls asking for the 6-digit code just sent to you. You should…",
    options: [
      "Read it — they're support",
      "Read only 3 digits",
      "Never share it; hang up and contact support via official channels",
      "Ask them to email it instead",
    ],
    correct: 2,
    explain: "No legitimate agent will ever ask for your OTP. This is a live account-takeover attempt.",
  },
  {
    id: "q5",
    question: "You get an unexpected MFA push notification at 3am. You should…",
    options: [
      "Approve it so you can sleep",
      "Deny it and change your password — someone has your credentials",
      "Ignore all future prompts forever",
      "Turn off MFA",
    ],
    correct: 1,
    explain: "Unsolicited MFA prompts mean an attacker has your password (MFA-fatigue attack). Deny, change the password, report it.",
  },
];
