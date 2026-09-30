/**
 * ml/ — Threat classification engine (v1 heuristic model).
 *
 * Pure, dependency-free module shared by backend and tests. v1 uses a
 * deterministic weighted heuristic so the pipeline is explainable; a trained
 * model can slot in behind the same classify() signature later without
 * touching the backend or frontend.
 */

/* ---------------------------------- types --------------------------------- */

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface RawEvent {
  ts: number;
  type: string;
  source: string;
  attackerHost: string;
  targetHost: string;
  rule: number;
}

export interface ClassifiedEvent extends RawEvent {
  severity: Severity;
  score: number; // 0–100 model confidence
}

/* ------------------------------- model config ------------------------------ */

// Base weight per attack vector — how damaging is this class of attack?
const TYPE_WEIGHTS: Record<string, number> = {
  SQL_INJECT: 34,
  MALWARE_C2: 32,
  DDOS_BURST: 30,
  BRUTE_FORCE: 26,
  CRED_STUFF: 24,
  DNS_TUNNEL: 22,
  XSS_ATTEMPT: 20,
  PATH_TRAVERSAL: 18,
  PORT_SCAN: 12,
  BOT_SWEEP: 8,
};

// Sensors closer to the crown jewels raise the stakes.
const SOURCE_SENSITIVITY: Record<string, number> = {
  "api-gateway": 12,
  "mail-relay": 8,
  "waf-nginx-a": 6,
  "waf-nginx-b": 6,
  "edge-gw-01": 4,
  "edge-gw-02": 4,
  "ids-sensor-3": 2,
  "ids-sensor-7": 2,
};

// Well-known malicious / Tor ranges score higher (documented demo values).
const HIGH_RISK_HOST_PREFIXES = ["185.220.", "45.155.", "91.240."];

const isIpv6 = (host: string) => host.includes(":");

/* ------------------------------- the model -------------------------------- */

/**
 * Score and classify a raw sensor event. Deterministic: same input,
 * same output, so the dashboard can explain why something is CRITICAL.
 */
export function classify(e: RawEvent): ClassifiedEvent {
  let score = TYPE_WEIGHTS[e.type] ?? 10;
  score += SOURCE_SENSITIVITY[e.source] ?? 0;

  if (HIGH_RISK_HOST_PREFIXES.some((p) => e.attackerHost.startsWith(p))) {
    score += 14;
  } else if (isIpv6(e.attackerHost)) {
    score += 6;
  }

  // High rule IDs correlate with known-bad signatures in the demo corpus.
  if (e.rule >= 700) score += 8;
  else if (e.rule >= 400) score += 4;

  score = Math.min(100, Math.max(0, score));

  const severity: Severity =
    score >= 62 ? "CRITICAL" : score >= 48 ? "HIGH" : score >= 30 ? "MEDIUM" : "LOW";

  return { ...e, score, severity };
}

/**
 * Aggregate severities over a window of classified events.
 */
export function severityCounts(events: ClassifiedEvent[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const e of events) counts[e.severity]++;
  return counts;
}
