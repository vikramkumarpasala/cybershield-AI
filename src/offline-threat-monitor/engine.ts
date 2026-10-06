/**\n * offline-threat-monitor/engine.ts — local, deterministic detection engine.\n *
 * NO network calls. Pure heuristic + anomaly detection over locally observed
 * security/system events: suspicious processes, unusual process activity,
 * file changes in monitored locations, suspicious executable activity,
 * local network connection events, repeated authentication failures, and
 * unusual system activity.
 *
 * Scores 0-100 and classifies to:
 *   0-29  Low
 *   30-59 Medium
 *   60-79 High
 *   80-100 Critical
 *
 * This is a parallel engine to `src/lib/threat-engine/classifier.ts` (which
 * is the demo SOC telemetry feed). It consumes the event structures below
 * and produces LocalEvent records for the offline dashboard + local alert.
 */

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface ProcessEvent {
  type: "PROCESS";
  proc: string;
  parent: string;
  pid: number;
  args?: string[];
  user?: string;
  host: string;
}

export interface FileEvent {
  type: "FILE";
  path: string;
  action: "CREATE" | "MODIFY" | "DELETE" | "EXECUTE";
  dir: string;
  user?: string;
  host: string;
}

export interface NetEvent {
  type: "NETWORK";
  localPort: number;
  remoteHost: string;
  remotePort: number;
  proto: "tcp" | "udp";
  user?: string;
  host: string;
}

export interface AuthEvent {
  type: "AUTH";
  action: "LOGIN" | "LOGOUT" | "FAIL" | "LOCKOUT";
  user: string;
  host: string;
  sourceIP?: string;
  reason?: string;
}

export interface SystemEvent {
  type: "SYSTEM";
  activity: string;
  severityBase: number;
  user?: string;
  host: string;
}

export type LocalEventInput =
  | ProcessEvent
  | FileEvent
  | NetEvent
  | AuthEvent
  | SystemEvent;

export const THRESHOLD = {
  LOW: 30,
  MEDIUM: 60,
  HIGH: 80,
} as const;

export function severityOf(score: number): Severity {
  if (score >= THRESHOLD.HIGH) return "CRITICAL";
  if (score >= THRESHOLD.MEDIUM) return "HIGH";
  if (score >= THRESHOLD.LOW) return "MEDIUM";
  return "LOW";
}

export function levelLabel(score: number): string {
  return severityOf(score);
}

export function scoreLabel(score: number): string {
  if (score >= THRESHOLD.HIGH) return "Critical";
  if (score >= THRESHOLD.MEDIUM) return "High";
  if (score >= THRESHOLD.LOW) return "Medium";
  return "Low";
}

export const RULE_PROBE = "RULE_PROC_SUSPICIOUS";
const RULE_EXEC = "RULE_EXECUTABLE_ACTIVITY";
const RULE_FILE = "RULE_FILE_CHANGE";
const RULE_NET = "RULE_LOCAL_NETWORK";
const RULE_AUTH = "RULE_AUTH_FAILURE";
const RULE_SYS = "RULE_UNUSUAL_SYSTEM";

const KNOWN_BAD_PROCS = new Set([
  "cmd.exe", "powershell", "wmic", "cscript", "wscript",
  "bash -i", "sh -i", "nc", "ncat", "netcat", "socat",
  "msfvenom", "metasploit", "cobalt", "empire",
  "wine", "wine64", "procmon", "processhound",
]);

const MONITORED_DIRS = new Set([
  "C:\\Users", "C:\\Program Files", "C:\\Windows",
  "/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin",
]);

const MONITORED_PORT = 445;

interface AuthBucket {
  host: string;
  user: string;
  count: number;
  firstSeen: number;
}
const authBuckets = new Map<string, AuthBucket>();

export function scoreEvent(e: LocalEventInput): number {
  let score = 0;
  if (e.type === "PROCESS") {
    score += processScore(e as ProcessEvent);
  } else if (e.type === "FILE") {
    score += fileScore(e as FileEvent);
  } else if (e.type === "NETWORK") {
    score += netScore(e as NetEvent);
  } else if (e.type === "AUTH") {
    score += authScore(e as AuthEvent);
  } else if (e.type === "SYSTEM") {
    score += systemScore(e as SystemEvent);
  }
  return Math.min(100, Math.max(0, Math.round(score)));
}

function processScore(e: ProcessEvent): number {
  let s = 0;
  const proc = e.proc.toLowerCase();
  if (KNOWN_BAD_PROCS.has(proc)) {
    s += 80;
  } else if (proc === "wscript.exe" || proc === "cscript.exe") {
    s += 55;
  } else if (proc === "powershell.exe" && /-enc/i.test(String(e.args ?? ""))) {
    s += 50;
  } else if (proc === "cmd.exe" && /\/c\s+/i.test(String(e.args ?? ""))) {
    s += 35;
  }
  const parent = e.parent.toLowerCase();
  if (/office|winword|excel|powerpoint|outlook/.test(parent) && /\/(cmd|powershell|pwsh)/.test(proc)) {
    s += 30;
  }
  if (proc.endsWith(".exe") && e.user && !/^(system|local service|network service|local account)$/i.test(e.user)) {
    s += 20;
  }
  if (proc === "cmd.exe" || proc === "powershell.exe" || proc === "pwsh" || proc === "wsl.exe") {
    s += 15;
  }
  return Math.min(100, s);
}

function fileScore(e: FileEvent): number {
  let s = 0;
  const p = e.path.toLowerCase();
  if (e.action === "EXECUTE") {
    s += 70;
  } else if (e.action === "CREATE" && /\.(exe|msi|bat|cmd|js|ps1|vbs|jar|apk|iso|img|scr)$/i.test(p)) {
    s += 70;
  } else if (e.action === "CREATE" && /\.(scr|reg|cpl)$/i.test(p)) {
    s += 40;
  }
  if (MONITORED_DIRS.has(e.dir)) {
    if (/\/(usr|bin|sbin|windows|program files)/i.test(e.dir)) {
      s += 40;
    }
  }
  if (MONITORED_DIRS.has(e.dir) && (e.action === "MODIFY" || e.action === "DELETE")) {
    s += 25;
  }
  return Math.min(100, s);
}

function netScore(e: NetEvent): number {
  let s = 0;
  const h = e.remoteHost.toLowerCase();
  if (h === "203.0.113.44" || h === "198.51.100.99" || h === "192.0.2.17" || h === "185.220.101.5") {
    s += 60;
  }
  if (e.localPort === MONITORED_PORT && e.proto === "tcp") {
    s += 55;
  }
  if (e.user && !/^(SYSTEM)$/i.test(e.user)) {
    s += 10;
  }
  if (e.remotePort > 49152 && e.remotePort < 65535) {
    s += 15;
  }
  return Math.min(100, s);
}

function authScore(e: AuthEvent): number {
  let s = 0;
  if (e.action === "FAIL") {
    s += 30;
  } else if (e.action === "LOCKOUT") {
    s += 45;
  } else if (e.action === "LOGIN" && e.reason === "fail") {
    s += 20;
  }
  const key = e.host + "|" + e.user;
  const bucket = authBuckets.get(key) ?? {
    host: e.host,
    user: e.user,
    count: 0,
    firstSeen: Date.now(),
  };
  bucket.count++;
  authBuckets.set(key, bucket);
  if (bucket.count >= 5 && Date.now() - bucket.firstSeen < 600000) {
    s += Math.min(40, (bucket.count - 4) * 8);
  }
  if (e.sourceIP && /\.(onion|bit)$/i.test(e.sourceIP)) {
    s += 60;
  }
  if (e.user && /Administrator|admin|root/.test(e.user)) {
    s += 25;
  }
  return Math.min(100, s);
}

function systemScore(e: SystemEvent): number {
  let s = 0;
  if (e.severityBase > 0) s += e.severityBase;
  if (/rcp_start/i.test(e.activity)) {
    s += 80;
  }
  if (/su\s+root|setuid/i.test(e.activity)) {
    s += 60;
  }
  if (/cron|at\s+run/i.test(e.activity)) {
    s += 20;
  }
  if (e.user && /root|Administrator/i.test(e.user)) {
    s += 30;
  }
  return Math.min(100, s);
}

export interface ScoredEvent {
  input: LocalEventInput;
  score: number;
  severity: Severity;
  rule: string;
  description: string;
}

export interface DetectionSummary {
  low: number;
  medium: number;
  high: number;
  critical: number;
  total: number;
}

export function detect(events: LocalEventInput[]): ScoredEvent[] {
  const results: ScoredEvent[] = [];
  for (const e of events) {
    const score = scoreEvent(e);
    results.push({
      input: e,
      score,
      severity: severityOf(score),
      rule: ruleFor(e),
      description: describe(e, score),
    });
  }
  return results;
}

function ruleFor(e: LocalEventInput): string {
  if (e.type === "PROCESS") {
    const p = (e as ProcessEvent).proc.toLowerCase();
    if (KNOWN_BAD_PROCS.has(p)) return RULE_EXEC;
    if (p === "powershell.exe" && /-enc/i.test(String((e as ProcessEvent).args ?? ""))) return RULE_EXEC;
    if (p === "cmd.exe" && /\/c\s+/i.test(String((e as ProcessEvent).args ?? ""))) return RULE_EXEC;
    return RULE_PROBE;
  }
  if (e.type === "FILE") return RULE_FILE;
  if (e.type === "NETWORK") return RULE_NET;
  if (e.type === "AUTH") return RULE_AUTH;
  return RULE_SYS;
}

function describe(e: LocalEventInput, score: number): string {
  if (e.type === "PROCESS") {
    const p = e as ProcessEvent;
    if (KNOWN_BAD_PROCS.has(p.proc.toLowerCase())) return "Suspicious executable '" + p.proc + "' spawned with parent '" + p.parent + "' (pid " + p.pid + ").";
    if (p.proc === "powershell.exe" && /-enc/i.test(String(p.args ?? ""))) return "Encoded command in PowerShell '" + p.proc + "' (parent '" + p.parent + "').";
    if (p.proc === "cmd.exe" && /\/c\s+/i.test(String(p.args ?? ""))) return "Chained command in cmd.exe (parent '" + p.parent + "').";
    return "Suspicious process '" + p.proc + "' from parent '" + p.parent + "'.";
  }
  if (e.type === "FILE") {
    const f = e as FileEvent;
    if (f.action === "EXECUTE") return "File executed in monitored location '" + f.dir + "': " + f.path + ".";
    if (/\/(exe|msi|bat|cmd|js|ps1|vbs|jar|apk|img|scr)$/i.test(f.path)) return "Suspicious executable created in monitored location '" + f.dir + "': " + f.path + ".";
    if (f.action === "MODIFY" || f.action === "DELETE") return "File change in monitored location '" + f.dir + "': " + f.path + ".";
    return "File change in monitored location '" + f.dir + "': " + f.path + ".";
  }
  if (e.type === "NETWORK") {
    const n = e as NetEvent;
    if (n.localPort === MONITORED_PORT) return "Local network connection on port " + n.localPort + " to " + n.remoteHost + ":" + n.remotePort + " (lateral movement signal).";
    if (n.remotePort > 49152) return "Unusual outbound connection " + n.proto + " " + n.remoteHost + ":" + n.remotePort + " from " + n.host + ".";
    return "Local network connection " + n.proto + " " + n.remoteHost + ":" + n.remotePort + " from " + n.host + ".";
  }
  if (e.type === "AUTH") {
    const a = e as AuthEvent;
    if (a.action === "LOCKOUT") return "Authentication lockout for privileged user '" + a.user + "' on " + a.host + " (active brute-force signal).";
    if (a.action === "FAIL") return "Repeated authentication failures for '" + a.user + "' on " + a.host + " (brute-force signal).";
    return "Authentication event '" + a.action + "' for '" + a.user + "' on " + a.host + ".";
  }
  const sys = e as SystemEvent;
  if (/rcp_start/i.test(sys.activity)) return "Unusual system activity: root shell started on " + sys.host + ".";
  if (/su\s+root|setuid/i.test(sys.activity)) return "Unusual system activity: privilege escalation on " + sys.host + ".";
  return "Unusual system activity on " + sys.host + ": " + sys.activity + ".";
}

export function severityCounts(events: ScoredEvent[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const e of events) counts[e.severity]++;
  return counts;
}

export function summary(events: ScoredEvent[]): DetectionSummary {
  const counts = severityCounts(events);
  return {
    low: counts.LOW,
    medium: counts.MEDIUM,
    high: counts.HIGH,
    critical: counts.CRITICAL,
    total: events.length,
  };
}

export function topThreats(events: ScoredEvent[], n = 5): ScoredEvent[] {
  return [...events]
    .filter((e) => e.score >= THRESHOLD.LOW)
    .sort((a, b) => b.score - a.score)
    .slice(0, n);
}

export function resetAuthState(): void {
  authBuckets.clear();
}

export function getAuthState(): AuthBucket[] {
  return [...authBuckets.values()];
}
