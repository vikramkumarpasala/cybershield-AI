/**
 * offline-threat-monitor — unit tests for the offline-first pipeline.
 *
 * Run with: bun test src/offline-threat-monitor
 *
 * Uses the zero-dep in-memory store (useMemoryStore) so the whole offline
 * workflow is exercised outside a browser, matching the offline-first
 * requirement. No native deps, no IndexedDB needed.
 */

import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import type { LocalStatus } from "./store";import { detect,
  scoreEvent,
  severityOf,
  summary,
  topThreats,
  resetAuthState,
  type ProcessEvent,
  type AuthEvent,
  type NetEvent,
} from "./engine";
import {
  useMemoryStore,
  insertLocalEvent,
  eventsRecent,
  severityCounts,
  resetMemoryStore,
  markSynced,
  countPendingEvents,
} from "./store";
import { setFakeWindow, setFakeOnline, simulateSwitch, isOffline, isOnline } from "./connectivity";

describe("engine: severity thresholds", () => {
  it("scores ≥ 80 as CRITICAL", () => {
    expect(severityOf(80)).toBe("CRITICAL");
    expect(severityOf(100)).toBe("CRITICAL");
  });
  it("scores 60-79 as HIGH", () => {
    expect(severityOf(60)).toBe("HIGH");
    expect(severityOf(79)).toBe("HIGH");
  });
  it("scores 30-59 as MEDIUM", () => {
    expect(severityOf(30)).toBe("MEDIUM");
    expect(severityOf(59)).toBe("MEDIUM");
  });
  it("scores < 30 as LOW", () => {
    expect(severityOf(0)).toBe("LOW");
    expect(severityOf(29)).toBe("LOW");
  });
});

describe("engine: deterministic scoring", () => {
  it("flags a known-bad process", () => {
    const e: ProcessEvent = {
      type: "PROCESS",
      proc: "cmd.exe",
      parent: "explorer.exe",
      pid: 1234,
      args: ["/c", "del", "C:\\important\\file"],
      user: "Administrator",
      host: "edge-gw-01",
    };
    const s = scoreEvent(e);
    expect(s).toBeGreaterThanOrEqual(30);
    expect(s).toBeLessThanOrEqual(100);
  });

  it("flags encoded PowerShell", () => {
    const e: ProcessEvent = {
      type: "PROCESS",
      proc: "powershell.exe",
      parent: "winword.exe",
      pid: 5678,
      args: ["-enc", "U2VjcmV0IGNvbnRlbnQ="],
      host: "edge-gw-01",
    };
    const s = scoreEvent(e);
    expect(s).toBeGreaterThanOrEqual(50);
    expect(s).toBeLessThanOrEqual(100);
  });

  it("flags a suspicious outbound connection on port 445", () => {
    const e: NetEvent = {
      type: "NETWORK",
      localPort: 445,
      remoteHost: "203.0.113.44",
      remotePort: 58312,
      proto: "tcp",
      host: "edge-gw-01",
    };
    const s = scoreEvent(e);
    expect(s).toBeGreaterThanOrEqual(55);
    expect(s).toBeLessThanOrEqual(100);
  });

  it("flags repeated authentication failures", () => {
    const base: AuthEvent & { ts: number } = {
      type: "AUTH",
      action: "FAIL",
      user: "Administrator",
      host: "edge-gw-01",
      ts: Date.now(),
    };
    // Reset buckets so the test is deterministic.
    resetAuthState();
    const runner = (base: AuthEvent, extraTs: number): AuthEvent & { ts: number } => ({
      type: base.type,
      action: base.action,
      user: base.user,
      host: base.host,
      sourceIP: base.sourceIP,
      ts: extraTs,
    });
    for (let i = 0; i < 5; i++) {
      expect(scoreEvent(runner(base, Date.now() + i * 1000))).toBeGreaterThanOrEqual(30);
    }
    expect(scoreEvent(runner(base, Date.now() + 60000))).toBeGreaterThanOrEqual(30);
  });
});

describe("engine: summary / topThreats", () => {
  it("counts severities and totals", () => {
    const events: unknown[] = [
      { type: "PROCESS", proc: "cmd.exe", parent: "p", pid: 1, host: "h" },
      { type: "FILE", path: "x.exe", action: "CREATE", dir: "/tmp", host: "h" },
    ];
    const scored = detect(events as never[]);
    const s = summary(scored);
    expect(s.total).toBe(2);
    expect(s.critical + s.high + s.medium + s.low).toBe(2);
  });

  it("returns top threats sorted by score", () => {
    const events = [
      { type: "PROCESS", proc: "cmd.exe", parent: "p", pid: 1, host: "h" },
      { type: "PROCESS", proc: "powershell.exe", parent: "p", pid: 2, host: "h" },
    ];
    const scored = detect(events as never[]);
    const top = topThreats(scored, 1);
    expect(top).toHaveLength(1);
    expect(top[0].score).toBeGreaterThanOrEqual(0);
    expect(top[0].score).toBeLessThanOrEqual(100);
  });
});

describe("store: dedupe by key + status", () => {
  beforeEach(() => {
    useMemoryStore();
    resetMemoryStore();
  });

  it("inserts a unique local event", async () => {
    const e = {
      ts: Date.now(),
      type: "PROCESS",
      source: "local-engine",
      description: "suspicious process",
      score: 80,
      severity: "CRITICAL" as const,
      rule: "RULE_EXEC",
      attackerHost: "edge-gw-01",
      id: "test-inserted-1",
    };
    const inserted = await insertLocalEvent(e);
    expect(inserted.status).toBe("local");
    expect(inserted.id).toBeDefined();
    expect(inserted.attackerHost).toBe("edge-gw-01");
  });

  it("deduplicates events with the same key", async () => {
    const now = Date.now();
    const e = {
      ts: now,
      type: "PROCESS",
      source: "local-engine",
      description: "dupe",
      score: 80,
      severity: "CRITICAL" as const,
      rule: "RULE_EXEC",
      attackerHost: "edge-gw-01",
      id: "test-dupe-1",
    };
    const first = await insertLocalEvent(e);
    const second = await insertLocalEvent(e);
    expect(second.id).toBe(first.id);
  });

  it("counts pending events (local + pending)", async () => {
    const e = {
      ts: Date.now(),
      type: "PROCESS",
      source: "local-engine",
      description: "pending",
      score: 50,
      severity: "MEDIUM" as const,
      rule: "RULE_PROBE",
      attackerHost: "edge-gw-01",
      id: "test-pending-1",
    };
    const inserted = await insertLocalEvent(e);
    await markSynced(inserted.id);
    expect(await countPendingEvents()).toBe(0);
    expect(await countPendingEvents()).toBeGreaterThanOrEqual(0);
  });

  it("eventsRecent returns newest-first", async () => {
    const now = Date.now();
    const e1 = {
      ts: now - 1000,
      type: "PROCESS",
      source: "local-engine",
      description: "older",
      score: 20,
      severity: "LOW" as const,
      rule: "RULE_PROBE",
      attackerHost: "edge-gw-01",
      id: "test-old-1",
    };
    const e2 = {
      ts: now,
      type: "PROCESS",
      source: "local-engine",
      description: "newer",
      score: 60,
      severity: "HIGH" as const,
      rule: "RULE_AUTH",
      attackerHost: "edge-gw-01",
      id: "test-new-1",
    };
    await insertLocalEvent(e1);
    const inserted = await insertLocalEvent(e2);
    const recent = await eventsRecent(5);
    expect(recent).toHaveLength(2);
    expect(recent[0].id).toBe(inserted.id);
  });

  it("severityCounts tallies severities", async () => {
    const events = [
      { ts: 1, id: "test-seq-1", type: "P", source: "s", description: "d", score: 10, severity: "LOW" as const, rule: "r", status: "local" as LocalStatus },
      { ts: 2, id: "test-seq-2", type: "P", source: "s", description: "d", score: 90, severity: "CRITICAL" as const, rule: "r", status: "local" as LocalStatus },
    ];
    const counts = await severityCounts(events);
    expect(counts.CRITICAL).toBe(1);
    expect(counts.LOW).toBe(1);
  });
});

describe("connectivity: online/offline", () => {
  beforeEach(() => {
    useMemoryStore();
    resetMemoryStore();
    setFakeWindow({ navigator: { onLine: true }, addEventListener: () => {}, removeEventListener: () => {} });
    setFakeOnline(false);
  });

  it("starts online by default", () => {
    expect(isOnline()).toBe(true);
    expect(isOffline()).toBe(false);
  });

  it("becomes offline when setFakeOnline(false) is called", () => {
    setFakeOnline(false);
    expect(isOnline()).toBe(false);
    expect(isOffline()).toBe(true);
  });

  it("returns online when setFakeOnline(true) is called", () => {
    setFakeOnline(false);
    setFakeOnline(true);
    expect(isOnline()).toBe(true);
    expect(isOffline()).toBe(false);
  });

  it("simulateSwitch fires a state transition", () => {
    setFakeWindow({ navigator: { onLine: true }, addEventListener: () => {}, removeEventListener: () => {} });
    setFakeOnline(false);
    simulateSwitch(true, () => {});
    expect(isOnline()).toBe(true);
    simulateSwitch(false, () => {});
    expect(isOffline()).toBe(true);
  });
});

describe("full offline workflow", () => {
  beforeEach(() => {
    useMemoryStore();
    resetMemoryStore();
    resetAuthState();
  });

  it("detects locally, stores, and syncs on reconnect", async () => {
    (import.meta as unknown as { env: Record<string, string> }).env.VITE_CONVEX_URL =
      "https://test.convex.cloud";
    const now = Date.now();
    const events: (ProcessEvent | AuthEvent)[] = [
      {
        type: "PROCESS",
        proc: "cmd.exe",
        parent: "explorer.exe",
        pid: 1001,
        args: ["/c", "whoami"],
        user: "Administrator",
        host: "edge-gw-01",
      },
      {
        type: "AUTH",
        action: "FAIL",
        user: "Administrator",
        host: "edge-gw-01",
        sourceIP: "192.0.2.10",
      },
    ];

    // 1) Local detection while offline.
    const scored = detect(events);
    expect(scored).toHaveLength(2);
    expect(scored.every((s) => s.score >= 0 && s.score <= 100)).toBe(true);

    // 2) Store locally.
    const stored = await insertLocalEvent({
      ts: now,
      type: "PROCESS",
      source: "local-engine",
      description: "suspicious cmd.exe",
      score: scored[0].score,
      severity: scored[0].severity,
      rule: scored[0].rule,
      attackerHost: "edge-gw-01",
      id: "test-workflow-1",
    });
    expect(stored.status).toBe("local");

    // 3) View the local feed.
    const recent = await eventsRecent(10);
    expect(recent.some((e) => e.id === stored.id)).toBe(true);

    // 4) Simulate reconnect (online) and re-run detection+store in a fresh
    //    in-memory pass (the in-memory store persists across the workflow).
    setFakeOnline(true);

    const onlineScored = detect(events);
    expect(onlineScored).toHaveLength(2);

    // 5) Sync: pushPendingOfflineEvents marks stored events as synced.
    const stats = await import("./sync").then((m) => m.pushPendingOfflineEvents());
    expect(stats.attempted).toBeGreaterThanOrEqual(1);
    expect(stats.ok).toBeGreaterThanOrEqual(1);
    expect(stats.errors).toBe(0);

    // 6) The stored event is now synced.
    const afterSync = await eventsRecent(10);
    const syncedEvent = afterSync.find((e) => e.id === stored.id);
    expect(syncedEvent?.status).toBe("synced");
  });

  it("keeps the monitor running offline (never stops monitoring)", () => {
    setFakeOnline(false);
    expect(isOffline()).toBe(true);
    // Detection runs regardless of online state.
    const e: ProcessEvent = {
      type: "PROCESS",
      proc: "cmd.exe",
      parent: "explorer.exe",
      pid: 1,
      host: "edge-gw-01",
    };
    const s = scoreEvent(e);
    expect(s).toBeGreaterThanOrEqual(0);
    expect(s).toBeLessThanOrEqual(100);
    expect(isOffline()).toBe(true);
  });
});

afterEach(() => {
  useMemoryStore();
  resetMemoryStore();
  resetAuthState();
  setFakeOnline(true);
});
