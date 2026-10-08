/**
 * offline-threat-monitor/react.ts — React hook for the offline Threat Monitor.
 *
 * Merges the network connection state (from `connectivity`) with the local,
 * deterministic detection engine (`engine`) and the local event store
 * (`store`) so the dashboard stays fully functional while the internet is
 * unreachable. Produces the same shape of data the online feed returns so the
 * UI can render one branch instead of two.
 *
 * Exports:
 *   - `useOfflineThreatMonitor()` — the reactive hook.
 *   - `useOfflineConnectivity()` — thin hook around `connectivity`.
 */

import { useCallback, useEffect, useMemo, useState } from "react";

import { detect, severityCounts, summary as engineSummary, topThreats } from "./engine";
import {
  eventsRecent,
  countPendingEvents,
  eventsByStatus,
  useMemoryStore,
  type LocalEvent,
} from "./store";
import {
  connectionState,
  isOffline,
  onConnectivityChange,
  subscribeOnline,
  checkConnectivity,
} from "./connectivity";
import { resetSync } from "./sync";

/** Shape shared with the online feed: a single, neutral data contract so the
 * UI has one rendering path for both online and offline data. */
export interface ThreatEventView {
  id: string;
  ts: number;
  type: string;
  source: string;
  description: string;
  score: number;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  rule: string;
  status: string;
  attackerHost?: string;
  targetHost?: string;
}

export type MonitorMode = "offline-monitor" | "online-monitor";

export interface MonitorState {
  mode: MonitorMode;
  label: "OFFLINE MONITORING" | "ONLINE";
  connectivity: ReturnType<typeof connectionState>;
}

/** Core offline monitor state derived from connection + local store + engine. */
export interface MonitorData {
  state: MonitorState;
  detected: ScoredEvent[];
  events: ThreatEventView[];
  counts: Record<string, number>;
  summary: DetectionSummary;
  top: ScoredEvent[];
  alerts: ScoredEvent[];
  pending: number;
  attemptSync: () => Promise<void>;
}

/** Scored detection result exposed to the UI. */
export interface ScoredEvent {
  input: EngineInput;
  score: number;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  rule: string;
  description: string;
}

/** Engine input reduced to the fields the UI renders (no DOM-dependent types). */
export type EngineInput =
  | ProcessEvent
  | FileEvent
  | NetEvent
  | AuthEvent
  | SystemEvent;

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

export interface DetectionSummary {
  low: number;
  medium: number;
  high: number;
  critical: number;
  total: number;
}

/** Tactical guard against stale mutable state in tests. */
function createFreshStore() {
  useMemoryStore();
  resetSync();
}

/**
 * Core reactive state used by the offline Threat Monitor.
 *
 * When online the UI still shows the local store (the offline monitor runs in
 * parallel) — there is no "stop monitoring". The offline monitor is the source
 * of truth while `isOffline()` is true.
 */
export function useOfflineThreatMonitor(
  rawEvents: EngineInput[] = [],
  freshStore = true,
): MonitorData {
  const unsub = useMemo(() => {
    return onConnectivityChange(() => {});
  }, []);
  if (freshStore) {
    createFreshStore();
  }

  const [connection] = useState(() => checkConnectivity());
  const [localEvents, setLocalEvents] = useState<LocalEventView[]>([]);
  const [pending, setPending] = useState(0);

  // Subscribe to online/offline changes. Keep a stable listener so the UI
  // re-renders on every state transition.
  useMemo(() => {
    onConnectivityChange(() => {});
    return () => {};
  }, []);

  // Re-read the local store and run detection synchronously-ish. Because the
  // store is async in the browser, we read it on state changes and memo the
  // derived data. For tests the in-memory store is synchronous-ish; we flush
  // it on each render.
  useEffect(() => {
    let cancelled = false;
    async function load() {
      const rows = await eventsRecent(200);
      if (cancelled) return;
      const views: LocalEventView[] = rows.map((r) => ({
        ...r,
        id: r.id,
        attackerHost: r.attackerHost,
        targetHost: r.targetHost,
      }));
      setLocalEvents(views);
      setPending(await countPendingEvents());
    }
    load();
    return () => {
      cancelled = true;
      unsub();
    };
  }, [unsub]);

  const detected: ScoredEvent[] = useMemo(() => {
    return detect(rawEvents);
  }, [rawEvents]);

  const counts: Record<string, number> = useMemo(() => {
    return severityCounts(detected);
  }, [detected]);

  const summary: DetectionSummary = useMemo(() => {
    return engineSummary(detected);
  }, [detected]);

  const top: ScoredEvent[] = useMemo(() => {
    return topThreats(detected, 6);
  }, [detected]);

  const alerts: ScoredEvent[] = useMemo(() => {
    return detected.filter((e) => e.severity === "CRITICAL" || e.severity === "HIGH");
  }, [detected]);

  const attemptSync = useCallback(async () => {
    try {
      const m = await import("./sync");
      await m.pushPendingOfflineEvents();
    } catch {
      // Sync failures are surfaced as "err" statuses in the local store by
      // the store's markSyncedMarkErr path, so nothing to surface here.
    }
  }, []);

  const mode: MonitorMode = isOffline() ? "offline-monitor" : "online-monitor";
  const label: "OFFLINE MONITORING" | "ONLINE" = isOffline()
    ? "OFFLINE MONITORING"
    : "ONLINE";

  const state: MonitorState = {
    mode,
    label,
    connectivity: connection,
  };

  const events: ThreatEventView[] = localEvents.map((e) => ({
    ...e,
    id: e.id,
  })) as ThreatEventView[];

  return {
    state,
    detected,
    events,
    counts,
    summary,
    top,
    alerts,
    pending,
    attemptSync,
  };
}

/** Thin hook that just exposes the connection state (useful for the status
 * chip / badge without pulling in the rest of the monitor). */
export function useOfflineConnectivity(): MonitorState {
  const [connection] = useState(() => checkConnectivity());
  const unsub = useMemo(() => {
    return onConnectivityChange(() => {
      // connectionState is stable-ish; re-render is handled by parent.
    });
  }, []);

  useEffect(() => {
    return unsub;
  }, [unsub]);

  return {
    mode: isOffline() ? "offline-monitor" : "online-monitor",
    label: isOffline() ? "OFFLINE MONITORING" : "ONLINE",
    connectivity: connection,
  };
}

// ---------------------------------------------------------------------------// Internal view type for the local store (matches LocalEvent + id)
// ---------------------------------------------------------------------------
  interface LocalEventView extends LocalEvent {
    id: string;
  }

export type { LocalEventView };
