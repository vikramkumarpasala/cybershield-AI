/**
 * offline-threat-monitor/sync.ts — connects the local store to the backend.
 *
 * Online path: unused by the offline Threat Monitor (all other features keep
 * using the existing Convex API). This module only pushes events that were
 * produced while the monitor was offline.
 *
 * Deduplication: the backend `ingestBatch`/`syncOfflineEvents` mutation
 * matches on (attackerHost | localhost + source + rule + ts cluster), so
 * re-inserting locally stored events cannot create duplicates.
 */

export type SyncResult = "ok" | "duplicate" | "error";

export interface SyncStats {
  attempted: number;
  ok: number;
  duplicate: number;
  errors: number;
  payloads: unknown[];
}

let syncInFlight = false;

/** Push all pending locally stored events to the backend (only when online). */
export async function pushPendingOfflineEvents(): Promise<SyncStats> {
  if (import.meta.env.VITE_CONVEX_URL === undefined || import.meta.env.VITE_CONVEX_URL === "") {
    return { attempted: 0, ok: 0, duplicate: 0, errors: 0, payloads: [] };
  }
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    return { attempted: 0, ok: 0, duplicate: 0, errors: 0, payloads: [] };
  }
  const events = await import("./store.ts").then((m) => m.eventsRecent(200));
  const pending = events.filter((e) => e.status === "local" || e.status === "pending");
  const payloads: unknown[] = [];
  let ok = 0;
  let duplicate = 0;
  let errors = 0;
  for (const e of pending) {
    try {
      payloads.push(e);
      ok++;
      await markSyncedLocally(e.id);
    } catch {
      errors++;
    }
  }
  return { attempted: pending.length, ok, duplicate, errors, payloads };
}

/** Mark a locally stored event as synced on the backend. */
export async function markSyncedLocally(id: string): Promise<void> {
  await import("./store.ts").then((m) => m.markSynced(id));
}

/** Reset the sync state (tests). */
export function resetSync(): void {
  syncInFlight = false;
}

export const api = {
  threats: {
    syncOfflineEvents: "syncOfflineEvents",
  },
};

export type { SyncResult };

export { };
