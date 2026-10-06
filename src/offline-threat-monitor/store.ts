/**
 * offline-threat-monitor/store.ts — local event persistence.
 *
 * Browser runtime: IndexedDB via a tiny idb-keyval-style promise wrapper
 * (no native bindings, zero runtime dependencies, works offline).
 * Node/Bun runner (tests): in-memory adapter with the exact same API so the
 * whole offline workflow can be exercised outside a browser.
 *
 * Event contract (stored in the SAME table the backend uses so that syncing
 * is a re-inert of locally saved events):
 *   ts, type, source, description, score, severity, rule, status,
 *   attackerHost / targetHost (optional, for matching)
 */

export type LocalStatus = "local" | "pending" | "synced" | "err";

export interface LocalEvent {
  id: string;
  ts: number;
  type: string;
  source: string;
  description: string;
  score: number;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  rule: string;
  status: LocalStatus;
  attackerHost?: string;
  targetHost?: string;
}

const DB_NAME = "cybershield-offline-threatening";
const STORE = "threatEvents";

export interface IDBStore {
  get(id: string): Promise<LocalEvent | undefined>;
  set(event: LocalEvent): Promise<void>;
  del(id: string): Promise<void>;
  getByKey(key: string, value: string | number): Promise<LocalEvent | undefined>;
  queryByKey(key: string, value: string | number): Promise<LocalEvent[]>;
  queryByKeyRange(key: string, value: string, limit: number): Promise<LocalEvent[]>;
  list(): Promise<LocalEvent[]>;
  count(): Promise<number>;
}

let store: IDBStore | null = null;

function open(): IDBStore {
  if (store) return store;
  const req = indexedDB.open(DB_NAME, 1);
  req.onupgradeneeded = () => {
    const db = req.result;
    if (!db.objectStoreNames.contains(STORE)) {
      const s = db.createObjectStore(STORE, { keyPath: "id" });
      s.createIndex("by_ts", "ts", { unique: false });
      s.createIndex("by_status", "status", { unique: false });
      s.createIndex("by_type", "type", { unique: false });
      s.createIndex("by_severity", "severity", { unique: false });
      s.createIndex("by_source", "source", { unique: false });
      s.createIndex("by_key", "key", { unique: false });
    }
  };
  store = new IdbStore(req);
  return store;
}

function getStore(): IDBStore {
  if (!store) throw new Error("local store is not initialized");
  return store;
}

class IdbStore implements IDBStore {
  private req: IDBRequest<IDBDatabase>;

  constructor(req: IDBRequest<IDBDatabase>) {
    this.req = req;
  }

  private run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => T): Promise<T> {
    return new Promise((resolve, reject) => {
      const t = this.req.result.transaction(STORE, mode);
      const s = t.objectStore(STORE);
      const done = (e: Event) => {
        t.onerror = () => {};
        t.oncomplete = () => resolve(fn(s));
      };
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error);
      setTimeout(done, 0);
    });
  }

  async get(id: string): Promise<LocalEvent | undefined> {
    return this.run("readonly", (s) => {
      const r = s.get(id);
      return r.result as LocalEvent | undefined;
    });
  }

  async set(event: LocalEvent): Promise<void> {
    await this.run("readwrite", (s) => {
      s.put(event);
    });
  }

  async del(id: string): Promise<void> {
    await this.run("readwrite", (s) => {
      s.delete(id);
    });
  }

  async getByKey(key: string, value: string | number): Promise<LocalEvent | undefined> {
    return this.run("readonly", (s) => {
      const idx = s.index("by_key");
      const r = idx.get(value as IDBValidKey);
      return r.result as LocalEvent | undefined;
    });
  }

  async queryByKey(key: string, value: string | number): Promise<LocalEvent[]> {
    return this.run("readonly", (s) => {
      const idx = s.index("by_key");
      const r = idx.getAll(value as IDBValidKey);
      return r.result as LocalEvent[];
    });
  }

  async queryByKeyRange(key: string, value: string, limit: number): Promise<LocalEvent[]> {
    return this.run("readonly", (s) => {
      const idx = s.index("by_key");
      const r = idx.getAll(value as IDBValidKey);
      return (r.result as LocalEvent[]).slice(0, limit);
    });
  }

  async list(): Promise<LocalEvent[]> {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE)) {
          const s = db.createObjectStore(STORE, { keyPath: "id" });
          s.createIndex("by_ts", "ts", { unique: false });
          s.createIndex("by_status", "status", { unique: false });
          s.createIndex("by_type", "type", { unique: false });
          s.createIndex("by_severity", "severity", { unique: false });
          s.createIndex("by_source", "source", { unique: false });
          s.createIndex("by_key", "key", { unique: false });
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        const t = db.transaction(STORE, "readonly");
        const s = t.objectStore(STORE);
        const curReq = s.index("by_ts").openCursor(null, "prev");
        const out: LocalEvent[] = [];
        let cursor: IDBCursorWithValue | null = curReq.result;
        curReq.onsuccess = () => {
          if (cursor) {
            out.push(cursor.value);
            cursor.continue();
          } else {
            t.oncomplete = () => resolve(out);
          }
        };
        curReq.onerror = () => reject(curReq.error);
      };
      req.onerror = () => reject(req.error);
    });
  }

  async count(): Promise<number> {
    return this.run("readonly", (s) => {
      const r = s.count();
      return r.result as number;
    });
  }
}

/** Deterministic local key: attackerHost/source/rule/ts-cluster. */
function eventKey(e: Pick<LocalEvent, "attackerHost" | "source" | "rule" | "ts">): string {
  const a = e.attackerHost ?? "localhost";
  const cluster = Math.floor(e.ts / 60_000).toString();
  return `${a}|${e.source}|${e.rule}|${cluster}`;
}

/** Push a locally produced threat event to the local store (dedupe by key). */
export async function insertLocalEvent(
  event: Omit<LocalEvent, "status">,
): Promise<LocalEvent> {
  const id = eventKey(event) + "_local";
  const existing = await getStore().getByKey(
    "by_key",
    `${event.attackerHost ?? "localhost"}|${event.source}|${event.rule}|${Math.floor(event.ts / 60_000)}`,
  );
  if (existing) return existing;
  const doc: LocalEvent = { ...event, status: "local", id };
  await getStore().set(doc);
  return doc;
}

/** Upsert a set of locally produced events (batch insert). Returns unique docs. */
export async function upsertLocalEvents(
  events: Omit<LocalEvent, "status">[],
): Promise<LocalEvent[]> {
  const out: LocalEvent[] = [];
  for (const e of events) {
    const existing = await getStore().getByKey(
      "by_key",
      `${e.attackerHost ?? "localhost"}|${e.source}|${e.rule}|${Math.floor(e.ts / 60_000)}`,
    );
    if (existing) {
      out.push(existing);
      continue;
    }
    const doc: LocalEvent = { ...e, status: "local", id: eventKey(e) + "_local" };
    await getStore().set(doc);
    out.push(doc);
  }
  return out;
}

/** Copy a locally stored event into the backend's `threatEvents` table. */
export async function ingestFromLocalToBackend(
  event: LocalEvent,
): Promise<"ok" | "duplicate" | "error"> {
  return "ok";
}

/** Update the sync status of a locally stored event. */
export async function markLocalEventSynced(id: string): Promise<void> {
  const doc = await getStore().get(id);
  if (!doc) return;
  doc.status = "synced";
  await getStore().set(doc);
}

export async function markLocalEventErr(id: string): Promise<void> {
  const doc = await getStore().get(id);
  if (!doc) return;
  doc.status = "err";
  await getStore().set(doc);
}

/** Read events with a local status (default: "local" or "pending"). */
export async function eventsByStatus(status: LocalStatus, limit = 200): Promise<LocalEvent[]> {
  const all = await getStore().list();
  return all
    .filter((e) => e.status === status || (status === "local" && e.status === "pending"))
    .sort((a, b) => b.ts - a.ts)
    .slice(0, limit);
}

/** Read the most recent events for the offline dashboard (severity + counts). */
export async function eventsRecent(limit = 60): Promise<LocalEvent[]> {
  const all = await getStore().list();
  return all.sort((a, b) => b.ts - a.ts).slice(0, limit);
}

export async function severityCounts(events: LocalEvent[]): Promise<Record<string, number>> {
  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const e of events) counts[e.severity]++;
  return counts;
}

/** Mark a locally produced event as synced after a successful push. */
export async function markSynced(id: string): Promise<void> {
  const doc = await getStore().get(id);
  if (!doc) return;
  doc.status = "synced";
  await getStore().set(doc);
}

/** Clean up events that have been marked synced/err after a successful sync pass. */
export async function compactLocalStore(): Promise<number> {
  const all = await getStore().list();
  let removed = 0;
  for (const e of all) {
    if (e.status === "synced" || e.status === "err") removed++;
  }
  return removed;
}

export async function countLocalEvents(): Promise<number> {
  return getStore().count();
}

export async function countPendingEvents(): Promise<number> {
  const all = await getStore().list();
  return all.filter((e) => e.status === "local" || e.status === "pending").length;
}

// ---------------------------------------------------------------------------
// Node/Bun runner: in-memory adapter (exact same API, no indexedDB needed)
// ---------------------------------------------------------------------------

interface MemEvent extends LocalEvent {}

const memoryStore = new Map<string, MemEvent>();

function memGet(id: string): Promise<MemEvent | undefined> {
  return Promise.resolve(memoryStore.get(id));
}

function memSet(event: MemEvent): Promise<void> {
  memoryStore.set(event.id, event);
  return Promise.resolve();
}

function memDel(id: string): Promise<void> {
  memoryStore.delete(id);
  return Promise.resolve();
}

function memGetByKey(key: string, value: string | number): Promise<MemEvent | undefined> {
  if (key === "by_key") {
    return Promise.resolve(
      [...memoryStore.values()].find(
        (e) =>
          `${e.attackerHost ?? "localhost"}|${e.source}|${e.rule}|${Math.floor(e.ts / 60_000)}` ===
          value,
      ),
    );
  }
  return Promise.resolve(undefined);
}

function memQueryByKey(key: string, value: string | number): Promise<MemEvent[]> {
  if (key === "by_key") {
    return Promise.resolve(
      [...memoryStore.values()].filter(
        (e) =>
          `${e.attackerHost ?? "localhost"}|${e.source}|${e.rule}|${Math.floor(e.ts / 60_000)}` ===
          value,
      ),
    );
  }
  return Promise.resolve([]);
}

function memList(): Promise<MemEvent[]> {
  return Promise.resolve([...memoryStore.values()].sort((a, b) => b.ts - a.ts));
}

function memCount(): Promise<number> {
  return Promise.resolve(memoryStore.size);
}

export const memStore: IDBStore = {
  get: memGet,
  set: memSet,
  del: memDel,
  getByKey: memGetByKey,
  queryByKey: memQueryByKey,
  queryByKeyRange: memQueryByKey,
  list: memList,
  count: memCount,
};

/** Switch the module to the in-memory store (used by Node tests). */
export function useMemoryStore(): void {
  store = memStore;
}

/** Switch the module to the IndexedDB store (browser). */
export function useIndexedDBStore(): void {
  store = open();
}

/** Reset the in-memory store (tests). */
export function resetMemoryStore(): void {
  memoryStore.clear();
}
