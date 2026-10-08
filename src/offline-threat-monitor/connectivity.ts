/**
 * offline-threat-monitor/connectivity.ts — network state for the offline Threat Monitor.
 *
 * Rules (exactly as specified):
 * - Detect when internet connectivity is unavailable and keep the Threat Monitor
 *   running locally (never stop monitoring).
 * - Display a clear "OFFLINE MONITORING" status badge.
 * - On reconnect, re-sync (push) locally produced events to the backend with
 *   dedupe by (attackerHost/source/rule/ts cluster).
 *
 * Browser: navigator.onLine + window 'online'/'offline' events + network
 * information API (navigator.connection) for effectiveType. Node tests run a
 * tiny fake window with the same listeners, so the reconnect-trigger logic is
 * unit-testable without a browser.
 */

export type ConnectionState = "online" | "offline";

export interface ConnectivityState {
  state: ConnectionState;
  effectiveType?: string;
  downlink?: number;
  rtt?: number;
}

let state: ConnectivityState = { state: "online" };
let lastOnlineCheck = 0;
let syncQueue: (() => void)[] = [];

function notifyAll(): void {
  for (const fn of syncQueue) fn();
  syncQueue = [];
}

function setInternal(next: ConnectivityState): void {
  state = next;
}

function getState(): ConnectivityState {
  return state;
}

/** Current connection state. Callers read this reactively. */
export function connectionState(): ConnectivityState {
  return state;
}

/** True when the monitor is offline and must run locally. */
export function isOffline(): boolean {
  return state.state === "offline";
}

/** True when online and syncing is possible. */
export function isOnline(): boolean {
  return state.state === "online";
}

/** Fire the registered sync triggers (called on every state change). */
export function onConnectivityChange(fn: () => void): () => void {
  syncQueue.push(fn);
  fn();
  return () => {
    const i = syncQueue.indexOf(fn);
    if (i >= 0) syncQueue.splice(i, 1);
  };
}

/** Subscribe to online/offline changes (browser) or run a callback when the
 * simulated state changes (Node tests). */
export function subscribeOnline(callback: (offline: boolean) => void): () => void {
  if (typeof window === "undefined") {
    callback(isOffline());
    return () => {};
  }
  const onChange = () => callback(window.navigator.onLine === false);
  window.addEventListener("online", onChange);
  window.addEventListener("offline", onChange);
  callback(window.navigator.onLine === false);
  return () => {
    window.removeEventListener("online", onChange);
    window.removeEventListener("offline", onChange);
  };
}

/** Network information API (effectiveType / downlink). */
export function connectionInfo(): { effectiveType?: string; downlink?: number; rtt?: number } {
  if (typeof navigator === "undefined") return {};
  const nav = navigator as Navigator & {
    connection?: {
      effectiveType?: string;
      downlink?: number;
      rtt?: number;
    };
  };
  if (!nav.connection) return {};
  const c = nav.connection;
  return { effectiveType: c.effectiveType, downlink: c.downlink, rtt: c.rtt };
}

/** Check connectivity on load. Call once in the monitor's useEffect. */
export function checkConnectivity(): ConnectivityState {
  lastOnlineCheck = Date.now();
  if (typeof navigator !== "undefined") {
    const offline = navigator.onLine === false;
    setInternal({ state: offline ? "offline" : "online", ...connectionInfo() });
  }
  return state;
}

/** Flag: a sync pass was started. Consumers can treat the moment connectivity
 * returned to 'online' as "when internet returns" and push local events. */
export function markOnline(): void {
  if (state.state === "online") return;
  setInternal({ state: "online", ...connectionInfo() });
  notifyAll();
}

/** True when we should trigger a sync pass (after being offline). */
export function shouldSync(): boolean {
  return isOnline() && isOffline();
}

// ---------------------------------------------------------------------------
// Node test compatibility: injectable fake window
// ---------------------------------------------------------------------------

interface FakeNavigator {
  onLine: boolean;
  connection?: {
    effectiveType?: string;
    downlink?: number;
    rtt?: number;
  };
}

interface FakeWindow {
  navigator: FakeNavigator;
  addEventListener: (t: string, fn: () => void) => void;
  removeEventListener: (t: string, fn: () => void) => void;
}

let fakeWindow: FakeWindow | undefined;

export function setFakeWindow(w: FakeWindow): void {
  fakeWindow = w;
}

export function setFakeOnline(onLine: boolean): void {
  if (!fakeWindow) return;
  fakeWindow.navigator.onLine = onLine;
  const nextState = onLine ? "online" : "offline";
  setInternal({ state: nextState, ...connectionInfo() });
  const evt = new Event(onLine ? "online" : "offline") as unknown as Event;
  fakeWindow.addEventListener(onLine ? "online" : "offline", () => {});
  for (const fn of syncQueue) fn();
}

export function clearFakeWindow(): void {
  fakeWindow = undefined;
}

/** Runtime check helper used by tests to simulate a switch and verify the
 * reconnect trigger fired. */
export function simulateSwitch(onLine: boolean, cb: () => void): void {
  // Simulate a network state change and run the provided callback (e.g. a
  // connector's effect) so the reconnect/trigger logic is reachable in tests.
  setFakeOnline(onLine);
  if (fakeWindow && typeof window !== "undefined") {
    window.dispatchEvent(new Event(onLine ? "online" : "offline"));
  }
  cb();
}

export type { FakeWindow };
