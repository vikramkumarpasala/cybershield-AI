/**
 * backend/ — Threat ingestion + query API (Convex).
 *
 * Ingestion happens through the ml-layer classifier so every stored event is
 * model-scored. The `ingestTick` internal mutation is invoked by an
 * authenticated `tick` action so the demo feed keeps streaming without any
 * external sensor infrastructure.
 */

import { v } from "convex/values";
import { action, internalMutation, mutation, query } from "./_generated/server";
import { internal } from "./_generated/api";
import { classify, severityCounts } from "../lib/threat-engine/classifier";
import type { Severity } from "../lib/threat-engine/classifier";

/* ------------------------------ demo corpus -------------------------------- */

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
];

const ATTACKER_HOSTS = [
  "203.0.113.44",
  "198.51.100.99",
  "192.0.2.17",
  "185.220.101.5",
  "45.155.205.211",
  "91.240.118.29",
  "146.70.123.6",
  "2a00:1730:fff1::3",
];

const rand = (n: number) => Math.floor(Math.random() * n);
const pick = <T,>(arr: readonly T[]): T => arr[rand(arr.length)];

function syntheticRawEvent(now: number) {
  const type = pick(EVENT_TYPES);
  const source = pick(SOURCES);
  const attackerHost = pick(ATTACKER_HOSTS);
  return {
    ts: now,
    type,
    source,
    attackerHost,
    targetHost: `10.${rand(255)}.${rand(255)}.${rand(255)}`,
    rule: rand(900) + 100,
  };
}

/* ------------------------------ retention ---------------------------------- */

const RETENTION_MS = 24 * 60 * 60 * 1000; // keep 24h of telemetry

/** Purge events older than the retention window. */
function purgeExpired(ctx: { db: any }, now: number) {
  // by_ts index supports ordered scans; delete stale docs best-effort.
  return ctx.db
    .query("threatEvents")
    .withIndex("by_ts", (q: any) => q.lt("ts", now - RETENTION_MS))
    .collect()
    .then((stale: any[]) => Promise.all(stale.map((s: any) => ctx.db.delete(s._id))));
}

/* ------------------------------ internal tick ------------------------------ */

/** Insert one batch of model-classified events. */
export const ingestBatch = internalMutation({
  args: { now: v.number(), count: v.number() },
  handler: async (ctx, args) => {
    for (let i = 0; i < args.count; i++) {
      const raw = syntheticRawEvent(args.now - i * 900);
      const scored = classify(raw);
      await ctx.db.insert("threatEvents", scored);
    }
    await purgeExpired(ctx as any, args.now);
  },
});

/* --------------------------------- actions --------------------------------- */

/**
 * Authenticated demo tick: called by the dashboard (and later by a cron job)
 * to advance the live feed. Runs a tiny bit of work per invocation.
 */
export const tick = action({
  args: {},
  handler: async (ctx) => {
    await ctx.runMutation(internal.threats.ingestBatch, {
      now: Date.now(),
      count: 1 + rand(2),
    });
  },
});

/* --------------------------------- queries --------------------------------- */

/** Recent events for the live feed (newest first). */
export const recent = query({
  args: { limit: v.number() },
  handler: async (ctx, args) => {
    return await ctx.db
      .query("threatEvents")
      .withIndex("by_ts")
      .order("desc")
      .take(args.limit);
  },
});

/** Aggregate counts by severity over a time window (ms). */
export const summary = query({
  args: { windowMs: v.number() },
  handler: async (ctx, args) => {
    const now = Date.now();
    const since = now - args.windowMs;
    const events = await ctx.db
      .query("threatEvents")
      .withIndex("by_ts", (q) => q.gte("ts", since))
      .collect();

    const bySeverity = severityCounts(events as any);
    const typeCounts = new Map<string, number>();
    for (const e of events) typeCounts.set(e.type, (typeCounts.get(e.type) ?? 0) + 1);
    const topTypes = [...typeCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);

    return {
      total: events.length,
      bySeverity: bySeverity as Record<Severity, number>,
      topTypes,
      buckets: bucketize(events, now, 12, 10_000),
    };
  },
});

/** 12 buckets of `bucketMs` width, oldest → newest, for the sparkline. */
function bucketize(
  events: { ts: number }[],
  now: number,
  count: number,
  bucketMs: number,
) {
  const buckets = new Array<number>(count).fill(0);
  for (const e of events) {
    const age = now - e.ts;
    if (age <= count * bucketMs) {
      const slot = Math.floor(age / bucketMs);
      if (slot >= 0 && slot < count) buckets[count - 1 - slot]++;
    }
  }
  return buckets;
}

/** Purge everything (admin / test helper). */
export const purgeAll = mutation({
  args: {},
  handler: async (ctx) => {
    const all = await ctx.db.query("threatEvents").collect();
    for (const doc of all) await ctx.db.delete(doc._id);
  },
});
