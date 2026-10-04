/**
 * backend/ — Scan store (Convex).
 *
 * User-initiated phishing scans (URL / message) are recorded here with the
 * verdict produced by the ml-layer scanner engine. Powers the dashboard
 * aggregates, the per-user history and the recent-scan feeds.
 */

import { getAuthUserId } from "@convex-dev/auth/server";
import { v } from "convex/values";
import { mutation, query } from "./_generated/server";
import type { RiskLevel } from "../lib/scanner/engine";

const levelValidator = v.union(
  v.literal("HIGH"),
  v.literal("MEDIUM"),
  v.literal("LOW"),
  v.literal("SAFE"),
);

/* ------------------------------- mutations -------------------------------- */

/**
 * Record one completed scan (attributed to the signed-in user when present).
 * `attachment` carries the uploaded screenshot's file name for photo scans.
 */
export const record = mutation({
  args: {
    type: v.union(v.literal("url"), v.literal("message")),
    input: v.string(),
    score: v.number(),
    level: levelValidator,
    indicators: v.array(
      v.object({ label: v.string(), detail: v.string(), weight: v.number() }),
    ),
    attachment: v.optional(v.string()),
  },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    const doc = {
      ts: Date.now(),
      type: args.type,
      input: args.input.slice(0, 4000),
      score: args.score,
      level: args.level,
      indicators: args.indicators,
      ...(args.attachment ? { attachment: args.attachment.slice(0, 200) } : {}),
      ...(userId !== null ? { userId } : {}),
    };
    return await ctx.db.insert("scans", doc);
  },
});

/** Delete every scan belonging to the current user. */
export const clearMine = mutation({
  args: {},
  handler: async (ctx) => {
    const userId = await getAuthUserId(ctx);
    if (userId === null) return;
    const docs = await ctx.db
      .query("scans")
      .withIndex("by_user_ts", (q) => q.eq("userId", userId))
      .collect();
    for (const d of docs) await ctx.db.delete(d._id);
  },
});

/** Purge the whole scan store (demo reset helper). */
export const clearAll = mutation({
  args: {},
  handler: async (ctx) => {
    const docs = await ctx.db.query("scans").collect();
    for (const d of docs) await ctx.db.delete(d._id);
  },
});

/* -------------------------------- queries --------------------------------- */

/** The current user's scans, newest first. */
export const listMine = query({
  args: { limit: v.number() },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    if (userId === null) return [];
    return await ctx.db
      .query("scans")
      .withIndex("by_user_ts", (q) => q.eq("userId", userId))
      .order("desc")
      .take(args.limit);
  },
});

/** Recent scans across the workspace (demo feed), newest first. */
export const recent = query({
  args: { limit: v.number() },
  handler: async (ctx, args) => {
    return await ctx.db
      .query("scans")
      .withIndex("by_ts")
      .order("desc")
      .take(args.limit);
  },
});

/** Dashboard aggregates: totals by level/type, average score, 24h activity. */
export const stats = query({
  args: {},
  handler: async (ctx) => {
    const all = await ctx.db.query("scans").collect();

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
  },
});
