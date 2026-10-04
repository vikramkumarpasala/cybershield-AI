/**
 * backend/ — AI assistant conversation history (Convex).
 *
 * Sessions belong to the signed-in user (including anonymous accounts) and
 * store the message array inline, capped to the most recent 100 messages —
 * conversation memory is intentionally limited to the current conversation.
 * Never store passwords, OTP codes, API keys or other secrets here.
 */

import { getAuthUserId } from "@convex-dev/auth/server";
import { v } from "convex/values";
import { mutation, query } from "./_generated/server";

const MAX_SAVED_MESSAGES = 100;

const messageValidator = v.object({
  role: v.union(v.literal("user"), v.literal("assistant")),
  content: v.string(),
  ts: v.number(),
  source: v.optional(
    v.union(v.literal("gemini"), v.literal("openai"), v.literal("local")),
  ),
  analysis: v.optional(
    v.object({
      riskLevel: v.union(
        v.literal("LOW"),
        v.literal("MEDIUM"),
        v.literal("HIGH"),
        v.literal("UNKNOWN"),
      ),
      threatType: v.string(),
      why: v.string(),
      indicators: v.array(v.string()),
      actions: v.array(v.string()),
      confidence: v.union(v.literal("LOW"), v.literal("MEDIUM"), v.literal("HIGH")),
    }),
  ),
});

/* --------------------------------- queries --------------------------------- */

/** All sessions for the current user, most recently active first. */
export const listMine = query({
  args: {},
  handler: async (ctx) => {
    const userId = await getAuthUserId(ctx);
    if (userId === null) return [];
    const docs = await ctx.db
      .query("chatSessions")
      .withIndex("by_user_ts", (q) => q.eq("userId", userId))
      .order("desc")
      .collect();
    return docs.map((d) => ({
      _id: d._id,
      title: d.title,
      ts: d.ts,
      messageCount: d.messages.length,
    }));
  },
});

/** Full message log for one session (only if owned by the current user). */
export const get = query({
  args: { id: v.id("chatSessions") },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    if (userId === null) return null;
    const doc = await ctx.db.get(args.id);
    if (!doc || doc.userId !== userId) return null;
    return { _id: doc._id, title: doc.title, messages: doc.messages };
  },
});

/* -------------------------------- mutations -------------------------------- */

/** Create a session seeded with its first messages. Returns the new id. */
export const createSession = mutation({
  args: { title: v.string(), messages: v.array(messageValidator) },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    const trimmed = args.messages.slice(-MAX_SAVED_MESSAGES);
    return await ctx.db.insert("chatSessions", {
      ...(userId !== null ? { userId } : {}),
      title: args.title.slice(0, 80),
      ts: Date.now(),
      messages: trimmed,
    });
  },
});

/** Replace the stored message log (called after each exchange). */
export const saveMessages = mutation({
  args: { id: v.id("chatSessions"), messages: v.array(messageValidator) },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    const doc = await ctx.db.get(args.id);
    if (!doc || (userId !== null && doc.userId !== userId)) return;
    await ctx.db.patch(args.id, {
      messages: args.messages.slice(-MAX_SAVED_MESSAGES),
      ts: Date.now(),
    });
  },
});

/** Clear the current conversation but keep the session. */
export const clearSession = mutation({
  args: { id: v.id("chatSessions") },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    const doc = await ctx.db.get(args.id);
    if (!doc || (userId !== null && doc.userId !== userId)) return;
    await ctx.db.patch(args.id, { messages: [], ts: Date.now() });
  },
});

/** Delete a session entirely. */
export const deleteSession = mutation({
  args: { id: v.id("chatSessions") },
  handler: async (ctx, args) => {
    const userId = await getAuthUserId(ctx);
    const doc = await ctx.db.get(args.id);
    if (!doc || (userId !== null && doc.userId !== userId)) return;
    await ctx.db.delete(args.id);
  },
});
