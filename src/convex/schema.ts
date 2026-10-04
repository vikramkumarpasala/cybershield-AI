import { authTables } from "@convex-dev/auth/server";
import { defineSchema, defineTable } from "convex/server";
import { Infer, v } from "convex/values";

// default user roles. can add / remove based on the project as needed
export const ROLES = {
  ADMIN: "admin",
  USER: "user",
  MEMBER: "member",
} as const;

export const roleValidator = v.union(
  v.literal(ROLES.ADMIN),
  v.literal(ROLES.USER),
  v.literal(ROLES.MEMBER),
);
export type Role = Infer<typeof roleValidator>;

const schema = defineSchema(
  {
    // default auth tables using convex auth.
    ...authTables, // do not remove or modify

    // the users table is the default users table that is brought in by the authTables
    users: defineTable({
      name: v.optional(v.string()), // name of the user. do not remove
      image: v.optional(v.string()), // image of the user. do not remove
      email: v.optional(v.string()), // email of the user. do not remove
      emailVerificationTime: v.optional(v.number()), // email verification time. do not remove
      isAnonymous: v.optional(v.boolean()), // is the user anonymous. do not remove

      role: v.optional(roleValidator), // role of the user. do not remove
    }).index("email", ["email"]), // index for the email. do not remove or modify

    // database/ — threat telemetry store (v1)
    threatEvents: defineTable({
      ts: v.number(), // event timestamp (ms)
      severity: v.union(
        v.literal("CRITICAL"),
        v.literal("HIGH"),
        v.literal("MEDIUM"),
        v.literal("LOW"),
      ),
      type: v.string(), // attack vector, e.g. SQL_INJECT
      source: v.string(), // sensor that reported the event
      attackerHost: v.string(),
      targetHost: v.string(),
      rule: v.number(),
      score: v.number(), // model confidence 0–100
    })
      .index("by_ts", ["ts"])
      .index("by_severity", ["severity"]),

    // database/ — user-initiated phishing scans (URL / message analyzer)
    scans: defineTable({
      ts: v.number(), // scan timestamp (ms)
      type: v.union(v.literal("url"), v.literal("message")),
      input: v.string(), // scanned URL or message text
      score: v.number(), // risk score 0–100
      level: v.union(
        v.literal("HIGH"),
        v.literal("MEDIUM"),
        v.literal("LOW"),
        v.literal("SAFE"),
      ),
      indicators: v.array(
        v.object({
          label: v.string(),
          detail: v.string(),
          weight: v.number(),
        }),
      ),
      attachment: v.optional(v.string()), // file name of an uploaded screenshot (photo scans)
      userId: v.optional(v.id("users")),
    })
      .index("by_ts", ["ts"])
      .index("by_user_ts", ["userId", "ts"]),

    // database/ — AI assistant chat sessions (persistent conversation history)
    chatSessions: defineTable({
      userId: v.optional(v.id("users")),
      title: v.string(),
      ts: v.number(), // last-updated timestamp (ms)
      messages: v.array(
        v.object({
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
              confidence: v.union(
                v.literal("LOW"),
                v.literal("MEDIUM"),
                v.literal("HIGH"),
              ),
            }),
          ),
        }),
      ),
    }).index("by_user_ts", ["userId", "ts"]),
  },
  {
    schemaValidation: false,
  },
);

export default schema;
