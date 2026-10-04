# CyberShield AI — Phishing Detection Console

CyberShield AI scans URLs and messages for phishing patterns, scores risk 0–100 with
explainable signals, and includes an AI Security Assistant for expert guidance.

```
CyberShield-AI/
│
├── index.html                    → App entry (title, root mount)
├── package.json                  → Scripts + dependencies (axios, recharts, convex…)
├── src/
│   ├── main.tsx                  → Providers + routes (auth pages protected via RequireAuth)
│   ├── index.css                 → Dark professional theme tokens (Tailwind v4 @theme)
│   ├── pages/                    → One file per route
│   │   ├── Landing.tsx           → Marketing page: hero, features, how-it-works, CTA
│   │   ├── Dashboard.tsx         → Metrics (total/high/med/low), donut, activity, recent scans,
│   │   │                           Personalized Security Coach (habit quiz + defensive checklist),
│   │   │                           Password Security Advisor (create / hygiene / MFA)
│   │   ├── UrlScanner.tsx        → URL input + explainable verdict panel
│   │   ├── MessageScanner.tsx    → Message textarea + screenshot upload (AI-vision OCR) +
│   │   │                           explainable verdict panel
│   │   ├── Assistant.tsx         → CyberShield AI chat (structured analysis, quick actions, history)
│   │   │   └── components/app/AnalysisCard.tsx → structured verdict UI (risk/indicators/actions)
│   │   ├── History.tsx           → Per-user scan log with filters + expandable indicators
│   │   ├── SecurityCenter.tsx    → Password analyzer, hardening checklist, lessons + quiz
│   │   ├── ThreatMonitor.tsx     → Live network threat telemetry (v1 SOC feed)
│   │   ├── Auth.tsx              → Email OTP + guest sign-in
│   │   └── NotFound.tsx          → 404
│   ├── components/
│   │   ├── app/                  → App-specific reusable pieces
│   │   │   ├── AppShell.tsx      → Sidebar + navbar shell for all authed pages
│   │   │   ├── RiskBadge.tsx     → Consistent risk-level badge (HIGH/MEDIUM/LOW/SAFE)
│   │   │   ├── charts.tsx         → AreaSpark + Donut (dark-theme SVG charts)
│   │   │   ├── SecurityCoach.tsx  → Personalized coach: habit quiz + defensive checklist
│   │   │   ├── PasswordAdvisor.tsx → Password guidance (generator, hygiene, MFA) — no real passwords
│   │   │   └── ScanWidgets.tsx   → RiskGauge, StatCard, ScanResultCard, ScanLoadingPanel
│   │   ├── RequireAuth.tsx       → Route guard (redirects to /auth?returnTo=…)
│   │   └── ui/                   → shadcn/ui primitives (button, card, badge…)
│   ├── lib/
│   │   ├── scanner/engine.ts     → Phishing detection engine (scanUrl + scanMessage heuristics)
│   │   ├── scanner/photo.ts      → Screenshot upload helpers (validate + browser-side compress)
│   │   ├── security/guide.ts     → Password strength estimator, checklist, lessons, quiz
│   │   ├── threat-engine/        → v1 network-threat classifier (demo SOC telemetry)
│   │   ├── api.ts                → Axios layer (base URL from VITE_API_URL, optional mirror)
│   │   └── utils.ts              → cn() helper
│   ├── convex/                   → Backend functions + database schema
│   │   ├── schema.ts             → Tables: users, threatEvents, scans, chatSessions
│   │   ├── scans.ts              → record / listMine / recent / stats / clear mutations+queries
│   │   ├── assistant.ts          → "use node" action → defensive system prompt, intent detection,
│   │   │                           heuristic evidence, rate limit, Gemini + local fallback
│   │   ├── imageScan.ts          → "use node" action → reads screenshot text via Gemini vision
│   │   │                           (rate limited; honest built-in fallback when no key)
│   │   ├── chat.ts               → chat session persistence (list/create/save/clear/delete)
│   │   ├── threats.ts            → v1 demo threat feed (tick / ingest / recent / summary)
│   │   └── users.ts              → currentUser (read-only)
│   └── hooks/use-auth.ts         → useAuth() → { isLoading, isAuthenticated, user, … }
└── README.md
```

## Data flow

```
user input → ml: scanUrl()/scanMessage() → backend: scans.record → database: scans
                                                  │
                                  frontend: reactive queries ← dashboard / history

assistant chat → backend: assistant.ask ("use node") → Gemini API (gemini-3.8-flash)
                                    └─ fallback → built-in rule-based advisor
```

1. Scanners run the pure heuristic engine client-side for instant verdicts, then
   persist each scan to the `scans` table attributed to the signed-in user.
2. The dashboard aggregates via `api.scans.stats` and `api.scans.recent`; Convex
   pushes updates reactively.
3. Assistant messages go through the `assistant.ask` Convex action, which calls
   the Google Gemini generateContent API with `process.env.GEMINI_API_KEY`. If the key is
   missing or the API errors, it falls back to a built-in rule-based expert and
   the UI labels the answer source honestly.
4. `src/lib/api.ts` provides the Axios layer; if `VITE_API_URL` is set, every
   completed scan is best-effort mirrored to an external `/api/scans` endpoint
   (e.g. a SIEM). No API keys are ever hardcoded.

## Layers

| Layer    | Location                          | What it does |
|----------|-----------------------------------|--------------|
| frontend | `src/pages/*` + `src/components/app/*` | Landing, Dashboard, URL/Message scanners, Assistant chat, History |
| ml       | `src/lib/scanner/engine.ts`       | 40+ weighted phishing heuristics → 0–100 score, level, indicators, recommendation |
| backend  | `src/convex/scans.ts`, `src/convex/assistant.ts` | Scan persistence + aggregates; Gemini-backed assistant action |
| http     | `src/lib/api.ts`                  | Axios client; optional external SIEM mirror via `VITE_API_URL` |
| database | `src/convex/schema.ts` (`scans`)  | Scan store with `by_ts` and `by_user_ts` indexes |
| legacy   | `src/convex/threats.ts` + `src/lib/threat-engine/` | v1 demo SOC telemetry feed (kept for the live-feed layer) |

## Notes

- Risk thresholds: HIGH ≥ 65, MEDIUM ≥ 40, LOW ≥ 18, else SAFE.
- AI model: `gemini-3.8-flash` (Google Gemini) via the `assistant.ask` and
  `imageScan.readPhoto` actions; set `GEMINI_API_KEY` in the project environment
  (Keys / API keys). The app works without it via the
  built-in advisor fallback.
- No secret is ever written to source files; the frontend reads no keys at all.

---

## Overview

This project uses the following tech stack:
- Vite
- Typescript
- React Router v7 (all imports from `react-router` instead of `react-router-dom`)
- React 19 (for frontend components)
- Tailwind v4 (for styling)
- Shadcn UI (for UI components library)
- Lucide Icons (for icons)
- Convex (for backend & database)
- Convex Auth (for authentication)
- Framer Motion (for animations)
- Three js (for 3d models)

All relevant files live in the 'src' directory.

Use bun for the package manager.

## Setup

This project is set up already and running on a cloud environment, as well as a convex development in the sandbox.

## Environment Variables

The project is set up with project specific CONVEX_DEPLOYMENT and VITE_CONVEX_URL environment variables on the client side.

The convex server has a separate set of environment variables that are accessible by the convex backend.

Currently, these variables include auth-specific keys: JWKS, JWT_PRIVATE_KEY, and SITE_URL.


# Using Authentication (Important!)

You must follow these conventions when using authentication.

## Auth is already set up.

All convex authentication functions are already set up. The auth currently uses email OTP and anonymous users, but can support more.

The email OTP configuration is defined in `src/convex/auth/emailOtp.ts`. DO NOT MODIFY THIS FILE.

Also, DO NOT MODIFY THESE AUTH FILES: `src/convex/auth.config.ts` and `src/convex/auth.ts`.

## Using Convex Auth on the backend

On the `src/convex/users.ts` file, you can use the `getCurrentUser` function to get the current user's data.

## Using Convex Auth on the frontend

The `/auth` page is already set up to use auth. Navigate to `/auth` for all log in / sign up sequences.

You MUST use this hook to get user data. Never do this yourself without the hook:
```typescript
import { useAuth } from "@/hooks/use-auth";

const { isLoading, isAuthenticated, user, signIn, signOut } = useAuth();
```

## Protected Routes

The starter `/dashboard` route is protected with `RequireAuth`. Extend that page
for the product's authenticated experience, and reuse `RequireAuth` when adding
another protected route — do NOT hand-roll a redirect to `/auth`, since landing
on a bare sign-in form with no explanation of what was blocked is confusing.

`RequireAuth` states the block on the page the visitor asked for and sends them
to `/auth?returnTo=<current route>` when they choose to sign in, so they come
back to it. Pass `title` and `description` to say what the page is:

```tsx
<Route
  path="/dashboard"
  element={
    <RequireAuth
      title="Sign in to view your dashboard"
      description="Your projects and settings live here."
    >
      <Dashboard />
    </RequireAuth>
  }
/>
```

Pass `redirectImmediately` for a route where bouncing straight to `/auth` really
is better.

## Auth Page

The auth page is defined in `src/pages/Auth.tsx`. Send sign-in and sign-up actions
to `/auth`.

## Authorization

You can perform authorization checks on the frontend and backend.

On the frontend, you can use the `useAuth` hook to get the current user's data and authentication state.

You should also be protecting queries, mutations, and actions at the base level, checking for authorization securely.

## Adding a redirect after auth

The `/auth` route in `src/main.tsx` redirects to `/dashboard` by default. If the
product's main authenticated route is different, update `redirectAfterAuth` to
that route. A validated same-origin `returnTo` query parameter takes priority so
users can resume the protected page they originally requested. Never leave an
authenticated product redirecting back to the public landing page.

## Complete authenticated products

When the requested product implies accounts, a workspace, a dashboard, or other
signed-in functionality, the task is not complete with only a landing page and
auth form. Build the main authenticated experience, protect its route, and verify
that signing in reaches it.

# Frontend Conventions

You will be using the Vite frontend with React 19, Tailwind v4, and Shadcn UI.

Generally, pages should be in the `src/pages` folder, and components should be in the `src/components` folder.

Shadcn primitives are located in the `src/components/ui` folder and should be used by default.

## Page routing

Your page component should go under the `src/pages` folder.

When adding a page, update the react router configuration in `src/main.tsx` to include the new route you just added.

## Shad CN conventions

Follow these conventions when using Shad CN components, which you should use by default.
- Remember to use "cursor-pointer" to make the element clickable
- For title text, use the "tracking-tight font-bold" class to make the text more readable
- Always make apps MOBILE RESPONSIVE. This is important
- AVOID NESTED CARDS. Try and not to nest cards, borders, components, etc. Nested cards add clutter and make the app look messy.
- AVOID SHADOWS. Avoid adding any shadows to components. stick with a thin border without the shadow.
- Avoid skeletons; instead, use the loader2 component to show a spinning loading state when loading data.


## Landing Pages

You must always create good-looking designer-level styles to your application. 
- Make it well animated and fit a certain "theme", ie neo brutalist, retro, neumorphism, glass morphism, etc

Use known images and emojis from online.

If the user is logged in already, show the get started button to say "Dashboard" or "Profile" instead to take them there.

## Responsiveness and formatting

Make sure pages are wrapped in a container to prevent the width stretching out on wide screens. Always make sure they are centered aligned and not off-center.

Always make sure that your designs are mobile responsive. Verify the formatting to ensure it has correct max and min widths as well as mobile responsiveness.

- Always create sidebars for protected dashboard pages and navigate between pages
- Always create navbars for landing pages
- On these bars, the created logo should be clickable and redirect to the index page

## Animating with Framer Motion

You must add animations to components using Framer Motion. It is already installed and configured in the project.

To use it, import the `motion` component from `framer-motion` and use it to wrap the component you want to animate.


### Other Items to animate
- Fade in and Fade Out
- Slide in and Slide Out animations
- Rendering animations
- Button clicks and UI elements

Animate for all components, including on landing page and app pages.

## Three JS Graphics

Your app comes with three js by default. You can use it to create 3D graphics for landing pages, games, etc.


## Colors

You can override colors in: `src/index.css`

This uses the oklch color format for tailwind v4.

Always use these color variable names.

Make sure all ui components are set up to be mobile responsive and compatible with both light and dark mode.

Set theme using `dark` or `light` variables at the parent className.

## Styling and Theming

When changing the theme, always change the underlying theme of the shad cn components app-wide under `src/components/ui` and the colors in the index.css file.

Avoid hardcoding in colors unless necessary for a use case, and properly implement themes through the underlying shad cn ui components.

When styling, ensure buttons and clickable items have pointer-click on them (don't by default).

Always follow a set theme style and ensure it is tuned to the user's liking.

## Toasts

You should always use toasts to display results to the user, such as confirmations, results, errors, etc.

Use the shad cn Sonner component as the toaster. For example:

```
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
export function SonnerDemo() {
  return (
    <Button
      variant="outline"
      onClick={() =>
        toast("Event has been created", {
          description: "Sunday, December 03, 2023 at 9:00 AM",
          action: {
            label: "Undo",
            onClick: () => console.log("Undo"),
          },
        })
      }
    >
      Show Toast
    </Button>
  )
}
```

Remember to import { toast } from "sonner". Usage: `toast("Event has been created.")`

## Dialogs

Always ensure your larger dialogs have a scroll in its content to ensure that its content fits the screen size. Make sure that the content is not cut off from the screen.

Ideally, instead of using a new page, use a Dialog instead. 

# Using the Convex backend

You will be implementing the convex backend. Follow your knowledge of convex and the documentation to implement the backend.

## The Convex Schema

You must correctly follow the convex schema implementation.

The schema is defined in `src/convex/schema.ts`.

Do not include the `_id` and `_creationTime` fields in your queries (it is included by default for each table).
Do not index `_creationTime` as it is indexed for you. Never have duplicate indexes.


## Convex Actions: Using CRUD operations

When running anything that involves external connections, you must use a convex action with "use node" at the top of the file.

You cannot have queries or mutations in the same file as a "use node" action file. Thus, you must use pre-built queries and mutations in other files.

You can also use the pre-installed internal crud functions for the database:

```ts
// in convex/users.ts
import { crud } from "convex-helpers/server/crud";
import schema from "./schema.ts";

export const { create, read, update, destroy } = crud(schema, "users");

// in some file, in an action:
const user = await ctx.runQuery(internal.users.read, { id: userId });

await ctx.runMutation(internal.users.update, {
  id: userId,
  patch: {
    status: "inactive",
  },
});
```


## Common Convex Mistakes To Avoid

When using convex, make sure:
- Document IDs are referenced as `_id` field, not `id`.
- Document ID types are referenced as `Id<"TableName">`, not `string`.
- Document object types are referenced as `Doc<"TableName">`.
- Keep schemaValidation to false in the schema file.
- You must correctly type your code so that it passes the type checker.
- You must handle null / undefined cases of your convex queries for both frontend and backend, or else it will throw an error that your data could be null or undefined.
- Always use the `@/folder` path, with `@/convex/folder/file.ts` syntax for importing convex files.
- This includes importing generated files like `@/convex/_generated/server`, `@/convex/_generated/api`
- Remember to import functions like useQuery, useMutation, useAction, etc. from `convex/react`
- NEVER have return type validators.
