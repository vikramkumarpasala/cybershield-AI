/**
 * api/ — Axios HTTP layer.
 *
 * The primary data plane is Convex (reactive queries/mutations). This module is
 * the integration point for any external REST backend: the base URL comes from
 * `VITE_API_URL` (set in the environment, never hardcoded). When the variable
 * is absent the client degrades to a no-op so the app runs standalone.
 */

import axios from "axios";

// Optional external backend mirror (e.g. a SIEM / /api/scans ingest endpoint).
// When VITE_API_URL is not set the app runs entirely offline against Convex:
// this module degrades to a no-op so a fresh clone has a working build.
// Set VITE_API_URL in the env to enable the mirror.
export const API_BASE_URL: string = (
  import.meta.env.VITE_API_URL as string | undefined
)?.replace(/\/+$/, "") ?? "";

export const hasExternalApi = () => API_BASE_URL.length > 0;

export const apiClient = axios.create({
  baseURL: API_BASE_URL || undefined,
  timeout: 10_000,
  headers: { "Content-Type": "application/json" },
});

export interface ScanLogPayload {
  type: "url" | "message";
  input: string;
  score: number;
  level: string;
}

/**
 * Best-effort mirror of a scan verdict to an external API (e.g. a SIEM ingest
 * endpoint). Silently skipped when no backend URL is configured — the Convex
 * store remains the source of truth either way.
 */
export async function submitScanLog(payload: ScanLogPayload): Promise<boolean> {
  if (!hasExternalApi()) return false;
  try {
    await apiClient.post("/api/scans", payload);
    return true;
  } catch {
    return false;
  }
}

/** Lightweight health probe for the optional external backend. */
export async function checkExternalHealth(): Promise<boolean> {
  if (!hasExternalApi()) return false;
  try {
    const res = await apiClient.get("/health");
    return res.status < 400;
  } catch {
    return false;
  }
}
