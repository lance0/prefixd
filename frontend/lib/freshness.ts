import type { ConnectionState } from "@/hooks/use-websocket-types"

/** Data older than this, by browser receipt time, is shown as stale. */
export const STALE_AFTER_MS = 15_000

/** How long an answer may take after the page came into view, or after a view first showed what was read before. */
const ON_ITS_WAY_MS = 3_000

let inViewSince = -Infinity

if (typeof document !== "undefined") document.addEventListener("visibilitychange", () => { inViewSince = performance.now() })

/**
 * False while the answers can still be on their way: a hidden page asks for nothing,
 * so that what it has is old when it comes back says nothing about the controller.
 */
export function hadTimeToAnswer(since = -Infinity): boolean {
  return typeof document === "undefined" || (document.visibilityState !== "hidden" && performance.now() - Math.max(inViewSince, since) > ON_ITS_WAY_MS)
}

/** Whether an answer of this age is no longer about now, and the next one failed or takes too long. */
export function isLate(ageMs: number, hasFailed = false, since?: number): boolean {
  return ageMs > STALE_AFTER_MS && (hasFailed || hadTimeToAnswer(since))
}

/** Browser receipt of API data, recorded by every GET so a frozen screen never reads as live. */
export interface ApiReceipt {
  /** performance.now() at the last successful GET response, or null before the first. */
  lastSuccessAt: number | null
  /** True when the latest GET to settle failed. */
  failing: boolean
}

const initialReceipt: ApiReceipt = { lastSuccessAt: null, failing: false }
let receipt = initialReceipt
const listeners = new Set<() => void>()

function publish(next: ApiReceipt) {
  receipt = next
  listeners.forEach((listener) => listener())
}

export function recordApiResponse(ok: boolean) {
  publish(ok ? { lastSuccessAt: performance.now(), failing: false } : { ...receipt, failing: true })
}

/** Clears what is module-wide here between tests. */
export function resetApiReceipt() {
  inViewSince = -Infinity
  publish(initialReceipt)
}

export function subscribeApiReceipt(listener: () => void): () => void {
  listeners.add(listener)

  return () => { listeners.delete(listener) }
}

export function getApiReceipt(): ApiReceipt {
  return receipt
}

export type FreshnessState = "connecting" | "live" | "polling" | "stale" | "offline"

export interface DataFreshness {
  state: FreshnessState
  /** Milliseconds since the last successful API response, or null before the first. */
  ageMs: number | null
}

/**
 * Combines the realtime feed with API receipt. Only a recent successful response
 * is fresh: a connected feed with failing or hung requests is stale, never live.
 * A failure after a recent success stays fresh until that success is
 * STALE_AFTER_MS old, so one failed poll does not flip the status.
 */
export function dataFreshness(connection: ConnectionState, api: ApiReceipt, now: number, startedAt: number): DataFreshness {
  const ageMs = api.lastSuccessAt === null ? null : Math.max(0, now - api.lastSuccessAt)
  const waited = now - (api.lastSuccessAt ?? startedAt)

  if (isLate(waited, api.failing)) return { state: api.failing ? "offline" : "stale", ageMs }

  if (api.lastSuccessAt === null) return { state: api.failing ? "offline" : "connecting", ageMs }

  return { state: connection === "connected" ? "live" : "polling", ageMs }
}
