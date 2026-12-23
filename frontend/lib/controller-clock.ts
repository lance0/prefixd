/**
 * One clock for the page: the controller's time, moved forward with the
 * browser's monotonic clock. Ends, removal ages and report ages are all in the
 * controller's time, so a wrong browser clock must not take part in them.
 */

/** Controller time minus `performance.now()`; null before the first answer. */
let offset: number | null = null

/** How far the clock behind the `Date` header is from the controller's own; a proxy on another host may write it. */
let proxySkew = 0

/** More than a delayed answer explains, so the clock itself was set back. */
const STEP_BACK_MS = 5_000

/** The `Date` header of a successful answer. It has whole seconds and arrives late, so the latest sample is the best. */
export function recordAnswerTime(date: string | null) {
  const sample = Date.parse(date ?? "") + proxySkew - performance.now()

  if (Number.isNaN(sample)) return

  if (offset === null || sample > offset || sample < offset - STEP_BACK_MS) offset = sample
}

/**
 * A time that the controller itself wrote while it answered a request sent at
 * `requestedAt`: its clock now shows that time or later, and later by no more
 * than the request took.
 */
export function recordControllerTime(readAt: string, requestedAt: number) {
  const earliest = Date.parse(readAt)

  if (Number.isNaN(earliest)) return
  const now = controllerNow()
  const right = Math.max(earliest, Math.min(earliest + performance.now() - requestedAt, now))

  if (offset !== null) proxySkew += right - now
  offset = right - performance.now()
}

/** The controller's time now, or the browser's before the first answer that carries a time. */
export function controllerNow(): number {
  return offset === null ? Date.now() : offset + performance.now()
}

/** Forgets the module-wide clock between tests. */
export function resetControllerClock() {
  offset = null
  proxySkew = 0
}
