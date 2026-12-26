"use client"

import { useDeferredValue, useMemo } from "react"
import { unstable_serialize, useSWRConfig } from "swr"
import { useSWR } from "@/hooks/use-swr"
import { useEverySecond } from "@/hooks/use-controller-now"
import { getEvents, type Event } from "@/lib/api"
import { attackRates, MINUTE, REPORT_HOLDS_MS, type AttackRates } from "@/lib/attack-rates"
import type { ReportPage } from "@/lib/attacks"
import { controllerNow } from "@/lib/controller-clock"
import { isLate } from "@/lib/freshness"

export const HOUR = 60 * MINUTE

const REFRESH_INTERVAL = 5_000

/** Reports in one answer; the controller sends no more. */
const PAGE = 1000

/** Answers to ask for in one turn before the older reports are given up. */
const MOST_PAGES = 3

/** The most reports that the page keeps. Beyond it the chart gets shorter, and says so. */
const MOST_REPORTS = 5000

/** A report can be stored a little after a later one, and gets its outcome after it is stored. */
const READ_AGAIN_MS = 15_000

/** The word at the start makes the live feed refresh it with the other reports. */
const KEY = ["events", "rates"]

interface Loaded {
  page: ReportPage
  /** Controller time when the last answer arrived. */
  readAt: number
  /** The same moment on the monotonic clock of the browser, for its age. */
  receivedAt: number
}

/** When each report was last in an answer, on the monotonic clock. Only the newest are read again, so the others can have changed since. */
const seen = new WeakMap<Event, number>()

export const seenAt = (event: Event) => seen.get(event) ?? Number.NEGATIVE_INFINITY

function same(a: Event, b: Event): boolean {
  return a.event_id === b.event_id && a.outcome === b.outcome
}

/**
 * The reports of the last hour, newest first. Only the first call reads all of
 * them; later ones add what is new, so an open page asks for little.
 *
 * ponytail: this adds up single reports in the browser. Read rates from the
 * controller here once it has an endpoint for them; nothing else knows of the pages.
 */
async function loadReports(known: ReportPage | undefined): Promise<Loaded> {
  const [newest] = known?.events ?? []
  const held = new Map(known?.events.map((event) => [event.event_id, event]))
  const again = newest ? Date.parse(newest.ingested_at) - READ_AGAIN_MS : null
  const from = again === null ? undefined : new Date(again).toISOString()
  const read: Event[] = []
  let readAt = controllerNow()
  let wanted = readAt
  let cursor: string | undefined
  let more = true

  for (let count = 0; count < MOST_PAGES; count++) {
    const answer = await getEvents({ limit: PAGE, start: from, cursor })
    // The first answer also sets the clock.
    readAt = controllerNow()
    // A minute more, because the chart ends at the last tick and not at this answer.
    wanted = readAt - HOUR - REPORT_HOLDS_MS - MINUTE
    const arrivedAt = performance.now()

    read.push(...answer.events.map((event) => {
      const last = held.get(event.event_id)
      const kept = last && same(last, event) ? last : event
      seen.set(kept, arrivedAt)

      return kept
    }))
    cursor = answer.next_cursor ?? undefined
    more = answer.has_more

    if (!more || !cursor || Date.parse(read.at(-1)?.ingested_at ?? "") < wanted) break
  }

  // With a gap between the new reports and the known ones, only the new ones count.
  const older = known && again !== null && !more ? known.events.filter(({ ingested_at }) => Date.parse(ingested_at) < again) : []
  const all = [...read, ...older]
  const beyond = known && !more ? known.has_more : more
  // The first one before that stays, as the proof that nothing is missing after it.
  const end = all.findIndex(({ ingested_at }) => Date.parse(ingested_at) < wanted)
  const kept = Math.min(end === -1 ? all.length : end + 1, MOST_REPORTS)
  const page: ReportPage = { events: kept < all.length ? all.slice(0, kept) : all, has_more: beyond || kept < all.length }

  // The same object when nothing changed, so that nothing is added up again.
  const unchanged = known && known.has_more === page.has_more && known.events.length === page.events.length && page.events.every((event, index) => event === known.events[index])

  return { page: unchanged ? known : page, readAt, receivedAt: performance.now() }
}

export interface AttackRatesView extends AttackRates {
  /** `stale`: the last answers failed, so the span ends at the last good one. */
  status: "loading" | "failed" | "stale" | "current"
  page: ReportPage | undefined
  /** All of `HeldAttacks`, or the last ones that could be read. */
  held: Event[]
}

export interface HeldAttacks {
  /** The reports that opened those without a certain rule, newest first. */
  reports: Event[]
  /** Those, and the ones that a blackhole at transit providers covers. */
  all: Event[]
  /** False when there are more than one answer holds. */
  isAll: boolean
  /** Monotonic browser clock. */
  receivedAt: number
}

let lastHeld: { text: string; reports: Event[]; all: Event[] } = { text: "[]", reports: [], all: [] }

async function loadHeld(): Promise<HeldAttacks> {
  const { events, has_more } = await getEvents({ attack: "none,unknown,covered", limit: PAGE })
  const text = JSON.stringify(events)

  // The same lists while nothing changed, so that nothing is added up again.
  if (text !== lastHeld.text) {
    const isUncertain = ({ attack }: Event) => attack?.coverage === "none" || attack?.coverage === "unknown"
    lastHeld = { text, reports: events.filter(isUncertain), all: events.filter((event) => isUncertain(event) || event.outcome === "covered") }
  }

  return { reports: lastHeld.reports, all: lastHeld.all, isAll: !has_more, receivedAt: performance.now() }
}

/**
 * The attacks that the controller knows at its own location and that no rule names: those that
 * it holds open without a certain rule, and those that a blackhole at transit providers covers.
 * That one was added by hand and names no attack. Most of the time there are none.
 */
export const useHeldAttacks = () => useSWR(["events", "held"], loadHeld, { refreshInterval: REFRESH_INTERVAL, revalidateOnFocus: true })

/** The reports of the last hour, which all users share. It asks for nothing while `isNeeded` is false. */
export function useReports(isNeeded = true) {
  const { cache } = useSWRConfig()

  return useSWR(isNeeded ? KEY : null, () => {
    // SAFETY: only this hook writes under its key.
    const known = cache.get(unstable_serialize(KEY))?.data as Loaded | undefined

    return loadReports(known?.page)
  }, { refreshInterval: REFRESH_INTERVAL, revalidateOnFocus: true })
}

/** The controller's time in steps of 10 seconds, for what moves with the chart. */
export const useTick = () => useDeferredValue(useEverySecond((now) => Math.floor(now / 10_000) * 10_000))

const NOTHING: ReportPage = { events: [], has_more: false }

export const NONE_HELD: Event[] = []

/** The reported rate of each attack over the last `windowMs`, at most an hour. It moves every 10 seconds. */
export function useAttackRates(windowMs: number): AttackRatesView {
  const { data: latest, error } = useReports()
  const held = useDeferredValue(useHeldAttacks().data?.all ?? NONE_HELD)

  // Adding up takes a while with many attacks, so it does not hold up what is due at once.
  const data = useDeferredValue(latest)
  const readAt = data?.readAt ?? null
  // Between two answers the end moves with the clock; without answers it stays.
  const isStale = useEverySecond(() => (data && isLate(performance.now() - data.receivedAt, error !== undefined) ? "yes" : "no")) === "yes"
  const tick = useTick()
  const end = isStale && readAt !== null ? readAt : tick
  const page = data?.page
  const rates = useMemo(() => attackRates(page ?? NOTHING, end, windowMs, held), [page, end, windowMs, held])

  const status = page ? (isStale ? "stale" : "current") : error ? "failed" : "loading"

  // The same object until something changes, so that a second in which nothing did draws nothing.
  return useMemo(() => ({ ...rates, page, status, held }), [rates, page, status, held])
}
