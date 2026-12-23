import type { Event } from "./api"
import { openReports, reportsCover, type ReportPage } from "./attacks"

export const MINUTE = 60_000

/** A point has the highest rate that was reported in this time before it. */
export const REPORT_HOLDS_MS = 2 * MINUTE

/** One attack: the reports for one address and one kind of traffic. */
export interface Attack {
  key: string
  address: string
  vector: string
  /** The same list for all attacks of an answer. */
  times: number[]
  /** The rate at each of the `times`, 0 where no rate was reported. */
  bps: number[]
  /** Which of the `times` have a report, with or without a rate. A rate of 0 there was reported. */
  reported: boolean[]
  /** Which of the `times` have only reports without a rate. The 0 there is not a rate. */
  unrated: boolean[]
  /** There is no rate for now, although the attack is reported. */
  isUnrated: boolean
  /** The latest report that is not a call-off. */
  last: Event
  /** The latest reports, newest first. */
  recent: Event[]
  detectors: string[]
  /** The highest reported rate, or null when no report had one. */
  peak: number | null
  reports: number
  /** Reported in the last 15 minutes and not called off. */
  open: boolean
}

export interface AttackRates {
  /** The first and the last point. They are the same when too little is loaded to know a time before now. */
  span: [number, number]
  /** The loaded reports do not reach back over the whole window, so the span is shorter than it. */
  shortened: boolean
  attacks: Attack[]
}

export const attackKey = (item: { victim_ip: string; vector: string }) => `${item.victim_ip} ${item.vector}`

/** A point for every whole minute, and one for each end. */
function timesOf(start: number, end: number): number[] {
  if (start === end) return [end]
  const times = [start]

  for (let t = Math.floor(start / MINUTE) * MINUTE + MINUTE; t < end; t += MINUTE) times.push(t)

  return [...times, end]
}

function ratesOf(bans: Event[], times: number[]): Pick<Attack, "bps" | "reported" | "unrated"> {
  const rates = times.map(() => 0)
  const reported = times.map(() => false)
  const rated = times.map(() => false)

  for (const { bps, ingested_at } of bans) {
    const at = Date.parse(ingested_at)

    for (let index = times.findLastIndex((t) => t < at) + 1; index < times.length && times[index] < at + REPORT_HOLDS_MS; index++) {
      reported[index] = true

      if (bps === null) continue
      rated[index] = true
      rates[index] = Math.max(rates[index], bps)
    }
  }

  return { bps: rates, reported, unrated: reported.map((is, index) => is && !rated[index]) }
}

interface Built {
  start: number
  end: number
  reports: Event[]
  attack: Attack
}

/**
 * The last attacks of each window, by key. An attack without news keeps its
 * object, so nothing about it is drawn again. Only the last ones, because an
 * open page adds up for days.
 */
const built = new Map<number, Map<string, Built>>()

/** The last result for each window, since more than one part of a page asks for the same. */
const results = new WeakMap<ReportPage, Map<number, AttackRates>>()

const sameList = <T>(a: T[], b: T[]) => a.length === b.length && a.every((item, index) => item === b[index])

/**
 * The reported rate of every attack over the window that ends at `end`. Where the
 * loaded reports begin later than the window, the span begins there too: a time
 * without data must not look like a time without attacks.
 */
export function attackRates(page: ReportPage, end: number, windowMs: number): AttackRates {
  const last = results.get(page)?.get(windowMs)

  if (last?.span[1] === end) return last
  const found = addUp(page, end, windowMs)
  results.set(page, (results.get(page) ?? new Map<number, AttackRates>()).set(windowMs, found))

  return found
}

function addUp(page: ReportPage, end: number, windowMs: number): AttackRates {
  const wanted = end - windowMs
  const shortened = !reportsCover(page, wanted)
  const oldest = page.events.at(-1)
  // A point looks back, so the first one that is known comes a little after the oldest report.
  const start = shortened && oldest ? Math.min(end, Date.parse(oldest.ingested_at) + REPORT_HOLDS_MS) : wanted
  const times = timesOf(start, end)
  const groups = new Map<string, Event[]>()

  for (const event of page.events) {
    const key = attackKey(event)
    const same = groups.get(key)

    if (same) same.push(event)
    else groups.set(key, [event])
  }

  const open = new Set(openReports(page.events, end).map(attackKey))
  const before = built.get(windowMs)
  const now = new Map<string, Built>()
  built.set(windowMs, now)

  const attacks = Array.from(groups).flatMap(([key, group]): Attack[] => {
    // The first point looks back too.
    const bans = group.filter(({ action, ingested_at }) => action === "ban" && Date.parse(ingested_at) > start - REPORT_HOLDS_MS)
    const [last] = bans

    if (!last) return []
    const earlier = before?.get(key)

    if (earlier && earlier.start === start && earlier.end === end && earlier.attack.open === open.has(key) && sameList(earlier.reports, group)) {
      now.set(key, earlier)

      return [earlier.attack]
    }

    const rates = bans.flatMap(({ bps }) => (bps === null ? [] : [bps]))
    const drawn = ratesOf(bans, times)

    const attack: Attack = {
      key, address: last.victim_ip, vector: last.vector, times, ...drawn, isUnrated: rates.length === 0 || (drawn.unrated.at(-1) ?? false), last,
      recent: group.slice(0, 6),
      detectors: [...new Set(bans.map(({ source }) => source))].toSorted(),
      peak: rates.length > 0 ? rates.reduce((highest, bps) => Math.max(highest, bps)) : null,
      reports: bans.length,
      open: open.has(key),
    }

    now.set(key, { start, end, reports: group, attack })

    return [attack]
  })

  return { span: [start, end], shortened, attacks }
}

export const rateNow = (attack: Attack | null | undefined) => attack?.bps.at(-1) ?? 0

/* The colors of the chart --------------------------------------------------- */

const SLOTS = [0, 1, 2, 3]

/** One of the four colors, or null for the attacks that share gray. */
export type Slot = number | null

export const slotColor = (slot: Slot) => (slot === null ? "var(--series-other)" : `var(--series-${slot + 1})`)

type Sized = Pick<Attack, "key" | "open" | "peak">

/** An attack takes the color of a smaller one only when it is this much larger, so colors rarely change. */
const CLEARLY_LARGER = 2

/**
 * The largest attacks get the four colors. An attack keeps its color while it
 * lasts. One that is over gives it up when an open one needs it, and so does a
 * small one for a much larger one.
 */
export function assignSlots(held: ReadonlyMap<string, number>, attacks: Sized[]): Map<string, number> {
  const known = new Map(attacks.map((attack) => [attack.key, attack]))
  const slots = new Map([...held].filter(([key]) => known.has(key)))
  const size = (key: string) => known.get(key)?.peak ?? 0

  // What is over comes first in the line of those that give up their color, then the smallest.
  const order = attacks.toSorted((a, b) => Number(b.open) - Number(a.open) || size(b.key) - size(a.key))
  const place = new Map(order.map(({ key }, index) => [key, index]))

  for (const { key, open } of order) {
    if (slots.has(key)) continue
    const taken = new Set(slots.values())
    const free = SLOTS.find((slot) => !taken.has(slot))

    if (free !== undefined) {
      slots.set(key, free)
      continue
    }

    const [last, slot] = [...slots].reduce((a, b) => ((place.get(a[0]) ?? 0) > (place.get(b[0]) ?? 0) ? a : b))

    // The attacks after this one are smaller, so they get no color either.
    if (!open || (known.get(last)?.open && size(key) < CLEARLY_LARGER * Math.max(1, size(last)))) break
    slots.delete(last)
    slots.set(key, slot)
  }

  return slots
}
