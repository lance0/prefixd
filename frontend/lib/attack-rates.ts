import type { Event, Mitigation } from "./api"
import { attackKey, openReports, reportsCover, type ReportPage } from "./attacks"

export const MINUTE = 60_000

/** A point has the highest rate that was reported in this time before it. */
export const REPORT_HOLDS_MS = 2 * MINUTE

/** One attack: the reports for one address and one kind of traffic. */
export interface Attack {
  key: string
  address: string
  vector: string
  /** The location that it was reported to. */
  pop: string | null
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
  /** The latest report that is not a call-off. It can be older than the window when the controller holds the attack open. */
  last: Event
  /** The latest reports, newest first. */
  recent: Event[]
  detectors: string[]
  /** The highest reported rate, or null when no report had one. */
  peak: number | null
  /** How many reports there are in the window. */
  reports: number
  /** As `openReports` says. */
  open: boolean
  /** The IDs of the rules that its open reports made, extended or were covered by. None when it is over. */
  rules: string[]
  /** Those of all its reports. A rule of a report that is over need not cover what is reported now. */
  everyRule: string[]
}

export interface AttackRates {
  /** The first and the last point. They are the same when too little is loaded to know a time before now. */
  span: [number, number]
  /** The loaded reports do not reach back over the whole window, so the span is shorter than it. */
  shortened: boolean
  attacks: Attack[]
  /** The attack that a rule is or was there for. */
  attackOf: (rule: Mitigation) => Attack | null
}

export { attackKey }

/**
 * Finds the attack that a rule is there for. The reports name their rule. A rule that was added
 * by hand has no kind of attack, so its own fields do not find one. Of more than one, it is an
 * open one with the highest rate.
 */
function finderOf(attacks: Attack[]): AttackRates["attackOf"] {
  const byKey = new Map(attacks.map((attack) => [attack.key, attack]))
  const byRule = new Map<string, Attack>()

  for (const attack of attacks.toSorted((a, b) => Number(b.open) - Number(a.open) || rateNow(b) - rateNow(a))) {
    for (const id of attack.everyRule) if (!byRule.has(id)) byRule.set(id, attack)
  }

  return (rule) => byKey.get(attackKey(rule)) ?? byRule.get(rule.mitigation_id) ?? null
}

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
  open: Event[]
  attack: Attack
}

/**
 * The last attacks of each window, by key. An attack without news keeps its
 * object, so nothing about it is drawn again. Only the last ones, because an
 * open page adds up for days.
 */
const built = new Map<number, Map<string, Built>>()

const NO_EVENTS: Event[] = []

const rulesOf = (reports: Event[]) => [...new Set(reports.flatMap(({ action, outcome_mitigation_ids: ids }) => (action === "ban" && ids ? ids : [])))]

/** The last result for each window, since more than one part of a page asks for the same. */
const results = new WeakMap<ReportPage, Map<number, { held: Event[]; rates: AttackRates }>>()

const sameList = <T>(a: T[], b: T[]) => a.length === b.length && a.every((item, index) => item === b[index])

/**
 * The reported rate of every attack over the window that ends at `end`. Where the
 * loaded reports begin later than the window, the span begins there too: a time
 * without data must not look like a time without attacks. `held` is as for `openReports`.
 */
export function attackRates(page: ReportPage, end: number, windowMs: number, held: Event[]): AttackRates {
  const last = results.get(page)?.get(windowMs)

  if (last?.rates.span[1] === end && last.held === held) return last.rates
  const rates = addUp(page, end, windowMs, held)
  results.set(page, (results.get(page) ?? new Map<number, { held: Event[]; rates: AttackRates }>()).set(windowMs, { held, rates }))

  return rates
}

function addUp(page: ReportPage, end: number, windowMs: number, held: Event[]): AttackRates {
  const wanted = end - windowMs
  // A point looks back, so the first one also needs the reports before it.
  const shortened = !reportsCover(page, wanted - REPORT_HOLDS_MS)
  const oldest = page.events.at(-1)
  const start = shortened && oldest ? Math.min(end, Date.parse(oldest.ingested_at) + REPORT_HOLDS_MS) : wanted
  const times = timesOf(start, end)
  const groups = new Map<string, Event[]>()

  const loaded = new Set(page.events.map(({ event_id }) => event_id))
  // Newest first, as the page. What is held and not on it is older than the page, apart from the last seconds.
  const all = held.every(({ event_id }) => loaded.has(event_id))
    ? page.events
    : [...page.events, ...held.filter(({ event_id }) => !loaded.has(event_id))].toSorted((a, b) => Date.parse(b.ingested_at) - Date.parse(a.ingested_at))

  for (const event of all) {
    const key = attackKey(event)
    const same = groups.get(key)

    if (same) same.push(event)
    else groups.set(key, [event])
  }

  const openOf = Map.groupBy(openReports(page.events, end, held), attackKey)
  const before = built.get(windowMs)
  const now = new Map<string, Built>()
  built.set(windowMs, now)

  const attacks = Array.from(groups).flatMap(([key, group]): Attack[] => {
    const open = openOf.get(key) ?? NO_EVENTS
    // The first point looks back too.
    const bans = group.filter(({ action, ingested_at }) => action === "ban" && Date.parse(ingested_at) > start - REPORT_HOLDS_MS)
    // An open attack stays, however long ago it was reported.
    const last = bans[0] ?? (open.length > 0 ? group.find(({ action }) => action === "ban") : undefined)

    if (!last) return []
    const earlier = before?.get(key)

    if (earlier && earlier.start === start && earlier.end === end && sameList(earlier.open, open) && sameList(earlier.reports, group)) {
      now.set(key, earlier)

      return [earlier.attack]
    }

    const rates = bans.flatMap(({ bps }) => (bps === null ? [] : [bps]))
    const drawn = ratesOf(bans, times)

    const attack: Attack = {
      key, address: last.victim_ip, vector: last.vector, pop: last.pop, times, ...drawn, isUnrated: rates.length === 0 || (drawn.unrated.at(-1) ?? false), last,
      recent: group.slice(0, 6),
      detectors: [...new Set((bans.length > 0 ? bans : [last]).map(({ source }) => source))].toSorted(),
      peak: rates.length > 0 ? rates.reduce((highest, bps) => Math.max(highest, bps)) : null,
      reports: bans.length,
      open: open.length > 0,
      rules: rulesOf(open),
      everyRule: rulesOf(group),
    }

    now.set(key, { start, end, reports: group, open, attack })

    return [attack]
  })

  return { span: [start, end], shortened, attacks, attackOf: finderOf(attacks) }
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
