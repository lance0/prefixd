import { MINUTE, slotColor, type Attack, type Slot } from "./attack-rates"
import { vectorName, type RuleRow } from "./rule-row"

// What the chart draws.

type SeriesKey = "s0" | "s1" | "s2" | "s3" | "other"

/** `reported`: there is a report. `unrated`: at least one attack was reported, but not with a rate. */
export type Point = { t: number; total: number; reported: boolean; unrated: boolean } & Record<SeriesKey, number>

export interface Series {
  key: SeriesKey
  label: string
  detail: string
  color: string
}

const KEYS = ["s0", "s1", "s2", "s3"] as const

const keyOf = (slot: Slot): SeriesKey => (slot === null ? "other" : KEYS[slot])

export type SlotOf = (attack: Pick<Attack, "key">) => Slot

/** One entry per color on the chart, in the order they are stacked. */
export function seriesOf(attacks: Attack[], slotOf: SlotOf): Series[] {
  const drawn = attacks.filter(({ peak }) => peak !== null)

  const own = drawn.flatMap((attack): (Series & { slot: number })[] => {
    const slot = slotOf(attack)

    return slot === null ? [] : [{ slot, key: KEYS[slot], label: attack.address, detail: vectorName(attack.vector), color: slotColor(slot) }]
  }).toSorted((a, b) => a.slot - b.slot)

  const others = drawn.length - own.length

  return others > 0 ? [...own, { key: "other", label: `${others} more`, detail: "", color: slotColor(null) }] : own
}

/** The rates of all attacks at each time, those without a color added together. */
export function stack(attacks: Attack[], slotOf: SlotOf): Point[] {
  const rows = (attacks[0]?.times ?? []).map((t): Point => ({ t, total: 0, reported: false, unrated: false, s0: 0, s1: 0, s2: 0, s3: 0, other: 0 }))

  for (const attack of attacks) {
    const key = keyOf(slotOf(attack))

    attack.bps.forEach((bps, index) => {
      rows[index][key] += bps
      rows[index].total += bps
    })
    attack.reported.forEach((is, index) => { rows[index].reported ||= is })
    attack.unrated.forEach((is, index) => { rows[index].unrated ||= is })
  }

  return rows
}

/** An area between two lines. */
export interface Layer {
  key: string
  color: string
  low: number[]
  high: number[]
}

/** The series on top of each other, the first one at the top. */
export function layersOf(points: Point[], series: Series[]): Layer[] {
  let low = points.map(() => 0)

  return series.toReversed().map(({ key, color }) => {
    const below = low
    low = below.map((value, index) => value + points[index][key])

    return { key, color, low: below, high: low }
  })
}

/** Round rates from 0 to at least the highest one, about four of them. */
export function rateTicks(highest: number): number[] {
  const least = Math.max(1, highest) / 3
  const power = 10 ** Math.floor(Math.log10(least))
  const step = ([1, 2, 2.5, 5].find((factor) => factor * power >= least) ?? 10) * power

  return Array.from({ length: Math.ceil(Math.max(1, highest) / step) + 1 }, (_, index) => index * step)
}

/** Round times inside the span, so that no label hangs over an edge. */
export function clockTicks([start, end]: readonly [number, number], minutes = 10): number[] {
  const step = (end - start <= 20 * MINUTE ? 5 : minutes) * MINUTE
  const margin = (end - start) / 22
  const ticks: number[] = []

  for (let t = Math.ceil((start + margin) / step) * step; t <= end - margin; t += step) ticks.push(t)

  return ticks
}

export interface Marker {
  t: number
  rows: RuleRow[]
}

/**
 * Where rules were added. Rules of the same few minutes share a marker, at about
 * their middle but always clear of the next one. The minutes are those of the
 * clock, so a marker does not move while the chart does.
 */
export function markersOf(rows: RuleRow[], [start, end]: readonly [number, number], gap: number): Marker[] {
  const groups = new Map<number, RuleRow[]>()
  // The newest rules join the marker before them until there is room for their own.
  const latest = Math.floor((end - gap / 3) / gap - 0.5)

  // Not at the very edges, where a marker would be cut off.
  for (const row of rows.toSorted((a, b) => a.start - b.start)) {
    if (row.start < start + gap / 3 || row.start > end) continue
    const place = Math.min(latest, Math.floor(row.start / gap))
    const same = groups.get(place)

    if (same) same.push(row)
    else groups.set(place, [row])
  }

  return Array.from(groups, ([place, same]) => {
    const middle = same.reduce((sum, row) => sum + row.start, 0) / same.length
    const center = (place + 0.5) * gap

    return { t: Math.min(end - gap / 3, center + gap / 5, Math.max(center - gap / 5, middle)), rows: same }
  })
}

/** Of all attacks together, at the same times. */
export function highestTotal(attacks: Attack[]): number {
  const totals = (attacks[0]?.times ?? []).map(() => 0)

  for (const { bps } of attacks) bps.forEach((rate, index) => { totals[index] += rate })

  return Math.max(0, ...totals)
}
