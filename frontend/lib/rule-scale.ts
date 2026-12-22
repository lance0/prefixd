const MINUTE = 60_000

/** The lines of one list share one of these scales, so the list reads as a timeline. */
export const SCALES = [30 * MINUTE, 180 * MINUTE, 1440 * MINUTE] as const

export type Scale = (typeof SCALES)[number]

/**
 * The smallest scale in which at least three quarters of the rules fit. Pass the
 * scale on screen as `held` while the pointer or focus is in the list, so the
 * lines do not jump under it. Rules without a readable future end have no line.
 */
export function chooseScale(ends: number[], now: number, held?: Scale): Scale {
  if (held !== undefined) return held
  const ahead = ends.filter((end) => end > now)

  return SCALES.find((scale) => ahead.filter((end) => end - now <= scale).length * 4 >= ahead.length * 3) ?? SCALES[2]
}

/** Width in percent and whether the rule outlasts the scale; null without a readable future end. */
export function lineWidth(end: number, now: number, scale: Scale): { percent: number; over: boolean } | null {
  const left = end - now

  if (!(left > 0)) return null

  return { percent: Math.min(100, (left / scale) * 100), over: left > scale }
}

/** The four labels of the axis: now, one third, two thirds and the full scale. */
export function axisLabels(scale: Scale): string[] {
  const third = scale / 3 / MINUTE

  return ["now", ...[third, 2 * third, 3 * third].map((minutes) => (minutes < 90 ? `${minutes}\u00a0min` : `${minutes / 60}\u00a0h`))]
}

interface Ending {
  id: string
  /** Epoch milliseconds; NaN when the stored end cannot be read. */
  end: number
}

function compareEnds(a: Ending, b: Ending): number {
  const [left, right] = [a.end, b.end].map((end) => (Number.isNaN(end) ? Infinity : end))

  if (left !== right) return left < right ? -1 : 1

  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0
}

/**
 * Soonest to end first; an unreadable end sorts last. Pass the ids on screen as
 * `held` while the pointer or focus is in the list: rows then keep their places
 * and a new one goes in before the first row that ends after it.
 */
export function orderByEnd<T extends Ending>(rows: T[], held?: string[]): T[] {
  const sorted = [...rows].sort(compareEnds)

  if (!held) return sorted
  const byId = new Map(sorted.map((row) => [row.id, row]))
  const ordered: T[] = []

  for (const id of held) {
    const row = byId.get(id)

    if (row) ordered.push(row)
    byId.delete(id)
  }

  for (const row of byId.values()) {
    const place = ordered.findIndex((other) => compareEnds(row, other) < 0)
    ordered.splice(place === -1 ? ordered.length : place, 0, row)
  }

  return ordered
}
