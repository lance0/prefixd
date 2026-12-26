import { describe, expect, it } from "vitest"
import type { Event, Mitigation } from "@/lib/api"
import { assignSlots, attackRates, MINUTE, rateNow, type Attack } from "@/lib/attack-rates"
import { highestTotal, layersOf, markersOf, rateTicks, seriesOf, stack } from "@/lib/rates-chart"
import { ENDED, ruleRow, type RuleRow } from "@/lib/rule-row"

const end = Date.parse("2026-12-22T12:00:00Z")
const HOUR = 60 * MINUTE

/** `ago` in minutes. */
function report(victim_ip: string, ago: number, bps: number | null, overrides: Partial<Event> = {}): Event {
  const at = new Date(end - ago * MINUTE).toISOString()

  return {
    event_id: `${victim_ip}-${ago}`, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at, ingested_at: at, victim_ip, vector: "udp_flood",
    action: "ban", protocol: 17, bps, pps: null, top_dst_ports_json: "[]", confidence: 0.8, outcome: "extended", ...overrides,
  }
}

const page = (events: Event[], has_more = false) => ({ events, has_more })

describe("the reported rate of each attack", () => {
  it("keeps an attack that the controller holds open, also when its report is older than the hour", () => {
    const [recent, old] = [report("203.0.113.1", 40, 5e9), report("203.0.113.2", 150, 4e9)]
    const { attacks } = attackRates(page([recent, report("203.0.113.3", 40, 1e9)]), end, HOUR, [recent, old])
    expect(attacks.map(({ address, open }) => [address, open])).toEqual([["203.0.113.1", true], ["203.0.113.3", false], ["203.0.113.2", true]])
    // What was reported before the hour is not a rate of this hour.
    expect(attacks[2]).toMatchObject({ last: old, peak: null, reports: 0, isUnrated: true, detectors: [old.source] })
    expect(Math.max(...attacks[2].bps)).toBe(0)
  })

  it("knows the rules of its open reports, also when only what the controller holds open changes", () => {
    const old = report("203.0.113.1", 40, 5e9, { outcome_mitigation_ids: ["old"] })
    const reports = page([report("203.0.113.1", 1, 1e9, { source: "other", outcome: "paused" }), old])
    const { attacks: [without] } = attackRates(reports, end, HOUR, [])
    const { attacks: [held] } = attackRates(reports, end, HOUR, [old])
    expect(without).toMatchObject({ open: true, rules: [], everyRule: ["old"] })
    expect(held).toMatchObject({ open: true, rules: ["old"], everyRule: ["old"] })
  })

  it("finds the attack of a rule by its kind, then by the reports: an open one first, then the highest rate", () => {
    const named = (vector: string, ids: string[], ago: number, bps: number) => report("203.0.113.1", ago, bps, { event_id: vector, vector, outcome_mitigation_ids: ids })
    const { attackOf } = attackRates(page([
      named("ntp", ["hand", "own"], 1, 1e9), named("dns", ["hand"], 1, 3e9), named("syn_flood", ["hand"], 1, 2e9), named("icmp_flood", ["hand", "past"], 30, 9e9),
    ]), end, HOUR, [])
    // SAFETY: it reads only these fields.
    const vectorOf = (mitigation_id: string, vector = "unknown") => attackOf({ mitigation_id, vector, victim_ip: "203.0.113.1", pop: "iad1" } as Mitigation)?.vector ?? null
    expect([vectorOf("hand"), vectorOf("own"), vectorOf("own", "syn_flood"), vectorOf("past"), vectorOf("none")]).toEqual(["dns", "ntp", "syn_flood", "icmp_flood", null])
  })

  it("holds the highest report of the last two minutes and is 0 only where nothing was reported", () => {
    const { attacks: [attack], shortened } = attackRates(page([report("203.0.113.1", 10, 5e9), report("203.0.113.1", 10.5, 8e9), report("203.0.113.1", 70, 1e9)]), end, HOUR, [])
    const at = (ago: number) => attack.bps[attack.times.indexOf(end - ago * MINUTE)]

    expect(shortened).toBe(false)
    expect([at(11), at(10), at(9), at(8)]).toEqual([0, 8e9, 8e9, 0])
    expect(attack.peak).toBe(8e9)
  })

  it("does not take a report without a rate for a rate of zero", () => {
    const { attacks: [attack] } = attackRates(page([report("203.0.113.1", 0.5, null), report("203.0.113.1", 10, 5e9)]), end, HOUR, [])
    expect(attack).toMatchObject({ peak: 5e9, isUnrated: true })
    expect([attack.unrated.at(-1), attack.unrated[attack.times.indexOf(end - 9 * MINUTE)], attack.unrated[0]]).toEqual([true, false, false])
    expect(stack([attack], () => 0).at(-1)).toMatchObject({ total: 0, unrated: true })
  })

  it("has no time before now when the loaded reports do not reach back far enough", () => {
    const { span, attacks: [attack] } = attackRates(page([report("203.0.113.1", 0.1, 5e9), report("203.0.113.1", 0.2, 5e9)], true), end, HOUR, [])
    expect(span).toEqual([end, end])
    expect(attack.bps).toEqual([5e9])
  })

  it("adds up each window of the same reports", () => {
    const reports = page([report("203.0.113.1", 1, 5e9)])
    expect(attackRates(reports, end, HOUR, []).span).toEqual([end - HOUR, end])
    expect(attackRates(reports, end, 15 * MINUTE, []).span).toEqual([end - 15 * MINUTE, end])
  })

  it("begins where the loaded reports begin, and says so, instead of drawing zero", () => {
    const partial = attackRates(page([report("203.0.113.1", 1, 5e9), report("203.0.113.1", 19, 5e9), report("203.0.113.1", 20, 1e9)], true), end, HOUR, [])
    // The first point also needs the two minutes before it.
    expect(partial).toMatchObject({ shortened: true, span: [end - 18 * MINUTE, end] })
    expect(partial.attacks[0].times[0]).toBe(end - 18 * MINUTE)
    expect(partial.attacks[0].bps[0]).toBe(5e9)

    // The same reports answer a shorter window in full.
    expect(attackRates(page([report("203.0.113.1", 1, 5e9), report("203.0.113.1", 20, 5e9)], true), end, 15 * MINUTE, [])).toMatchObject({ shortened: false, span: [end - 15 * MINUTE, end] })
  })

  it("needs the reports before the first point too", () => {
    const oldest = (ago: number) => attackRates(page([report("203.0.113.1", 1, 5e9), report("203.0.113.1", ago, 5e9)], true), end, HOUR, [])
    // One that is not loaded, from 61.5 minutes ago, would still count at the first point.
    expect(oldest(61)).toMatchObject({ shortened: true, span: [end - 59 * MINUTE, end] })
    expect(oldest(62.1)).toMatchObject({ shortened: false, span: [end - HOUR, end] })
  })

  it("keeps a report without a rate apart from a rate of zero", () => {
    const { attacks } = attackRates(page([report("203.0.113.1", 1, null), report("203.0.113.2", 1, 0)]), end, HOUR, [])
    expect(attacks.map(({ peak }) => peak)).toEqual([null, 0])
    expect(seriesOf(attacks, () => 0).map(({ label }) => label)).toEqual(["203.0.113.2"])
  })

  it("is open until a detector calls it off, and not for an attack that was only called off", () => {
    const { attacks } = attackRates(page([
      report("203.0.113.1", 1, null, { action: "unban", event_id: "off" }), report("203.0.113.1", 5, 1e9),
      report("203.0.113.2", 1, null, { action: "unban" }), report("203.0.113.3", 5, 1e9),
    ]), end, HOUR, [])

    expect(attacks.map(({ address, open }) => [address, open])).toEqual([["203.0.113.1", false], ["203.0.113.3", true]])
  })
})

const sized = (key: string, peak: number, open = true): Pick<Attack, "key" | "open" | "peak"> => ({ key, peak, open })

describe("the colors of the attacks", () => {
  const four = [sized("a", 40), sized("b", 30), sized("c", 20), sized("d", 10)]
  const first = assignSlots(new Map(), four)

  it("keeps a color while the attack lasts, and gives none to a slightly larger one", () => {
    const next = assignSlots(first, [sized("e", 19), ...four])
    expect(Object.fromEntries(first)).toEqual({ a: 0, b: 1, c: 2, d: 3 })
    expect(next).toEqual(first)
  })

  it("moves a color to a much larger attack, and from an attack that is over", () => {
    expect(assignSlots(first, [...four, sized("e", 21)]).get("e")).toBe(3)
    expect(assignSlots(first, [sized("a", 40, false), ...four.slice(1), sized("e", 1)]).get("e")).toBe(0)
    expect(assignSlots(first, [...four, sized("e", 99, false)]).has("e")).toBe(false)
  })
})

function rule(id: string, minutesAgo: number): RuleRow {
  const at = new Date(end - minutesAgo * MINUTE).toISOString()

  return ruleRow({
    mitigation_id: id, scope_hash: id, status: "expired", customer_id: null, service_id: null, pop: "iad1", victim_ip: "203.0.113.1", vector: "udp_flood",
    action_type: "discard", rate_bps: null, dst_prefix: "203.0.113.1/32", protocol: 17, dst_ports: [53], created_at: at, updated_at: at, expires_at: at,
    withdrawn_at: null, triggering_event_id: id, last_event_id: id, reason: "", acknowledged_at: null, acknowledged_by: null,
  }, ENDED, { byAddress: new Map(), byId: new Map() })
}

describe("the markers of added rules", () => {
  const gap = 3 * MINUTE
  const rows = Array.from({ length: 60 }, (_, index) => rule(`rule-${index}`, 0.2 + index))
  const markers = markersOf(rows, [end - HOUR, end], gap)

  it("stay apart and name every rule with 60 rules in the hour", () => {
    const times = markers.map(({ t }) => t)

    expect(Math.min(...times.slice(1).map((t, index) => t - times[index]))).toBeGreaterThanOrEqual(gap * 0.6)
    expect(times.length).toBeLessThanOrEqual(21)
    expect(markers.every((marker) => marker.rows.every((row) => Math.abs(row.start - marker.t) <= gap * 1.6))).toBe(true)
    // Only the edge, where a marker would be cut off, has none.
    expect(markers.flatMap((marker) => marker.rows).length).toBeGreaterThanOrEqual(58)
    expect(Math.max(...times)).toBeLessThanOrEqual(end - gap / 3)
  })

  it("stay apart at the edge, wherever the clock stands", () => {
    for (let now = end; now < end + gap; now += 10_000) {
      const times = markersOf([...rows, rule("new", (end - now) / MINUTE + 0.1)], [now - HOUR, now], gap).map(({ t }) => t)
      expect(Math.min(...times.slice(1).map((t, index) => t - times[index]))).toBeGreaterThanOrEqual(gap * 0.6)
    }
  })

  it("do not move while the chart does", () => {
    const later = markersOf(rows, [end - HOUR + MINUTE, end + MINUTE], gap)
    expect(later.slice(2, -2).map(({ t }) => t)).toEqual(markers.slice(2, -2).map(({ t }) => t))
  })
})

describe("the stacked chart", () => {
  it("adds the attacks without a color together", () => {
    const { attacks } = attackRates(page([report("203.0.113.1", 1, 3), report("203.0.113.2", 1, 4), report("203.0.113.3", 1, 5)]), end, HOUR, [])
    const slotOf = ({ key }: Pick<Attack, "key">) => (key.startsWith("203.0.113.1") ? 0 : null)

    expect(stack(attacks, slotOf).at(-1)).toMatchObject({ s0: 3, other: 9, total: 12 })
    expect(seriesOf(attacks, slotOf).map(({ label }) => label)).toEqual(["203.0.113.1", "2 more"])
    expect(highestTotal(attacks)).toBe(12)
    expect(attacks.map(rateNow)).toEqual([3, 4, 5])
  })
})

describe("the scales of the chart", () => {
  it.each([[0, [0, 0.5, 1]], [8.8e9, [0, 5e9, 10e9]], [23.7e9, [0, 10e9, 20e9, 30e9]], [6e9, [0, 2e9, 4e9, 6e9]], [6.1e9, [0, 2.5e9, 5e9, 7.5e9]]])("ends above %d", (highest, ticks) => {
    expect(rateTicks(highest)).toEqual(ticks)
  })

  it("stacks the series so that the top line is the total", () => {
    const { attacks } = attackRates(page([report("203.0.113.1", 1, 3e9), report("203.0.113.2", 1, 1e9)]), end, HOUR, [])
    const slotOf = ({ key }: { key: string }) => (key.startsWith("203.0.113.1") ? 0 : null)
    const points = stack(attacks, slotOf)
    const layers = layersOf(points, seriesOf(attacks, slotOf))
    expect(layers.map(({ key, low, high }) => [key, low.at(-1), high.at(-1)])).toEqual([["other", 0, 1e9], ["s0", 1e9, 4e9]])
    expect(points.at(-1)?.total).toBe(4e9)
  })
})
