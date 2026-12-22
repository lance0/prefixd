import { describe, expect, it } from "vitest"
import type { Event } from "@/lib/api"
import { assignSlots, attackRates, MINUTE, rateNow, type Attack } from "@/lib/attack-rates"
import { highestTotal, markersOf, seriesOf, stack } from "@/lib/rates-chart"
import { ENDED, ruleRow, type RuleRow } from "@/lib/rule-row"

const end = Date.parse("2026-12-22T12:00:00Z")
const HOUR = 60 * MINUTE

/** `ago` in minutes. */
function report(victim_ip: string, ago: number, bps: number | null, overrides: Partial<Event> = {}): Event {
  const at = new Date(end - ago * MINUTE).toISOString()

  return {
    event_id: `${victim_ip}-${ago}`, external_event_id: null, source: "edge-sflow", event_timestamp: at, ingested_at: at, victim_ip, vector: "udp_flood",
    action: "ban", protocol: 17, bps, pps: null, top_dst_ports_json: "[]", confidence: 0.8, outcome: "extended", ...overrides,
  }
}

const page = (events: Event[], has_more = false) => ({ events, has_more })

describe("the reported rate of each attack", () => {
  it("holds the highest report of the last two minutes and is 0 only where nothing was reported", () => {
    const { attacks: [attack], shortened } = attackRates(page([report("203.0.113.1", 10, 5e9), report("203.0.113.1", 10.5, 8e9), report("203.0.113.1", 70, 1e9)]), end, HOUR)
    const at = (ago: number) => attack.points.find(({ t }) => t === end - ago * MINUTE)?.bps

    expect(shortened).toBe(false)
    expect([at(11), at(10), at(9), at(8)]).toEqual([0, 8e9, 8e9, 0])
    expect(attack.peak).toBe(8e9)
  })

  it("begins where the loaded reports begin, and says so, instead of drawing zero", () => {
    const partial = attackRates(page([report("203.0.113.1", 1, 5e9), report("203.0.113.1", 20, 5e9)], true), end, HOUR)
    expect(partial).toMatchObject({ shortened: true, span: [end - 20 * MINUTE, end] })
    expect(partial.attacks[0].points[0].t).toBe(end - 20 * MINUTE)

    // The same reports answer a shorter window in full.
    expect(attackRates(page([report("203.0.113.1", 1, 5e9), report("203.0.113.1", 20, 5e9)], true), end, 15 * MINUTE)).toMatchObject({ shortened: false, span: [end - 15 * MINUTE, end] })
  })

  it("keeps a report without a rate apart from a rate of zero", () => {
    const { attacks } = attackRates(page([report("203.0.113.1", 1, null), report("203.0.113.2", 1, 0)]), end, HOUR)
    expect(attacks.map(({ peak }) => peak)).toEqual([null, 0])
    expect(seriesOf(attacks, () => 0).map(({ label }) => label)).toEqual(["203.0.113.2"])
  })

  it("is open until a detector calls it off, and not for an attack that was only called off", () => {
    const { attacks } = attackRates(page([
      report("203.0.113.1", 1, null, { action: "unban", event_id: "off" }), report("203.0.113.1", 5, 1e9),
      report("203.0.113.2", 1, null, { action: "unban" }), report("203.0.113.3", 5, 1e9),
    ]), end, HOUR)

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
    expect(markers.every((marker) => marker.rows.every((row) => Math.abs(row.start - marker.t) <= gap))).toBe(true)
    // Only the edge, where a marker would be cut off, has none.
    expect(markers.flatMap((marker) => marker.rows).length).toBeGreaterThanOrEqual(58)
    expect(Math.max(...times)).toBeLessThanOrEqual(end - gap / 3)
  })

  it("do not move while the chart does", () => {
    const later = markersOf(rows, [end - HOUR + MINUTE, end + MINUTE], gap)
    expect(later.slice(2, -2).map(({ t }) => t)).toEqual(markers.slice(2, -2).map(({ t }) => t))
  })
})

describe("the stacked chart", () => {
  it("adds the attacks without a color together", () => {
    const { attacks } = attackRates(page([report("203.0.113.1", 1, 3), report("203.0.113.2", 1, 4), report("203.0.113.3", 1, 5)]), end, HOUR)
    const slotOf = ({ key }: Pick<Attack, "key">) => (key.startsWith("203.0.113.1") ? 0 : null)

    expect(stack(attacks, slotOf).at(-1)).toMatchObject({ s0: 3, other: 9, total: 12 })
    expect(seriesOf(attacks, slotOf).map(({ label }) => label)).toEqual(["203.0.113.1", "2 more"])
    expect(highestTotal(attacks)).toBe(12)
    expect(attacks.map(rateNow)).toEqual([3, 4, 5])
  })
})
