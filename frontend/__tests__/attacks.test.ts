import { describe, expect, it } from "vitest"
import type { Event, SignalGroup } from "@/lib/api"
import { madeByDetector, nowTitle, reportedWithoutRule, waitingAttack, type NowRow } from "@/lib/attacks"
import type { CorroborationRequirement } from "@/lib/corroboration"

const now = Date.parse("2026-12-01T12:00:00Z")
const at = (seconds: number) => new Date(now + seconds * 1000).toISOString()

const group: SignalGroup = {
  group_id: "group-1", victim_ip: "198.51.100.40", vector: "udp_flood", created_at: at(-60), window_expires_at: at(240),
  derived_confidence: 0.8, source_count: 1, status: "open", corroboration_met: false, playbook_name: "udp_flood_large",
}

const event: Event = {
  event_id: "event-1", external_event_id: null, source: "edge-sflow", event_timestamp: at(-9), ingested_at: at(-9),
  victim_ip: "198.51.100.40", vector: "udp_flood", protocol: 17, bps: 7_200_000_000, pps: null, top_dst_ports_json: "[]",
  confidence: 0.8, outcome: "awaiting_corroboration", outcome_reason: "No mitigation: 1 distinct source; minimum 2.",
}

const two: CorroborationRequirement = { kind: "known", minSources: 2, confidenceThreshold: 0.5 }

function waiting(overrides: Partial<SignalGroup> = {}, options: Partial<Parameters<typeof waitingAttack>[1]> = {}) {
  const found = waitingAttack({ ...group, ...overrides }, { requirement: two, events: [event], liveRules: [], now, ...options })

  return found && `${found.problem} ${found.detail}`
}

describe("a waiting attack", () => {
  it("says what is missing and who has reported", () => {
    expect(waiting()).toBe("Waiting for a second detector. This playbook needs 2. Only edge-sflow has reported it.")
    expect(waiting({}, { requirement: { ...two, minSources: 3 } })).toContain("Waiting for 2 more detectors.")
    expect(waiting({ source_count: 2 }, { requirement: { ...two, minSources: 3 } })).toBe("Waiting for one more detector. This playbook needs 3. Two detectors have reported it.")
  })

  it("names confidence when that is what is missing", () => {
    const requirement = { ...two, minSources: 1, confidenceThreshold: 0.9 }
    expect(waiting({}, { requirement })).toBe("Waiting for more confidence. The confidence is 0.80; this playbook needs 0.90. Only edge-sflow has reported it.")
  })

  it("gives no number when it is not known", () => {
    expect(waiting({}, { requirement: { kind: "unknown" } })).toBe("Waiting for another detector. The number needed is not known here. Only edge-sflow has reported it.")
  })

  it("stays when its report is not among the loaded ones", () => {
    expect(waiting({}, { events: [] })).toBe("Waiting for a second detector. This playbook needs 2. One detector has reported it.")
  })

  it.each<[string, Partial<SignalGroup>, Partial<Parameters<typeof waitingAttack>[1]>]>([
    ["the group has expired", { status: "expired" }, {}],
    ["the group is resolved", { status: "resolved" }, {}],
    ["the window has ended", { window_expires_at: at(0) }, {}],
    ["the window cannot be read", { window_expires_at: "" }, {}],
    ["corroboration is met", { corroboration_met: true }, {}],
    ["correlation is off", {}, { requirement: { kind: "correlation_off" } }],
    ["the latest report had another outcome", {}, { events: [event, { ...event, event_id: "event-2", ingested_at: at(-1), outcome: "safelisted" }] }],
    ["the attack still has a rule", {}, { liveRules: [{ victim_ip: "198.51.100.40", vector: "udp_flood" }] }],
  ])("does not wait when %s", (_name, overrides, options) => {
    expect(waiting(overrides, options)).toBeNull()
  })

  it("is not answered by a report or a rule for another attack", () => {
    expect(waiting({}, { events: [event, { ...event, vector: "syn_flood", ingested_at: at(-1), outcome: "mitigated" }], liveRules: [{ victim_ip: "198.51.100.40", vector: "syn_flood" }] })).not.toBeNull()
  })
})

describe("reports without a rule", () => {
  const without = (...events: Partial<Event>[]) => [...reportedWithoutRule(events.map((entry) => ({ ...event, ...entry })), new Set(["203.0.113.10"]), now)]

  it("finds attacks that paused automation or a refusal left without a rule", () => {
    for (const outcome of ["paused", "guardrail_rejected", "no_playbook", "failed", "safelisted"] as const) expect(without({ outcome })).toEqual(["198.51.100.40"])
  })

  it("skips old reports, ended attacks, unknown outcomes and addresses with a rule", () => {
    expect(without({ outcome: "paused", ingested_at: at(-901) })).toEqual([])
    expect(without({ outcome: "paused", ingested_at: at(-20) }, { outcome: "no_active_mitigation" })).toEqual([])
    expect(without({ outcome: undefined }, { outcome: "not_recorded", vector: "syn_flood" })).toEqual([])
    expect(without({ outcome: "paused", victim_ip: "203.0.113.10" })).toEqual([])
  })
})

describe("the title of the Now page", () => {
  const row = (address: number, overrides: Partial<NowRow> = {}): NowRow => ({ address: `203.0.113.${address}`, detected: true, group: "held", ...overrides })
  const rows = (count: number, overrides: Partial<NowRow> = {}) => Array.from({ length: count }, (_, index) => row(index + 1, overrides))
  const need = { group: "needs_you" } as const
  const manual = { detected: false } as const
  const current = (list: NowRow[], withoutRule: string[] = [], reportsKnown = true) => nowTitle({ state: "current", rows: list, withoutRule: new Set(withoutRule), reportsKnown })

  it.each<[string, string]>([
    ["Loading.", nowTitle({ state: "loading" })],
    ["The rules could not be loaded.", nowTitle({ state: "failed" })],
    ["Last known at 16:41. Attacks were reported on 6 addresses.", nowTitle({ state: "stale", at: "16:41", rows: rows(6, { group: "stale" }) })],
    ["Last known at 16:41. No rule from a detector was active.", nowTitle({ state: "stale", at: "16:41", rows: [] })],
    ["Attacks reported on 8 addresses.", current(rows(8))],
    ["An attack is reported on 1 address.", current([row(1), row(1)])],
    ["Attacks reported on 8 addresses. Two need you.", current([...rows(6), row(7, need), row(8, need)])],
    ["Attacks reported on 8 addresses. One needs you.", current([...rows(7), row(8, need), row(8, need)])],
    ["All 24 need you.", current(rows(24, need)).replace("Attacks reported on 24 addresses. ", "")],
    ["Attacks reported on 2 addresses. Two need you.", current([row(1), row(2, need), row(3, { ...need, ...manual })])],
    ["No attacks reported. 2 rules added by hand are active.", current(rows(2, manual))],
    ["No attacks reported. One rule needs you.", current([row(1, { ...need, ...manual })])],
    ["No attacks reported. One rule needs you.", current([row(1, { ...need, ...manual }), row(2, manual)])],
    ["No attacks reported.", current([])],
    ["No attacks reported.", current(rows(2, { group: "ended" }))],
  ])("%s", (title, found) => {
    expect(found).toBe(title)
  })

  it("does not deny attacks that got no rule", () => {
    expect(current([], ["198.51.100.40"])).toBe("An attack is reported on 1 address. No rule was added.")
    expect(current(rows(2), ["198.51.100.40"])).toBe("Attacks reported on 3 addresses. One has no rule.")
  })

  it("does not deny attacks when the reports could not be read", () => {
    expect(current([], [], false)).toBe("Whether attacks are reported is unknown.")
    expect(current(rows(3), [], false)).toBe("Attacks reported on at least 3 addresses.")
  })

  it("tells a detector's rule from one added by hand", () => {
    expect(madeByDetector({ policy_decision: null, correlation: null })).toBe(false)
    expect(madeByDetector({ policy_decision: { status: "unreadable" } })).toBe(true)
    expect(madeByDetector({ correlation: { signal_group_id: "group-1", derived_confidence: 1, source_count: 2, corroboration_met: true } })).toBe(true)
  })
})
