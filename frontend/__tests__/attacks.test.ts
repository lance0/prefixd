import { describe, expect, it } from "vitest"
import { EVENT_OUTCOMES, type Event, type SignalGroup } from "@/lib/api"
import { countAttacks, needWords, nowTitle, placeOf, reportedAttacks, refusedAttacks, reportsCover, ruleIsDue, ruleOrigin, sendingAttacks, waitingAttack, waitingPlaceOf, type NowRow } from "@/lib/attacks"
import { noRuleWords } from "@/lib/rule-row"
import type { CorroborationRequirement } from "@/lib/corroboration"

const now = Date.parse("2026-12-01T12:00:00Z")
const at = (seconds: number) => new Date(now + seconds * 1000).toISOString()

const group: SignalGroup = {
  group_id: "group-1", victim_ip: "198.51.100.40", vector: "udp_flood", created_at: at(-60), window_expires_at: at(240),
  derived_confidence: 0.8, source_count: 1, status: "open", corroboration_met: false, playbook_name: "udp_flood_large", primary_dimensions: { pops: ["iad1"] },
}

const event: Event = {
  event_id: "event-1", external_event_id: null, pop: "iad1", action: "ban", source: "edge-sflow", event_timestamp: at(-9), ingested_at: at(-9),
  victim_ip: "198.51.100.40", vector: "udp_flood", protocol: 17, bps: 7_200_000_000, pps: null, top_dst_ports_json: "[]",
  confidence: 0.8, outcome: "awaiting_corroboration", outcome_reason: "No mitigation: 1 distinct source; minimum 2.",
}

const two: CorroborationRequirement = { kind: "known", minSources: 2, confidenceThreshold: 0.5 }

function waiting(overrides: Partial<SignalGroup> = {}, options: Partial<Parameters<typeof waitingAttack>[1]> = {}) {
  const found = waitingAttack({ ...group, ...overrides }, { requirement: two, events: [event], liveRules: [], now, ...options })

  return found && `${found.problem} ${found.detail}`
}

describe("an attack that the controller holds open", () => {
  const held = (change: Partial<Event> = {}): Event => ({ ...event, source: "fastnetmon", ingested_at: at(-7200), outcome: "guardrail_rejected", ...change })
  const inNeed = (events: Event[], open: Event[], liveRules: Parameters<typeof refusedAttacks>[1] = []) => refusedAttacks(events, liveRules, now, open).map(({ event_id, pop }) => `${event_id} ${pop}`)

  it("counts whatever the age of its report", () => {
    expect([...reportedAttacks([], now, [])]).toEqual([])
    expect([...reportedAttacks([], now, [held()])]).toEqual(["198.51.100.40 udp_flood iad1"])
  })

  it("counts where it is still reported, not at the first location of its group", () => {
    const both = { ...group, primary_dimensions: { pops: ["ams1", "iad1"] } }
    const over: Event = { ...event, pop: "ams1", action: "unban", vector: "udp_flood", ingested_at: at(-3) }
    const reported = reportedAttacks([over, { ...event, pop: "ams1" }, event], now, [])
    expect(placeOf(both, reported).pop).toBe("iad1")
    expect(placeOf(both, new Set()).pop).toBe("ams1")
    expect(placeOf({ ...group, primary_dimensions: undefined }, reported).pop).toBeNull()
  })

  it("needs somebody unless it has no rule on purpose", () => {
    const outcomes = EVENT_OUTCOMES.filter((outcome) => inNeed([], [held({ outcome })]).length === 0)
    expect(outcomes.toSorted()).toEqual(["awaiting_corroboration", "no_playbook", "not_owned", "safelisted"])
  })

  it("is not settled by a later report of another detector, or by its call-off", () => {
    const later = { ...event, event_id: "later", outcome: "no_playbook" as const }
    expect(inNeed([later], [])).toEqual([])
    expect(inNeed([later], [held()])).toEqual(["event-1 iad1"])
    expect(inNeed([{ ...later, action: "unban" }], [held()])).toEqual(["event-1 iad1"])
  })

  it("has the rule of its own location only", () => {
    const { victim_ip, vector } = event
    expect(inNeed([], [held()], [{ victim_ip, vector, pop: "ams1" }])).toEqual(["event-1 iad1"])
    expect(inNeed([], [held()], [{ victim_ip, vector, pop: "iad1" }])).toEqual([])
    expect(inNeed([], [held({ outcome: "conflict" })], [{ victim_ip, vector: "syn_flood", pop: "ams1" }])).toEqual(["event-1 iad1"])
    expect(inNeed([], [held({ outcome: "conflict" })], [{ victim_ip, vector: "syn_flood", pop: "iad1" }])).toEqual([])
  })

  it("does not end with a call-off at another location", () => {
    const callOff: Event = { ...event, event_id: "end", action: "unban", pop: "ams1", ingested_at: at(-3) }
    expect([...reportedAttacks([callOff, event], now, [])]).toEqual(["198.51.100.40 udp_flood iad1"])
    expect([...reportedAttacks([{ ...callOff, pop: "iad1" }, event], now, [])]).toEqual([])
  })
})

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

  it("still waits when only another location has a rule or a report", () => {
    const { victim_ip, vector } = group
    expect(waiting({}, { liveRules: [{ victim_ip, vector, pop: "ams1" }] })).not.toBeNull()
    expect(waiting({}, { events: [{ ...event, pop: "ams1", outcome: "safelisted" }] })).not.toBeNull()
  })

  it("stays waiting while one of its locations has no rule, and names it", () => {
    const both = { ...group, primary_dimensions: { pops: ["ams1", "iad1"] } }
    const { victim_ip, vector } = group
    const atIad = { victim_ip, vector, pop: "iad1" }
    const atAms = { ...event, pop: "ams1" }
    const covered = { ...event, event_id: "covered", pop: "iad1", ingested_at: at(-1), outcome: "mitigated" as const }
    const found = waitingAttack(both, { requirement: two, events: [covered, atAms], liveRules: [atIad], now })

    expect(found?.problem).toBe("Waiting for a second detector at ams1.")
    expect(found?.places).toEqual([{ victim_ip, vector, pop: "ams1" }])
    expect(waiting(both, { events: [atAms, { ...event, event_id: "at-iad", pop: "iad1" }], liveRules: [{ victim_ip, vector, pop: "ams1" }] })).toBe("Waiting for a second detector at iad1. This playbook needs 2. Only edge-sflow has reported it.")
    expect(waiting(both, { liveRules: [{ victim_ip, vector, pop: "ams1" }, atIad] })).toBeNull()
    expect(waiting(both, { events: [atAms] })).toBe("Waiting for a second detector at ams1 and iad1. This playbook needs 2. Only edge-sflow has reported it.")
    expect(waiting({ ...group, primary_dimensions: undefined }, { liveRules: [atIad] })).toBe("Not known what this attack waits for. One detector has reported it.")
  })

  it("leaves out a location that its own latest report settled, and labels the rest", () => {
    const both = { ...group, primary_dimensions: { pops: ["ams1", "iad1", "fra1"] } }
    const events = [
      { ...event, event_id: "iad-settled", pop: "iad1", ingested_at: at(-1), outcome: "mitigated" as const },
      { ...event, event_id: "ams-waiting", pop: "ams1", ingested_at: at(-9) },
    ]

    expect(waiting(both, { events })).toBe("Waiting for a second detector at ams1 and fra1. This playbook needs 2. Only edge-sflow has reported it.")
    expect(waiting(both, { events: [...events, { ...event, event_id: "fra-no-outcome", pop: "fra1", ingested_at: at(-1), outcome: "not_recorded" }] }))
      .toBe("Not known what this attack waits for at ams1 and fra1. Only edge-sflow has reported it.")
  })

  it("counts a waiting group at a location without a rule that still reports it", () => {
    const both = { ...group, primary_dimensions: { pops: ["ams1", "iad1"] } }
    const found = waitingAttack(both, { requirement: two, events: [event], liveRules: [], now })!

    expect(waitingPlaceOf(both, found, new Set(["198.51.100.40 udp_flood iad1"])).pop).toBe("iad1")
    expect(waitingPlaceOf(both, found, new Set()).pop).toBe("ams1")
  })

  const unknown = "Not known what this attack waits for."

  it.each<[string, Partial<Event>[], string]>([
    ["its report is not among the loaded ones", [], "One detector has reported it."],
    ["its report has no outcome yet", [{ outcome: "not_recorded" }], "Only edge-sflow has reported it."],
    ["its report comes from an older controller", [{ outcome: undefined }], "Only edge-sflow has reported it."],
    ["the loaded report is from before the group", [{ ingested_at: at(-120) }], "One detector has reported it."],
    ["an earlier report was settled another way", [{ ingested_at: at(-120), outcome: "safelisted" }], "One detector has reported it."],
    ["the detector called it off", [{ action: "unban", outcome: "no_active_mitigation" }], "One detector has reported it."],
  ])("does not name a reason when %s", (_name, events, reported) => {
    expect(waiting({}, { events: events.map((change) => ({ ...event, ...change })) })).toBe(`${unknown} ${reported}`)
  })

  it("counts the report that opened the group, which is stored just before it", () => {
    expect(waiting({}, { events: [{ ...event, ingested_at: at(-61) }] })).toContain("Waiting for a second detector.")
  })

  it.each<[string, Partial<SignalGroup>, Partial<Parameters<typeof waitingAttack>[1]>]>([
    ["the group has expired", { status: "expired" }, {}],
    ["the group is resolved", { status: "resolved" }, {}],
    ["the window has ended", { window_expires_at: at(0) }, {}],
    ["the window cannot be read", { window_expires_at: "" }, {}],
    ["corroboration is met", { corroboration_met: true }, {}],
    ["correlation is off", {}, { requirement: { kind: "correlation_off" } }],
    ["the latest report had another outcome", {}, { events: [event, { ...event, event_id: "event-2", ingested_at: at(-1), outcome: "safelisted" }] }],
    ["the attack still has a rule", {}, { liveRules: [{ victim_ip: "198.51.100.40", vector: "udp_flood", pop: "iad1" }] }],
  ])("does not wait when %s", (_name, overrides, options) => {
    expect(waiting(overrides, options)).toBeNull()
  })

  it("is not answered by a report or a rule for another attack", () => {
    expect(waiting({}, { events: [event, { ...event, vector: "syn_flood", ingested_at: at(-1), outcome: "mitigated" }], liveRules: [{ victim_ip: "198.51.100.40", vector: "syn_flood", pop: "iad1" }] })).not.toBeNull()
  })
})

describe("reported addresses", () => {
  /** Newest first, as the controller lists them. */
  const addresses = (keys: Set<string>) => [...new Set([...keys].map((key) => key.split(" ")[0]))]
  const reported = (...changes: Partial<Event>[]) => addresses(reportedAttacks(changes.map((change) => ({ ...event, ...change })), now, []))
  const ban = { action: "ban", outcome: "paused", ingested_at: at(-60) } as const
  const unban = { action: "unban", outcome: "no_active_mitigation", ingested_at: at(-20) } as const
  const here = ["198.51.100.40"]

  it("counts a report whatever came of it, but not one of an address that sends the attack or an attack that had already ended", () => {
    for (const outcome of EVENT_OUTCOMES) expect(reported({ outcome }), outcome).toEqual(outcome === "outgoing_only" || outcome === "attack_already_ended" ? [] : here)
    expect(reported({ outcome: undefined })).toEqual(here)
    expect(reported({ outcome: "not_recorded" }, { ...ban, outcome: "mitigated" })).toEqual(here)
  })

  it("does not count a late report of an ended attack as open, and says why it has no rule", () => {
    const late = { ...event, outcome: "attack_already_ended" as const, outcome_reason: "matching unban already received" }
    expect(reported(late)).toEqual([])
    expect([...sendingAttacks([late], now, [])]).toEqual([])
    expect(noRuleWords({ last: late }, false)).toBe("The attack had already ended")
    // It can be on again by now.
    expect(noRuleWords({ last: { ...late, outcome: "paused" } }, false)).toBe("Automation was paused")
    expect(noRuleWords({ last: { ...late, outcome: "covered" } }, false)).toBe("Its rule has ended")
  })

  it("lists the addresses that send an attack apart", () => {
    const sending = (...changes: Partial<Event>[]) => addresses(sendingAttacks(changes.map((change) => ({ ...event, ...change })), now, []))
    for (const outcome of EVENT_OUTCOMES) expect(sending({ outcome }), outcome).toEqual(outcome === "outgoing_only" ? here : [])
    expect(sending(unban, { ...ban, outcome: "outgoing_only" })).toEqual([])
  })

  it("never counts an unban, whatever came of it", () => {
    for (const outcome of EVENT_OUTCOMES) expect(reported({ ...unban, outcome }), outcome).toEqual([])
  })

  it("keeps a detector's attack when another detector ends its own", () => {
    expect(reported({ ...unban, source: "core-netflow" }, ban)).toEqual(here)
    expect(reported(unban, ban)).toEqual([])
    expect(reported(unban, ban, { ...ban, source: "core-netflow" })).toEqual(here)
  })

  it.each<[string, string, boolean]>([
    ["unknown", "syn_flood", true], ["udp_amplification", "udp_flood", true], ["udp_flood", "udp_amplification", true],
    ["syn_flood", "syn_flood", true], ["syn_flood", "udp_flood", false], ["udp_flood", "unknown", false],
  ])("an unban for %s ends %s: %s", (vector, attack, ends) => {
    expect(reported({ ...unban, vector }, { ...ban, vector: attack })).toEqual(ends ? [] : here)
  })

  it("counts an attack that is reported again after its end, and keeps addresses apart", () => {
    expect(reported({ ...ban, ingested_at: at(-5) }, unban, ban)).toEqual(here)
    expect(reported({ ...unban, victim_ip: "203.0.113.10" }, ban)).toEqual(here)
  })

  describe("when the detector ends an outgoing attack", () => {
    const said = (direction: "incoming" | "outgoing" | null) => ({ raw_details: direction && { _prefixd: { direction } } })
    const ended = { ...unban, ...said("outgoing") }
    const older = { ingested_at: at(-120) }

    it.each<[string, Partial<Event>[], boolean]>([
      ["an incoming attack goes on", [{ ...ban, ...said("incoming"), outcome: "mitigated" }], true],
      ["one that was paused goes on too", [{ ...ban, ...said("incoming") }], true],
      ["a report without a direction ends", [{ ...ban, ...said(null) }], false],
      ["an outgoing report that got the ordinary policy ends", [{ ...ban, ...said("outgoing"), outcome: "mitigated" }], false],
      ["the last report counts, and it said incoming", [{ ...ban, ...said("incoming"), outcome: "extended" }, { ...ban, ...older, ...said(null), outcome: "mitigated" }], true],
      ["the last report counts, and it did not", [{ ...ban, ...said(null), outcome: "extended" }, { ...ban, ...older, ...said("incoming"), outcome: "mitigated" }], false],
      ["a report that changed no rule does not count", [{ ...ban, ...said("outgoing"), outcome: "outgoing_only" }, { ...ban, ...said(null) }, { ...ban, ...older, ...said("incoming"), outcome: "mitigated" }], true],
      ["the attacks are told apart by their kind", [{ ...ban, ...said("incoming"), vector: "syn_flood", outcome: "mitigated" }, { ...ban, ...said(null), outcome: "mitigated" }], true],
    ])("%s", (_name, bans, goesOn) => {
      expect(reported({ ...ended, vector: "unknown" }, ...bans)).toEqual(goesOn ? here : [])
    })

    it("ends the outgoing attack itself", () => {
      expect([...sendingAttacks([{ ...event, ...ended }, { ...event, ...ban, ...said("outgoing"), outcome: "outgoing_only" }], now, [])]).toEqual([])
    })

    it("is as before for an unban that is incoming or says no direction", () => {
      for (const direction of ["incoming", null] as const) expect(reported({ ...unban, ...said(direction) }, { ...ban, ...said("incoming"), outcome: "mitigated" })).toEqual([])
    })
  })

  it("looks back 15 minutes", () => {
    expect(reported({ ...ban, ingested_at: at(-900) })).toEqual(here)
    expect(reported({ ...ban, ingested_at: at(-901) })).toEqual([])
  })
})

describe("a rule that the list can miss", () => {
  it.each<[string, Event["outcome"], number, boolean]>([
    ["newer than the list", "mitigated", 1, true], ["stored while the list was read", "extended", -4, true], ["a dry run", "dry_run", 1, true], ["covered by a blackhole", "covered", 1, true],
    ["older than the list", "mitigated", -6, false], ["without a rule", "no_playbook", 1, false], ["without an outcome", undefined, 1, false],
  ])("%s", (_name, outcome, seconds, isDue) => {
    expect(ruleIsDue({ outcome, ingested_at: at(seconds) }, now)).toBe(isDue)
  })
})

describe("how far the loaded reports reach", () => {
  it("covers a time only when no report since then can be on another page", () => {
    expect(reportsCover({ events: [], has_more: false }, now)).toBe(true)
    expect(reportsCover({ events: [event], has_more: false }, now - 900_000)).toBe(true)
    expect(reportsCover({ events: [event], has_more: true }, now - 900_000)).toBe(false)
    expect(reportsCover({ events: [event, { ...event, ingested_at: at(-901) }], has_more: true }, now - 900_000)).toBe(true)
    expect(reportsCover({ events: [event, { ...event, ingested_at: at(-900) }], has_more: true }, now - 900_000)).toBe(false)
  })
})

describe("who made a rule", () => {
  const byNobody = { policy_decision: null, correlation: null, triggering_event_id: "none", last_event_id: "none", created_at: at(-60) }
  const page = { events: [event], has_more: false }

  it("is a detector when a decision, a group or a loaded report says so", () => {
    expect(ruleOrigin({ ...byNobody, policy_decision: { status: "unreadable" } }, undefined)).toBe("detector")
    expect(ruleOrigin({ ...byNobody, correlation: { signal_group_id: "group-1", derived_confidence: 1, source_count: 2, corroboration_met: true } }, undefined)).toBe("detector")
    expect(ruleOrigin({ ...byNobody, last_event_id: "event-1" }, page)).toBe("detector")
    expect(ruleOrigin({ ...byNobody, triggering_event_id: "event-1" }, page)).toBe("detector")
  })

  it("is a person only when the reports that could have made it are loaded", () => {
    expect(ruleOrigin(byNobody, page)).toBe("hand")
    expect(ruleOrigin(byNobody, undefined)).toBe("unknown")
    expect(ruleOrigin(byNobody, { events: [event], has_more: true })).toBe("unknown")
  })
})

describe("the title of the Now page", () => {
  const row = (address: number, overrides: Partial<NowRow> = {}): NowRow => ({ address: `203.0.113.${address}`, vector: "udp_flood", pop: "iad1", isRule: true, origin: "detector", group: "held", ...overrides })
  const rows = (count: number, overrides: Partial<NowRow> = {}) => Array.from({ length: count }, (_, index) => row(index + 1, overrides))
  const need = { group: "needs_you" } as const
  const waits = { group: "needs_you", isRule: false } as const
  const manual = { origin: "hand" } as const
  const unclear = { origin: "unknown" } as const

  /** An address stands for a UDP flood on it. */
  const keys = (list: string[]) => new Set(list.map((address) => (address.includes(" ") ? address : `${address} udp_flood iad1`)))

  const count = (list: NowRow[], { on = [], from = [], late = [] }: { on?: string[]; from?: string[]; late?: string[] }) =>
    countAttacks({ rows: list, reported: keys(on), sending: keys(from), due: keys(late) })

  const inNeed = (list: NowRow[]) => new Set(list.flatMap(({ group, address }) => (group === "needs_you" ? [address] : []))).size

  const current = (list: NowRow[], on: string[] = [], reportsKnown = true, more: { from?: string[]; late?: string[]; isAll?: boolean } = {}) =>
    nowTitle({ state: "current", rows: list, inNeed: { addresses: inNeed(list), isAll: more.isAll ?? true }, counts: count(list, { on, ...more }), reportsKnown })

  it.each<[string, string]>([
    ["Loading.", nowTitle({ state: "loading" })],
    ["The rules could not be loaded.", nowTitle({ state: "failed" })],
    ["Last known at 16:41. Attacks were reported on 6 addresses.", nowTitle({ state: "stale", at: "16:41", rows: rows(6, { group: "stale" }) })],
    ["Last known at 16:41. No rule from a detector was active.", nowTitle({ state: "stale", at: "16:41", rows: [] })],
    ["Attacks reported on 8 addresses.", current(rows(8))],
    ["An attack is reported on 1 address.", current([row(1), row(1)])],
    ["2 addresses need you.", current([...rows(6), row(7, need), row(8, need)])],
    ["1 address needs you.", current([...rows(7), row(8, waits), row(8, waits)])],
    ["24 addresses need you.", current(rows(24, waits))],
    ["2 addresses need you.", current([row(1), row(2, need), row(3, { ...need, ...manual })])],
    ["No attacks reported. 2 rules added by hand are active.", current(rows(2, manual))],
    ["1 address needs you.", current([row(1, { ...need, ...manual }), row(2, manual)])],
    ["1 address needs you.", current([row(1, need), row(1, { ...waits, vector: "syn_flood" })])],
    ["At least 1 address needs you.", current([row(1, need)], [], true, { isAll: false })],
    ["No attacks reported. 2 rules are active.", current([row(1, manual), row(2, unclear)])],
    ["Last known at 16:41. 1 rule was active.", nowTitle({ state: "stale", at: "16:41", rows: [row(1, { ...unclear, group: "stale" })] })],
    ["No attacks reported.", current([])],
    ["No attacks reported.", current(rows(2, { group: "ended" }))],
  ])("%s", (title, found) => {
    expect(found).toBe(title)
  })

  it("does not deny attacks that got no rule", () => {
    expect(current([], ["198.51.100.40"])).toBe("An attack is reported on 1 address. It has no rule.")
    expect(current([], ["198.51.100.40", "198.51.100.41"])).toBe("Attacks reported on 2 addresses. None of them has a rule.")
    expect(current(rows(2), ["198.51.100.40"])).toBe("Attacks reported on 3 addresses. One has no rule.")
  })

  it("does not hide a report behind another rule at its address", () => {
    expect(current([row(1, manual)], ["203.0.113.1"])).toBe("An attack is reported on 1 address.")
  })

  it("counts an attack that waits for a rule among those without one, also when its detectors are silent", () => {
    // 203.0.113.8 waits for a second detector, but its last report is too old to count as open.
    const list = [row(1), row(2), row(7, waits), row(8, waits)]
    const on = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.7"]
    const counts = count(list, { on, from: ["203.0.113.30"] })
    expect(counts).toEqual({ on: 7, onAddresses: 7, covered: 2, late: 0, without: 5, from: 1, fromAddresses: 1 })
  })

  it.each<[string, Parameters<typeof needWords>[0]]>([
    ["11 rules are not exported to any peer. 1 attack has no rule.", { rules: Array.from({ length: 11 }, () => "not_exported" as const), waiting: 1, without: 1, isAll: true }],
    ["1 rule is missing from the speaker. 3 rules are not removed.", { rules: ["missing", "removal_overdue", "still_in_speaker", "not_removed"], waiting: 0, without: 2, isAll: true }],
    ["2 attacks have no rule.", { rules: [], waiting: 2, without: 2, isAll: true }],
    ["5 attacks have no rule, and 2 of them wait for you.", { rules: [], waiting: 2, without: 5, isAll: true }],
    ["3 attacks have no rule, and 1 of them waits for you.", { rules: [], waiting: 1, without: 3, isAll: true }],
    ["1 rule is missing from the speaker. At least 1 attack has no rule.", { rules: ["missing"], waiting: 1, without: 1, isAll: false }],
    ["At least 5 attacks have no rule, and at least 2 of them wait for you.", { rules: [], waiting: 2, without: 5, isAll: false }],
  ])("says below the title: %s", (words, needs) => {
    expect(needWords(needs)).toBe(words)
  })

  it("says both numbers when an address has more than one attack, and counts attacks after that", () => {
    const on = ["203.0.113.1 udp_flood iad1", "203.0.113.1 syn_flood iad1", "203.0.113.2 udp_flood iad1"]
    expect(count([row(1), row(2)], { on })).toMatchObject({ on: 3, onAddresses: 2, covered: 2, without: 1 })
    expect(current([row(1), row(2)], on)).toBe("3 attacks reported on 2 addresses. One has no rule.")
    expect(current([row(1), row(2)], on, false)).toBe("At least 3 attacks reported on 2 addresses. One has no rule.")
  })

  it.each([
    [[], [], []], [[1, 2], [3], []], [[1], [2, 3], [3]], [[], [1, 2], [1, 2]],
  ])("adds up with rules %j, reports %j and late rules %j", (ruled, reported, late) => {
    const at = (list: number[]) => list.map((address) => `203.0.113.${address}`)
    const { on, covered, late: due, without } = count(ruled.map((address) => row(address)), { on: at(reported), late: at(late) })
    expect(covered + due + without).toBe(on)
    expect(on).toBe(new Set([...ruled, ...reported]).size)
  })

  it("tells the addresses that send an attack from the attacked ones", () => {
    const sending = (list: NowRow[], on: string[], from: string[], reportsKnown = true) => current(list, on, reportsKnown, { from })
    expect(sending([], [], ["203.0.113.1"])).toBe("An attack is reported from 1 address.")
    expect(sending([], [], ["203.0.113.1", "203.0.113.2"])).toBe("Attacks reported from 2 addresses.")
    expect(sending([], [], ["203.0.113.1"], false)).toBe("Attacks reported from at least 1 address.")
    expect(sending([row(1, manual)], [], ["203.0.113.1"])).toBe("An attack is reported from 1 address. 1 rule added by hand is active.")
    expect(sending([], ["203.0.113.2"], ["203.0.113.1"])).toBe("An attack is reported on 1 address. It has no rule. An attack is reported from 1 address.")
  })

  it("does not say that a rule is missing when the list can be older than it", () => {
    const due = (list: NowRow[], on: string[], late: string[]) => current(list, on, true, { late })
    expect(due([], ["203.0.113.1"], ["203.0.113.1"])).toBe("An attack is reported on 1 address. Its rule is not known yet.")
    expect(due([row(2)], ["203.0.113.1"], ["203.0.113.1"])).toBe("Attacks reported on 2 addresses.")
    expect(due([row(2)], ["203.0.113.1", "203.0.113.3"], ["203.0.113.1"])).toBe("Attacks reported on 3 addresses. One has no rule.")
  })

  it("does not deny attacks when the reports could not be read", () => {
    expect(current([], [], false)).toBe("Whether attacks are reported is unknown.")
    expect(current(rows(3), [], false)).toBe("Attacks reported on at least 3 addresses.")
  })
})
