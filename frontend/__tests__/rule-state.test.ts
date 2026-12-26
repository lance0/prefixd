import { describe, expect, it } from "vitest"
import type { SpeakerInventoryEvidence } from "@/hooks/use-speaker-evidence"
import type { BlackholeExportEvidence, HealthResponse, LocalFlowSpecRule, Mitigation, WithdrawalPending } from "@/lib/api"
import { isNewer } from "@/lib/rule-row"
import { heldNote, ruleState, ruleStates, rowsAreStale, type RuleState, type RuleStateContext, type RuleStateId } from "@/lib/rule-state"

const NOW = Date.parse("2026-12-01T12:00:00Z")
const at = (seconds: number) => new Date(NOW + seconds * 1000).toISOString()

/** Shorter than the page's own format, so the expected text stays readable. */
const formatTime = (value: string) => value.slice(11, 19)

const rule: Mitigation = {
  mitigation_id: "rule-1", scope_hash: "scope-1", status: "active", customer_id: null, service_id: null, pop: "iad1",
  victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "discard", rate_bps: null, dst_prefix: "203.0.113.10/32",
  protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-60), expires_at: at(600), withdrawn_at: null,
  withdrawal_pending: null, triggering_event_id: "event-1", last_event_id: "event-1", reason: "udp flood",
  acknowledged_at: null, acknowledged_by: null, origin_mode: "enforced",
}

const inSpeaker: LocalFlowSpecRule = {
  nlri: { dst_prefix: "203.0.113.10/32", src_prefix: null, protocol: 17, dst_ports: [53] },
  actions: [{ action_type: "discard" }],
  owner: "prefixd-test",
}

function read(routes: LocalFlowSpecRule[], read_at = at(-5), covers = true): SpeakerInventoryEvidence {
  return { state: "ready", read_at, observation_scope: "accepted_local_flow_spec_rib", routes, covers: () => covers }
}

const holds = read([inSpeaker])
const empty = read([])

type Speaker = NonNullable<HealthResponse["speaker"]>

type Exports = NonNullable<Speaker["flowspec_exports"]>

const cleanExports: Exports = {
  historical: false, observed_at: at(-10), rules: 1, counts: { committed: 1, withheld: 0, pending: 0 },
  errors: 0, no_local_route: 0, unexported: [],
}

const unexported = [{ mitigation_id: "rule-1", prefix: "203.0.113.10/32", reason: "export_policy", message: "Export policy denies it.", observed_at: at(-10), retained: false }]

function health(exports: Partial<Exports> = {}, overrides: Partial<HealthResponse> = {}): HealthResponse {
  return {
    status: "healthy", mode: "enforced", version: "0.0.0", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 1,
    database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials", bgp_session_up: true,
    speaker: {
      backend: "rustbgpd",
      capabilities: { rule_reader: true, peer_observer: true, flowspec_export: true, blackhole_export: true },
      flowspec_exports: { ...cleanExports, ...exports },
    },
    ...overrides,
  }
}

/** Health of a controller whose speaker does not answer. It still lists what it found before. */
const silent = (exports: Partial<Exports> = {}, overrides: Partial<HealthResponse> = {}) => health(exports, { gobgp: { status: "error" }, ...overrides })

interface Situation {
  speaker?: SpeakerInventoryEvidence
  controllerPop?: string | null
  lastReadAt?: string
  failedLast?: boolean
  health?: HealthResponse | null
  freshness?: RuleStateContext["freshness"]
  now?: number
  coversRule?: boolean
}

function context({ speaker = holds, controllerPop = "iad1", lastReadAt, failedLast, coversRule = true, health: detail = health(), freshness = { page: "live", rowsAgeMs: 1_000 }, now = NOW }: Situation = {}): RuleStateContext {
  return { speakerEvidence: { speaker, controllerPop, coversRule: () => coversRule, lastReadAt, failedLast }, health: detail ?? undefined, freshness, now, formatTime }
}

function pending(secondsAgo: number, overrides: Partial<WithdrawalPending> = {}): WithdrawalPending {
  return { requested_at: at(-secondsAgo), operation_id: "op-1", actor: "oncall", reason: "oncall: false alarm", ...overrides }
}

function ownEvidence(overrides: Partial<BlackholeExportEvidence> = {}): BlackholeExportEvidence {
  return {
    status: "observed", historical: false, observed_at: at(-20), peers: [], not_established_peers: [],
    counts: { committed: 1, withheld: 0, pending: 0 }, warning: null, error: null, ...overrides,
  }
}

const blackhole: Partial<Mitigation> = { action_type: "blackhole", protocol: null, dst_ports: [] }
const warning = { reason: "export_policy", message: "Export policy denies it." }

/** The second line as an operator reads it. */
const words = ({ problem, detail }: RuleState) => [problem, detail].filter(Boolean).join(" ")

function state(overrides: Partial<Mitigation> = {}, situation: Situation = {}): RuleState {
  return ruleState({ ...rule, ...overrides }, context(situation))
}

type Row = [name: string, overrides: Partial<Mitigation>, situation: Situation, id: RuleStateId, group: RuleState["group"], line: RuleState["line"], text: string]

const MAY = "The rule may still be active on the router until the deletion is confirmed."

const ROWS: Row[] = [
  ["1 stale page", {}, { freshness: { page: "stale", rowsAgeMs: 1_000 } }, "stale", "stale", "none", ""],
  ["1 offline page", {}, { freshness: { page: "offline", rowsAgeMs: 1_000 } }, "stale", "stale", "none", ""],
  ["1 stale rows on a live page", {}, { freshness: { page: "live", rowsAgeMs: 15_001 } }, "stale", "stale", "none", ""],
  ["1 rows of unknown age", {}, { freshness: { page: "live", rowsAgeMs: null } }, "stale", "stale", "none", ""],
  ["2 still in the speaker past its end", { withdrawal_pending: pending(180, { actor: "scheduler", reason: "TTL expired" }), expires_at: at(-181) }, {}, "still_in_speaker", "needs_you", "none",
    "Still in the speaker, 3 minutes past its end. Removal requested at 11:57:00. prefixd keeps trying."],
  ["2 still in the speaker after a person withdrew it", { withdrawal_pending: pending(180) }, {}, "still_in_speaker", "needs_you", "none",
    "Still in the speaker, 3 minutes after its removal was requested. Removal requested at 11:57:00. prefixd keeps trying."],
  ["3 old removal, speaker unread", { withdrawal_pending: pending(180) }, { speaker: { state: "error" } }, "removal_overdue", "needs_you", "none", `Removal not confirmed for 3 minutes. ${MAY}`],
  ["3 old removal, rule not in the read", { withdrawal_pending: pending(180) }, { speaker: empty }, "removal_overdue", "needs_you", "none", `Removal not confirmed for 3 minutes. ${MAY}`],
  ["3 old removal, the read is older than the request", { withdrawal_pending: pending(180) }, { speaker: read([inSpeaker], at(-181)) }, "removal_overdue", "needs_you", "none", `Removal not confirmed for 3 minutes. ${MAY}`],
  ["3 at exactly 120 s", { withdrawal_pending: pending(120) }, { speaker: empty }, "removal_overdue", "needs_you", "none", `Removal not confirmed for 2 minutes. ${MAY}`],
  ["3 unreadable request time", { withdrawal_pending: pending(0, { requested_at: "never" }) }, {}, "removal_overdue", "needs_you", "none", `Removal not confirmed. ${MAY}`],
  ["4 new removal by a person", { withdrawal_pending: pending(119) }, {}, "withdrawing", "withdrawing", "none", `Removal not confirmed. Removal requested by oncall. ${MAY}`],
  ["4 new removal at the end", { withdrawal_pending: pending(10, { actor: "scheduler" }), expires_at: at(-11) }, {}, "withdrawing", "withdrawing", "none", `Removal not confirmed. It expired. ${MAY}`],
  ["4 new removal seen by a viewer", { withdrawal_pending: { requested_at: at(-10), operation_id: "op-1" } }, {}, "withdrawing", "withdrawing", "none", `Removal not confirmed. Removal requested at 11:59:50. ${MAY}`],
  ["5 withdrawal state absent", { withdrawal_pending: undefined }, {}, "withdrawal_unknown", "not_confirmed", "quiet", "Withdrawal state unknown. The controller did not report it."],
  ["6 dry run", { origin_mode: "dry-run" }, { speaker: empty }, "simulated", "simulated", "quiet", ""],
  ["7 unknown origin", { origin_mode: null }, {}, "origin_unknown", "not_confirmed", "quiet", "Origin unknown. This rule may have been a simulation."],
  ["7 origin absent", { origin_mode: undefined }, {}, "origin_unknown", "not_confirmed", "quiet", "Origin unknown. This rule may have been a simulation."],
  ["8 speaker acceptance not confirmed", { announcement_outcome: "unconfirmed" }, {}, "not_acknowledged", "not_confirmed", "quiet", "Saved; speaker acceptance not confirmed. This is not proof of success or failure."],
  ["9 unreadable end", { expires_at: "" }, {}, "end_unreadable", "not_confirmed", "none", "The end time cannot be read. The rule may not end by itself."],
  ["10 time is up", { expires_at: at(0) }, {}, "time_up", "not_confirmed", "none", "Time is up. Removal is not confirmed yet."],
  ["10 time was up less than 2 minutes ago", { expires_at: at(-119) }, {}, "time_up", "not_confirmed", "none", "Time is up. Removal is not confirmed yet."],
  ["10 nothing removes it for 2 minutes", { expires_at: at(-120) }, {}, "not_removed", "needs_you", "none", "Time is up, but nothing is removing it. The rule may still be active."],
  ["11 missing", {}, { speaker: empty }, "missing", "needs_you", "broken", "Missing from the speaker. Not in the read at 11:59:55. Assume the traffic still arrives."],
  ["11 missing blackhole, on the rule page", { ...blackhole, export_evidence: ownEvidence({ status: "no_local_route" }) }, {}, "missing", "needs_you", "broken", "Missing from the speaker. Not in the read at 11:59:40. Assume the traffic still arrives."],
  ["12 not exported", {}, { health: health({ unexported }) }, "not_exported", "needs_you", "broken", "Not exported to any peer. The speaker holds it. Assume the traffic still arrives."],
  ["12 not exported, by the rule's own evidence", { export_evidence: ownEvidence({ counts: { committed: 0, withheld: 1, pending: 0 }, warning }) }, {}, "not_exported", "needs_you", "broken", "Not exported to any peer. The speaker holds it. Assume the traffic still arrives."],
  ["13 first read running", { created_at: at(-4) }, { speaker: { state: "loading" } }, "checking", "not_confirmed", "quiet", "Checking the speaker. Added 4 seconds ago."],
  ["13 read predates the rule", { created_at: at(-4) }, { speaker: empty, coversRule: false }, "checking", "not_confirmed", "quiet", "Checking the speaker. Added 4 seconds ago."],
  ["13 announcement in flight at the read", { created_at: at(-6) }, { speaker: read([], at(-1)) }, "checking", "not_confirmed", "quiet", "Checking the speaker. Added 6 seconds ago."],
  ["13 last read too old to show it held", {}, { speaker: read([inSpeaker], at(-76)) }, "checking", "not_confirmed", "quiet", "Checking the speaker. Last read 11:58:44."],
  ["13 last read too old to show it missing", {}, { speaker: read([], at(-76)) }, "checking", "not_confirmed", "quiet", "Checking the speaker. Last read 11:58:44."],
  ["14 read failed", {}, { speaker: { state: "error" }, lastReadAt: at(-90) }, "speaker_unreadable", "not_confirmed", "quiet", "The speaker could not be read. Whether it holds this rule is not known. Last read 11:58:30."],
  ["14 never read", {}, { speaker: { state: "error" } }, "speaker_unreadable", "not_confirmed", "quiet", "The speaker could not be read. Whether it holds this rule is not known. No earlier read is known."],
  ["15 unsupported", {}, { speaker: { state: "unsupported" } }, "unsupported", "not_confirmed", "quiet", "Not checked. This speaker does not list its rules."],
  ["16 another location", { pop: "fra1" }, {}, "other_location", "not_confirmed", "quiet", "Not checked. This rule belongs to location fra1."],
  ["16 unknown location", {}, { controllerPop: null }, "other_location", "not_confirmed", "quiet", "Not checked. The location of this controller is not known."],
  ["17 blackhole", blackhole, {}, "blackhole", "not_confirmed", "quiet", "Not checked here. The speaker list does not include blackholes. Open the rule for details."],
  ["18 held", {}, {}, "held", "held", "held", ""],
  ["18 held, the read is as old as allowed", {}, { speaker: read([inSpeaker], at(-75)) }, "held", "held", "held", ""],
  ["18 held, extended after the read", { updated_at: at(-1) }, { speaker: read([inSpeaker], at(-5), false) }, "held", "held", "held", ""],
  ["18 held, legacy status", { status: "escalated" }, {}, "held", "held", "held", ""],
  ["18 held blackhole, on the rule page", { ...blackhole, export_evidence: ownEvidence() }, {}, "held", "held", "held", ""],
]

describe("the state of a rule", () => {
  it.each(ROWS)("row %s", (_name, overrides, situation, id, group, line, text) => {
    const found = state(overrides, situation)
    expect(found).toMatchObject({ id, group, line })
    expect(words(found)).toBe(text)
  })

  it("covers every row of the table", () => {
    expect(new Set(ROWS.map(([name]) => Number(name.split(" ")[0])))).toEqual(new Set(Array.from({ length: 18 }, (_, row) => row + 1)))
  })
})

type Pair = [name: string, overrides: Partial<Mitigation>, situation: Situation, expected: RuleStateId[]]

const staleFreshness: RuleStateContext["freshness"] = { page: "offline", rowsAgeMs: 20_000 }

const PAIRS: Pair[] = [
  ["missing + not exported", {}, { speaker: empty, health: health({ unexported }) }, ["missing", "not_exported"]],
  ["checking + not exported", {}, { speaker: { state: "loading" }, health: health({ unexported }) }, ["not_exported", "checking"]],
  ["speaker unreadable + not exported", {}, { speaker: { state: "error" }, health: health({ unexported }) }, ["not_exported", "speaker_unreadable"]],
  ["speaker silent in health + not exported", {}, { speaker: { state: "error" }, health: silent({ unexported }) }, ["speaker_unreadable"]],
  ["speaker silent in the last read + not exported", {}, { speaker: { state: "error" }, failedLast: true, health: health({ unexported }) }, ["speaker_unreadable"]],
  ["speaker silent + not exported, by the rule's own evidence", { export_evidence: ownEvidence({ warning }) }, { speaker: { state: "error" }, health: silent() }, ["speaker_unreadable"]],
  ["speaker silent + blackhole not exported", blackhole, { speaker: { state: "error" }, health: silent({}, { speaker: { ...health().speaker!, blackhole_exports: { ...cleanExports, blackholes: 1, unexported } } }) }, ["speaker_unreadable"]],
  ["speaker silent + blackhole that was exported", { ...blackhole, export_evidence: ownEvidence() }, { speaker: { state: "error" }, health: silent() }, ["speaker_unreadable"]],
  ["speaker silent + blackhole that was exported + unknown location", { ...blackhole, export_evidence: ownEvidence() }, { controllerPop: null, speaker: { state: "error" }, health: silent() }, ["speaker_unreadable"]],
  ["no blackhole export could be read + exported before", { ...blackhole, export_evidence: ownEvidence() }, { health: health({}, { speaker: { ...health().speaker!, blackhole_exports: { ...cleanExports, blackholes: 1, errors: 1 } } }) }, ["speaker_unreadable"]],
  ["speaker silent + dry run", { origin_mode: "dry-run" }, { speaker: { state: "error" }, health: silent({ unexported }) }, ["simulated"]],
  ["speaker silent + a speaker that lists no rules", {}, { speaker: { state: "unsupported" }, health: silent() }, ["unsupported"]],
  ["no export could be read + not exported before", {}, { health: health({ unexported, errors: 1 }) }, ["held"]],
  ["own export unreadable + not exported, both from the last pass", { export_evidence: ownEvidence({ status: "error" }) }, { health: health({ unexported, errors: 1, rules: 2 }) }, ["not_exported"]],
  ["own export unreadable before + not exported since", { export_evidence: ownEvidence({ status: "error" }) }, { health: health({ unexported }) }, ["not_exported"]],
  ["unsupported + not exported", {}, { speaker: { state: "unsupported" }, health: health({ unexported }) }, ["not_exported", "unsupported"]],
  ["unknown location + not exported", {}, { controllerPop: null, health: health({ unexported }) }, ["not_exported", "other_location"]],
  ["blackhole + not exported", blackhole, { health: health({}, { speaker: { ...health().speaker!, blackhole_exports: { ...cleanExports, blackholes: 1, unexported } } }) }, ["not_exported", "blackhole"]],
  ["dry run + pending", { origin_mode: "dry-run", withdrawal_pending: pending(10) }, {}, ["withdrawing"]],
  ["dry run + withdrawal state absent", { origin_mode: "dry-run", withdrawal_pending: undefined }, {}, ["withdrawal_unknown", "simulated"]],
  ["dry run + time is up", { origin_mode: "dry-run", expires_at: at(-5) }, {}, ["simulated", "time_up"]],
  ["dry run + time is up for long", { origin_mode: "dry-run", expires_at: at(-500) }, {}, ["simulated", "time_up"]],
  ["dry run + unreadable end", { origin_mode: "dry-run", expires_at: "" }, {}, ["simulated", "end_unreadable"]],
  ["dry run + missing", { origin_mode: "dry-run" }, { speaker: empty }, ["simulated"]],
  ["pending + missing", { withdrawal_pending: pending(10) }, { speaker: empty }, ["withdrawing"]],
  ["pending + not exported", { withdrawal_pending: pending(10) }, { health: health({ unexported }) }, ["withdrawing"]],
  ["old pending + time is up", { withdrawal_pending: pending(180), expires_at: at(-180) }, { speaker: empty }, ["removal_overdue"]],
  ["pending + unknown origin", { withdrawal_pending: pending(10), origin_mode: null }, {}, ["withdrawing", "origin_unknown"]],
  ["withdrawal state absent + missing", { withdrawal_pending: undefined }, { speaker: empty }, ["withdrawal_unknown", "missing"]],
  ["withdrawal state absent + acceptance not confirmed, as a creation response reports it", { withdrawal_pending: undefined, announcement_outcome: "unconfirmed" }, {}, ["not_acknowledged", "withdrawal_unknown"]],
  ["withdrawal state absent + time is up", { withdrawal_pending: undefined, expires_at: at(-500) }, {}, ["withdrawal_unknown", "time_up"]],
  ["old pending + a match that is too old", { withdrawal_pending: pending(180) }, { speaker: read([inSpeaker], at(-90)) }, ["removal_overdue"]],
  ["unknown origin + missing", { origin_mode: null }, { speaker: empty }, ["origin_unknown"]],
  ["unreadable end + not exported", { expires_at: "" }, { health: health({ unexported }) }, ["end_unreadable", "not_exported"]],
  ["time is up + missing", { expires_at: at(-5) }, { speaker: empty }, ["time_up"]],
  ["time is up + not exported", { expires_at: at(-5) }, { health: health({ unexported }) }, ["time_up"]],
  ["another location + speaker unreadable", { pop: "fra1" }, { speaker: { state: "error" } }, ["other_location"]],
  ["blackhole + speaker unreadable", blackhole, { speaker: { state: "error" } }, ["blackhole"]],
  ["stale + missing", {}, { freshness: staleFreshness, speaker: empty }, ["stale"]],
  ["stale + not exported", {}, { freshness: staleFreshness, health: health({ unexported }) }, ["stale"]],
  ["stale + pending", { withdrawal_pending: pending(500) }, { freshness: staleFreshness }, ["stale"]],
  ["stale + dry run", { origin_mode: "dry-run" }, { freshness: staleFreshness }, ["stale"]],
  ["stale + ended", { status: "expired" }, { freshness: staleFreshness }, ["ended"]],
  ["stale + withdrawn", { status: "withdrawn" }, { freshness: staleFreshness }, ["ended"]],
  ["stale + ended with a removal that is pending", { status: "expired", withdrawal_pending: pending(10) }, { freshness: staleFreshness }, ["stale"]],
  ["stale + ended with an unknown withdrawal state", { status: "expired", withdrawal_pending: undefined }, { freshness: staleFreshness }, ["stale"]],
  ["stale + rejected", { status: "rejected" }, { freshness: staleFreshness }, ["stale"]],
]

describe("states that occur together", () => {
  it.each(PAIRS)("%s", (_name, overrides, situation, expected) => {
    const states = ruleStates({ ...rule, ...overrides }, context(situation))
    expect(states.map(({ id }) => id)).toEqual(expected)
    expect(state(overrides, situation)).toEqual(states[0])
  })

  it("draws no line in any state once the end has passed or cannot be read", () => {
    for (const expires_at of [at(-1), ""]) {
      for (const [, overrides, situation] of [...ROWS, ...PAIRS]) {
        for (const found of ruleStates({ ...rule, ...overrides, expires_at }, context(situation))) expect(found.line).toBe("none")
      }
    }
  })
})

describe("what the state never claims", () => {
  it("counts a rule as held only when the speaker read or its own evidence confirms it", () => {
    const heldRows = [...ROWS.map(([name, overrides, situation]) => [name, overrides, situation] as const), ...PAIRS.map(([name, overrides, situation]) => [name, overrides, situation] as const)]
      .flatMap(([name, overrides, situation]) => (state(overrides, situation).group === "held" ? [name] : []))

    expect(heldRows).toEqual(["18 held", "18 held, the read is as old as allowed", "18 held, extended after the read", "18 held, legacy status", "18 held blackhole, on the rule page", "no export could be read + not exported before"])
  })

  it("keeps an unconfirmed removal visible on a stale row", () => {
    expect(words(state({ withdrawal_pending: pending(10) }, { freshness: staleFreshness }))).toBe("Removal not confirmed.")
  })

  it("calls a rule ended only when that is stored and no removal is pending", () => {
    expect(state({ status: "expired" })).toMatchObject({ id: "ended", group: "ended", line: "none" })
    expect(state({ status: "withdrawn" })).toMatchObject({ id: "ended" })
    expect(state({ status: "expired", withdrawal_pending: pending(10) })).toMatchObject({ id: "withdrawing" })
    expect(state({ status: "expired", withdrawal_pending: undefined })).toMatchObject({ id: "withdrawal_unknown" })
    expect(words(state({ status: "rejected" }))).toBe("Not active. The stored status is rejected.")
    expect(state({ status: "pending" })).toMatchObject({ id: "not_active", group: "not_confirmed", line: "none" })
  })

  it("does not promise a retry that this controller will not make", () => {
    const old = { withdrawal_pending: pending(180) }
    expect(words(state(old))).toContain("prefixd keeps trying.")

    for (const detail of [null, health({}, { status: "standby" }), health({}, { mode: undefined })]) {
      expect(words(state(old, { health: detail }))).not.toMatch(/trying|retry/)
    }

    const dryRun = health({}, { mode: "dry-run" })
    expect(words(state(old, { health: dryRun }))).toContain("This controller is in dry run and does not retry it.")
    expect(words(state(old, { health: dryRun, speaker: empty }))).toContain("This controller is in dry run and does not retry it.")
  })

  it("says that nothing was sent for a simulated rule, also while its removal is pending", () => {
    for (const seconds of [10, 180]) {
      const text = words(state({ origin_mode: "dry-run", withdrawal_pending: pending(seconds) }))
      expect(text).toContain("Added in dry run; nothing was sent.")
      expect(text).not.toContain("active on the router")
    }
  })

  it("does not use a rule's own export warning once health says that the reads are from before a session change", () => {
    const evidence = { export_evidence: ownEvidence({ warning }) }
    expect(state(evidence).id).toBe("not_exported")
    expect(state(evidence, { health: health({ historical: true }) }).id).toBe("held")
  })

  it("does not trust a historical unexported list", () => {
    expect(state({}, { health: health({ unexported: [{ ...unexported[0], retained: true }], historical: true }) }).id).toBe("held")
    expect(state({ export_evidence: ownEvidence({ historical: true, warning }) }).id).toBe("held")
  })

  it("still reports an unexported rule when some other export read failed", () => {
    const found = state({}, { health: health({ unexported, errors: 1, rules: 2 }) })
    expect(found.id).toBe("not_exported")
    expect(words(found)).not.toContain("earlier read")
  })

  it("keeps a rule that no peer had when only some exports could be read again, and says from when that is", () => {
    const earlier = { ...unexported[0], retained: true }
    const mixed = health({ rules: 2, errors: 1, unexported: [earlier, { ...unexported[0], mitigation_id: "other" }] })
    for (const evidence of [{}, { export_evidence: ownEvidence({ warning }) }, { export_evidence: ownEvidence({ status: "error", warning }) }]) {
      const found = state(evidence, { health: mixed })
      expect(found).toMatchObject({ id: "not_exported", group: "needs_you" })
      expect(found.detail).toContain("Not every export could be read again, so this can be from an earlier read.")
    }
    expect(state({ export_evidence: ownEvidence({ warning }) }, { health: health({ errors: 1 }) }).id).toBe("held")
    const detail = health({}, { speaker: { ...mixed.speaker!, blackhole_exports: { ...mixed.speaker!.flowspec_exports!, blackholes: 2 } } })
    expect(state({ ...blackhole, export_evidence: ownEvidence() }, { health: detail }).id).toBe("not_exported")
  })

  it("does not call the speaker silent for a blackhole because the read of another one is old", () => {
    for (const errors of [0, 1]) {
      const others = health({}, { speaker: { ...health().speaker!, blackhole_exports: { historical: true, observed_at: at(-10), blackholes: 2, counts: cleanExports.counts, errors, no_local_route: 0, unexported: [] } } })
      expect(state({ ...blackhole, export_evidence: ownEvidence() }, { health: others }).id).toBe("held")
      expect(state(blackhole, { health: others }).id).toBe("blackhole")
    }
  })

  it("keeps a fresh unexported rule visible when another rule makes the family historical", () => {
    const stale = { ...unexported[0], mitigation_id: "rule-1", retained: true }
    const fresh = { ...unexported[0], mitigation_id: "fresh-rule", retained: false }
    for (const errors of [0, 1]) {
      const mixed = health({ historical: true, rules: 2, errors, unexported: [stale, fresh] })
      expect(state({ mitigation_id: "rule-1" }, { health: mixed }).id).toBe("held")
      expect(state({ mitigation_id: "fresh-rule" }, { health: mixed }).id).toBe("not_exported")
      const bhHealth = health({}, { speaker: { ...mixed.speaker!, blackhole_exports: { ...mixed.speaker!.flowspec_exports!, blackholes: 2 } } })
      expect(state({ ...blackhole, mitigation_id: "rule-1", export_evidence: ownEvidence() }, { health: bhHealth }).id).toBe("speaker_unreadable")
      expect(state({ ...blackhole, mitigation_id: "fresh-rule", export_evidence: ownEvidence({ warning }) }, { health: bhHealth }).id).toBe("not_exported")
    }
  })

  it.each<[string, Partial<Mitigation>, HealthResponse, string]>([
    ["holds", {}, health(), "holds"],
    ["holds, beside an export problem", {}, health({ unexported }), "holds"],
    ["holds or exports, when the speaker is silent", {}, silent(), "holds or exports"],
    ["holds or exports, when no export could be read", {}, health({ errors: 1 }), "holds or exports"],
    ["holds or exports, when the rule's own export could not be read", { export_evidence: ownEvidence({ status: "error" }) }, health(), "holds or exports"],
  ])("says that it is not known whether the speaker %s", (_name, overrides, detail, what) => {
    const found = ruleStates({ ...rule, ...overrides }, context({ speaker: { state: "error" }, health: detail })).find(({ id }) => id === "speaker_unreadable")
    expect(found?.detail).toContain(`Whether it ${what} this rule is not known.`)
  })

  it("shows only the last successful blackhole read on error, never a confirmation", () => {
    for (const observed_at of [at(-20), null]) {
      const failed = { ...blackhole, export_evidence: ownEvidence({ status: "error", observed_at }) }
      const found = state(failed)
      expect(found.id).toBe("speaker_unreadable")
      expect(words(found)).toContain(observed_at ? "Last read 11:59:40" : "No earlier read is known.")
    }
  })

  it("keeps rows for up to 15 seconds after a failed refresh", () => {
    expect(rowsAreStale({ page: "polling", rowsAgeMs: 15_000 })).toBe(false)
    expect(rowsAreStale({ page: "polling", rowsAgeMs: 15_001 })).toBe(true)
  })
})

describe("the note of the held group", () => {
  const COULD_NOT = "Export state could not be read."

  it.each<[string, HealthResponse | undefined, boolean, string, boolean]>([
    ["a clean read", health(), true, "No export problem reported. Routers do not report whether they apply a rule.", false],
    ["no health", undefined, false, COULD_NOT, true],
    ["old health", health(), false, COULD_NOT, true],
    ["historical evidence", health({ historical: true }), true, COULD_NOT, true],
    ["read errors", health({ errors: 1 }), true, COULD_NOT, true],
    ["a speaker that does not answer", silent(), true, COULD_NOT, true],
    ["no export block", health({}, { speaker: { ...health().speaker!, flowspec_exports: undefined } }), true, COULD_NOT, true],
    ["no read yet", health({ observed_at: null }), true, "Export state has not been read yet.", true],
    ["rules without a route", health({ no_local_route: 2 }), true, "The last export read found 2 rules missing from the speaker.", true],
    ["a speaker that cannot report exports", health({}, { speaker: { backend: "gobgp", capabilities: { rule_reader: true, peer_observer: true, flowspec_export: false } } }), true, "This speaker does not report exports. Routers do not report whether they apply a rule.", false],
  ])("for %s", (_name, detail, current, text, uncertain) => {
    expect(heldNote(detail, current)).toEqual({ text, uncertain })
  })
})

describe("the newer record", () => {
  const at = (updated_at: string) => ({ updated_at })

  it.each([
    ["2026-12-26T00:00:00.000002Z", "2026-12-26T00:00:00.000001Z"],
    ["2026-12-26T00:00:00.0001+00:00", "2026-12-26T00:00:00.000011+00:00"],
    ["2026-12-26T00:00:01Z", "2026-12-26T00:00:00.999999Z"],
    ["2026-12-26T00:00:00.5Z", "2026-12-26T00:00:00.499999Z"],
  ])("%s is newer than %s", (later, earlier) => {
    expect(isNewer(at(later), at(earlier))).toBe(true)
    expect(isNewer(at(earlier), at(later))).toBe(false)
    expect(isNewer(at(later), at(later))).toBe(false)
  })
})
