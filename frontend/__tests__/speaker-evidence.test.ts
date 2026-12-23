import { describe, expect, it } from "vitest"
import { routeTargetKey, speakerEvidence, speakerInventoryFromQuery, speakerRuleMatchesMitigation, type SpeakerInventoryEvidence } from "@/hooks/use-speaker-evidence"
import { ApiError, type BlackholeExportEvidence, type LocalFlowSpecRule, type Mitigation, type SpeakerRoutesResponse } from "@/lib/api"

const base: Mitigation = {
  mitigation_id: "rule-1",
  scope_hash: "scope-1",
  status: "active",
  customer_id: null,
  service_id: null,
  pop: "iad1",
  victim_ip: "203.0.113.10",
  vector: "udp_flood",
  action_type: "discard",
  rate_bps: null,
  dst_prefix: "203.0.113.10/32",
  protocol: 17,
  dst_ports: [53],
  created_at: "2026-10-18T11:59:00Z",
  updated_at: "2026-10-18T11:59:00Z",
  expires_at: "2026-10-18T12:10:00Z",
  withdrawn_at: null,
  triggering_event_id: "event-1",
  last_event_id: "event-1",
  reason: "DNS flood detected",
  acknowledged_at: null,
  acknowledged_by: null,
  origin_mode: "enforced",
}

const localRule: LocalFlowSpecRule = {
  nlri: { dst_prefix: "203.0.113.10/32", src_prefix: null, protocol: 17, dst_ports: [53] },
  actions: [{ action_type: "discard" }],
  owner: "prefixd-test",
}

function evidence(overrides: Partial<BlackholeExportEvidence> = {}): BlackholeExportEvidence {
  return {
    status: "observed",
    historical: false,
    observed_at: "2026-10-18T12:00:00Z",
    peers: [],
    not_established_peers: [],
    counts: { committed: 0, withheld: 0, pending: 0 },
    warning: null,
    error: null,
    ...overrides,
  }
}

const CONTROLLER_POP = "iad1"
const coversAll = () => true
const createdAt = Date.parse(base.created_at)
const readAt = (offset: number) => new Date(createdAt + offset).toISOString()
const read_at = readAt(8_000)

const inventory = (routes: LocalFlowSpecRule[], covers = true): SpeakerInventoryEvidence => ({ state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes, covers: () => covers })
const ready = inventory([localRule])
const empty = inventory([])

function seen(mitigation: Mitigation, speaker: SpeakerInventoryEvidence, controllerPop: string | null | undefined = CONTROLLER_POP) {
  return speakerEvidence(mitigation, speaker, controllerPop)
}

describe("matching a rule with the speaker inventory", () => {
  it("matches observed FlowSpec rules by match and action", () => {
    expect(speakerRuleMatchesMitigation(localRule, base)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...localRule, nlri: { ...localRule.nlri, dst_ports: [443] } }, base)).toBe(false)
    expect(speakerRuleMatchesMitigation({ ...localRule, actions: [{ action_type: "police", rate_bps: 1 }] }, base)).toBe(false)
    expect(speakerRuleMatchesMitigation(localRule, { ...base, action_type: "blackhole" })).toBe(false)
  })

  it("ignores the owner, so a match claims only that a rule with the same match and action is present", () => {
    expect(speakerRuleMatchesMitigation({ ...localRule, owner: "another-injector" }, base)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...localRule, owner: undefined }, base)).toBe(true)
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "accepted_local_flow_spec_rib", routes: [{ ...localRule, owner: "another-injector" }], covers: coversAll }
    expect(seen(base, ready)).toBe("confirmed")
  })

  it("compares route targets by their wire identity, as the backend does", () => {
    expect(routeTargetKey("65536:9")).toBe(routeTargetKey("1.0:9"))
    expect(routeTargetKey("65000:9")).not.toBe(routeTargetKey("0.65000:9"))
    expect(routeTargetKey("192.0.2.1:9")).not.toBe(routeTargetKey("1.0:9"))

    for (const invalid of ["", "65000", "192.0.2.1:65536", "65536:65536", "65536.0:9", "1.2.3:9"]) {
      expect(routeTargetKey(invalid)).toBe(`raw:${invalid}`)
    }

    const scoped = { ...base, vpn_scope: { name: "blue", identity: { family: "ipv4" as const, rd: "65000:1" }, route_targets: ["65536:9"] } }
    const rule = { ...localRule, nlri: { ...localRule.nlri, scope: { family: "ipv4" as const, rd: "65000:1" } }, route_targets: ["1.0:9"] }
    expect(speakerRuleMatchesMitigation(rule, scoped)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...rule, route_targets: ["1.0:10"] }, scoped)).toBe(false)
    expect(speakerRuleMatchesMitigation({ ...rule, route_targets: ["0.65536:9"] }, scoped)).toBe(false)
  })

  it("compares prefixes in canonical form, as the backend does", () => {
    const v6 = { ...base, victim_ip: "2001:db8::1", dst_prefix: "2001:db8::1/128" }
    const rule = { ...localRule, nlri: { ...localRule.nlri, dst_prefix: "2001:0DB8:0:0:0:0:0:1/128" } }
    expect(speakerRuleMatchesMitigation(rule, v6)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...rule, nlri: { ...rule.nlri, dst_prefix: "2001:db8::2/128" } }, v6)).toBe(false)
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [rule], covers: coversAll }
    expect(seen(v6, ready)).toBe("confirmed")

    const sourceOnly = { ...base, dst_prefix: "", src_prefix: "198.51.100.0/24" }
    const sourceRule = { ...localRule, nlri: { ...localRule.nlri, dst_prefix: "", src_prefix: "198.51.100.0/24" } }
    expect(speakerRuleMatchesMitigation(sourceRule, sourceOnly)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...sourceRule, nlri: { ...sourceRule.nlri, dst_prefix: "203.0.113.10/32" } }, sourceOnly)).toBe(false)
  })
})

describe("speaker inventory query state", () => {
  const data: SpeakerRoutesResponse = { backend: "rustbgpd", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [localRule] }

  it("reports a failed refresh as an error even while SWR keeps stale data", () => {
    const error = new ApiError(502, JSON.stringify({ code: "speaker_observation_failed", error: "speaker read failed" }))

    expect(speakerInventoryFromQuery({ data, error }, coversAll)).toEqual({ state: "error" })
    expect(seen(base, speakerInventoryFromQuery({ data, error }, coversAll))).toBe("unknown")
  })

  it("reports the coded 501 as unsupported", () => {
    const error = new ApiError(501, JSON.stringify({ code: "speaker_observation_unsupported", error: "not supported" }))

    expect(speakerInventoryFromQuery({ error }, coversAll)).toEqual({ state: "unsupported" })
    expect(speakerInventoryFromQuery({ data, error }, coversAll)).toEqual({ state: "unsupported" })
  })

  it("does not treat 501 without the observation code as unsupported", () => {
    for (const body of [
      "not supported",
      JSON.stringify({ error: "not supported" }),
      JSON.stringify({ code: "speaker_observation_failed", error: "not supported" }),
    ]) {
      expect(speakerInventoryFromQuery({ error: new ApiError(501, body) }, coversAll)).toEqual({ state: "error" })
    }
  })

  it("reports a refused read (403) as a failed read, so the state is unknown", () => {
    const error = new ApiError(403, JSON.stringify({ code: "forbidden", error: "forbidden" }))

    expect(speakerInventoryFromQuery({ data, error }, coversAll)).toEqual({ state: "error" })
    expect(seen(base, speakerInventoryFromQuery({ error }, coversAll))).toBe("unknown")
  })

  it("uses fresh data only when there is no error", () => {
    expect(speakerInventoryFromQuery({}, coversAll)).toEqual({ state: "loading" })
    expect(speakerInventoryFromQuery({ data }, coversAll)).toEqual({ state: "ready", read_at, observation_scope: data.observation_scope, routes: data.routes, covers: coversAll })
  })
})

describe("whether the speaker holds a rule", () => {
  it.each<[string, SpeakerInventoryEvidence, string]>([
    ["a match", ready, "confirmed"],
    ["a miss", empty, "failed"],
    ["a match in a read from before this version of the rule", inventory([localRule], false), "not_yet"],
    ["a miss in a read from before this version of the rule", inventory([], false), "not_yet"],
    ["no read yet", { state: "loading" }, "not_yet"],
    ["a speaker without an inventory", { state: "unsupported" }, "not_reported"],
    ["a failed read", { state: "error" }, "unknown"],
  ])("%s", (_, speaker, state) => {
    expect(seen(base, speaker)).toBe(state)
  })

  // Only the two stamps of the controller count, never the clock of the browser.
  it.each([
    [0, "not_yet"], [500, "not_yet"], [7_999, "not_yet"], [8_000, "failed"], [-1, "failed"],
  ] as const)("judges a miss %i ms after the rule was added as %s", (offset, state) => {
    expect(seen(base, { state: "ready", read_at: readAt(offset), observation_scope: "retained_local_flow_spec_intent", routes: [], covers: coversAll })).toBe(state)
  })

  it("times a miss from creation, so repeated extensions do not hold it back", () => {
    const extended = { ...base, updated_at: readAt(180_000) }
    expect(seen(extended, { state: "ready", read_at: readAt(180_500), observation_scope: "retained_local_flow_spec_intent", routes: [], covers: coversAll })).toBe("failed")
  })

  it.each<[string, Partial<Mitigation>, string]>([
    ["withdrawn", { status: "withdrawn" }, "not_reported"],
    ["expired", { status: "expired" }, "not_reported"],
    ["rejected", { status: "rejected" }, "not_reported"],
    ["of another POP", { pop: "fra1" }, "not_reported"],
    ["of an unknown origin", { origin_mode: null }, "not_reported"],
    ["in dry run", { origin_mode: "dry-run" }, "not_yet"],
    ["pending", { status: "pending" }, "not_yet"],
  ])("does not compare a rule that is %s", (_, override, state) => {
    for (const speaker of [ready, empty]) expect(seen({ ...base, ...override }, speaker)).toBe(state)
  })

  it("does not compare while the POP of this controller is loading or unknown", () => {
    expect(speakerEvidence(base, ready, undefined)).toBe("not_yet")
    expect(speakerEvidence(base, ready, null)).toBe("not_reported")
  })

  it.each<[string, BlackholeExportEvidence | undefined, string]>([
    ["no export read", undefined, "not_reported"],
    ["an observed route", evidence(), "confirmed"],
    ["an observed route from before", evidence({ historical: true }), "unknown"],
    ["no local route", evidence({ status: "no_local_route" }), "failed"],
    ["no local route from before", evidence({ status: "no_local_route", historical: true }), "unknown"],
    ["a failed export read", evidence({ status: "error", error: "timeout" }), "unknown"],
    ["a speaker without export reads", evidence({ status: "unsupported" }), "not_reported"],
    ["no pass yet", evidence({ status: "not_observed", observed_at: null }), "not_yet"],
  ])("takes a blackhole from its own export read: %s", (_, exported, state) => {
    for (const speaker of [ready, empty, { state: "loading" }, { state: "error" }, { state: "unsupported" }] as const) {
      expect(seen({ ...base, action_type: "blackhole", export_evidence: exported }, speaker)).toBe(state)
    }
  })
})
