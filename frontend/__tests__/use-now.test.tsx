import { act, renderHook, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { WebSocketProvider } from "@/components/websocket-provider"
import { addressesInNeed, useNow } from "@/hooks/use-now"
import type { Event, LocalFlowSpecRule, Mitigation, SignalGroup } from "@/lib/api"
import { appWrapper, deferred, failure, json, useFakeController, type ApiRequest } from "./support/fake-controller"

const controller = useFakeController()
// One clock per test: equal ages are equal times, however long the setup takes.
let start = Date.now()
const at = (seconds: number) => new Date(start + seconds * 1000).toISOString()

function rule(id: string, victim_ip: string, overrides: Partial<Mitigation> = {}): Mitigation {
  return {
    mitigation_id: id, scope_hash: id, status: "active", customer_id: null, service_id: null, pop: "iad1", victim_ip, vector: "udp_flood",
    action_type: "discard", rate_bps: null, dst_prefix: `${victim_ip}/32`, protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600),
    expires_at: at(900), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: id, last_event_id: id, reason: "", acknowledged_at: null,
    acknowledged_by: null, origin_mode: "enforced", ...overrides,
  }
}

const route = (victim_ip: string): LocalFlowSpecRule => ({ nlri: { dst_prefix: `${victim_ip}/32`, src_prefix: null, protocol: 17, dst_ports: [53] }, actions: [{ action_type: "discard" }] })

const group = (victim_ip: string, overrides: Partial<SignalGroup> = {}): SignalGroup => ({
  group_id: `group-${victim_ip}`, victim_ip, vector: "udp_flood", created_at: at(-60), window_expires_at: at(240), derived_confidence: 0.8,
  source_count: 1, status: "open", corroboration_met: false, playbook_name: "udp_flood_large", primary_dimensions: { pops: ["iad1"] }, ...overrides,
})

const report = (victim_ip: string, outcome: Event["outcome"]): Event => ({
  event_id: `event-${victim_ip}`, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at(-9), ingested_at: at(-9), victim_ip, vector: "udp_flood",
  action: "ban", protocol: 17, bps: 1, pps: 1, top_dst_ports_json: "[]", confidence: 0.8, outcome,
})

let mitigations: Mitigation[]
let groups: SignalGroup[]
let events: Event[]

function show() {
  const app = appWrapper({ withoutAuth: true })
  const wrapper = ({ children }: { children: ReactNode }) => <app.wrapper><WebSocketProvider>{children}</WebSocketProvider></app.wrapper>

  return { ...renderHook(() => useNow(), { wrapper }), handles: app.handles }
}

beforeEach(() => {
  start = Date.now()
  mitigations = [rule("held", "203.0.113.1"), rule("missing", "203.0.113.2")]
  groups = []
  events = []
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/health", () => json({ status: "ok", version: "test", auth_mode: "none" }))
  controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "none" }))
  controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec", routes: [route("203.0.113.1")] }))
  controller.route("GET", "/v1/mitigations", () => json({ mitigations, count: mitigations.length, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/signal-groups", () => json({ groups, count: groups.length, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/events", () => json({ events, count: events.length, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1, sources: {} }, revision: "1" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [{ name: "udp_flood_large", match: { vector: "udp_flood" }, steps: [] }], total_playbooks: 1, loaded_at: at(0) }))
})

describe("what is going on now", () => {
  it("reads live rules and unfinished removals, and counts the addresses that need a person", async () => {
    groups = [group("198.51.100.40"), group("198.51.100.41"), group("203.0.113.1")]
    events = [report("198.51.100.40", "awaiting_corroboration"), report("198.51.100.41", "safelisted")]
    const { result } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["198.51.100.40", "203.0.113.2"], isComplete: true }))
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("status")).toBe("active,escalated,withdrawing")
    expect(result.current.rules.map(({ state }) => state.id)).toEqual(["held", "missing"])
    expect(result.current.waiting.map(({ attack }) => attack.problem)).toEqual(["Waiting for a second detector."])
  })

  it("keeps waiting a group with a rule at only one of its locations", async () => {
    groups = [group("198.51.100.40", { primary_dimensions: { pops: ["ams1", "iad1"] } })]
    mitigations = [...mitigations, rule("at-iad", "198.51.100.40", { pop: "iad1" })]
    events = [
      { ...report("198.51.100.40", "awaiting_corroboration"), event_id: "event-ams", pop: "ams1" },
      { ...report("198.51.100.40", "mitigated"), event_id: "event-iad", ingested_at: at(-1) },
    ]
    const { result } = show()
    await waitFor(() => expect(result.current.waiting.map(({ attack }) => attack.problem)).toEqual(["Waiting for a second detector at ams1."]))
    expect(addressesInNeed(result.current)).toEqual({ addresses: ["198.51.100.40", "203.0.113.2"], isComplete: true })
  })

  it("reads the latest reports only when an attack may have no rule", async () => {
    const { result } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["203.0.113.2"], isComplete: true }))
    expect(controller.calls("GET", "/v1/events").filter(({ query }) => !query.has("outcome") && !query.has("attack"))).toHaveLength(0)
  })

  it.each(["failed", "guardrail_rejected", "conflict", "paused"] as const)("counts an attack without a rule whose report was %s", async (outcome) => {
    events = [report("198.51.100.40", outcome)]
    const { result } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["198.51.100.40", "203.0.113.2"], isComplete: true }))
  })

  it("leaves out what is meant to have no rule, what is over, and what a later report settled", async () => {
    events = [
      { ...report("198.51.100.43", "safelisted"), event_id: "later", ingested_at: at(-3) },
      { ...report("198.51.100.42", "no_active_mitigation"), event_id: "over", action: "unban", vector: "unknown", ingested_at: at(-3) },
      report("198.51.100.40", "no_playbook"), report("198.51.100.42", "failed"), report("198.51.100.43", "failed"),
      report("203.0.113.1", "failed"), { ...report("203.0.113.1", "conflict"), event_id: "other", vector: "syn_flood" },
      { ...report("198.51.100.44", "failed"), ingested_at: at(-1000) },
    ]
    const { result } = show()
    await waitFor(() => expect(result.current.attacks).toBe("known"))
    expect(result.current.refused).toEqual([])
  })

  it("ends an attack when only the other answer has the call-off", async () => {
    controller.route("GET", "/v1/events", ({ query }) => {
      const found = query.has("outcome") ? [report("198.51.100.40", "failed")] : [{ ...report("198.51.100.40", "no_active_mitigation"), event_id: "over", action: "unban" as const, ingested_at: at(-3) }]

      return json({ events: found, count: 1, next_cursor: null, has_more: false })
    })
    const { result } = show()
    await waitFor(() => expect(result.current.attacks).toBe("known"))
    expect(result.current.refused).toEqual([])
  })

  it.each([["the open attacks", "/v1/signal-groups"], ["the refused reports", "/v1/events"]])("does not call the list complete when %s take too long to be read again", async (_, path) => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      const { result } = show()
      await waitFor(() => expect(result.current.attacks).toBe("known"))
      controller.route("GET", path, () => deferred<Response>().promise)
      await act(() => vi.advanceTimersByTimeAsync(25_000))
      expect(result.current.attacks).toBe("unknown")
    } finally {
      vi.useRealTimers()
    }
  })

  it("does not say that an old attack still has no rule once the open attacks cannot be read again", async () => {
    const old: Event = {
      ...report("198.51.100.40", "guardrail_rejected"), event_timestamp: at(-7200), ingested_at: at(-7200),
      attack: { state: "open", coverage: "none", rules_refused: 0, rules_live: 0, rules: [], closes_at: at(3600) },
    }
    const answer = (found: Event[]) => json({ events: found, count: found.length, next_cursor: null, has_more: false })
    controller.route("GET", "/v1/events", ({ query }) => answer(query.has("attack") ? [old] : []))
    const { result, handles } = show()
    await waitFor(() => expect(result.current.refused.map(({ outcome }) => outcome)).toEqual(["guardrail_rejected"]))
    expect(result.current.attacks).toBe("known")
    controller.route("GET", "/v1/events", ({ query }) => (query.has("attack") ? failure(500) : answer([])))
    await act(() => handles.mutate()((key) => Array.isArray(key) && key[1] === "held"))
    await waitFor(() => expect(result.current.attacks).toBe("unknown"))
    expect(result.current.refused.map(({ outcome }) => outcome)).toEqual([undefined])
  })

  it("does not confirm an attack from an old list by the latest reports, which can have its end", async () => {
    const held: Event = {
      ...report("198.51.100.40", "guardrail_rejected"),
      attack: { state: "open", coverage: "none", rules_refused: 0, rules_live: 0, rules: [], closes_at: at(3600) },
    }
    const other = report("198.51.100.41", "guardrail_rejected")
    const end: Event = { ...report("198.51.100.40", undefined), event_id: crypto.randomUUID(), action: "unban", ingested_at: at(-1) }
    const answer = (found: Event[]) => json({ events: found, count: found.length, next_cursor: null, has_more: false })
    controller.route("GET", "/v1/events", ({ query }) => answer(query.has("attack") ? [held] : [other]))
    const { result, handles } = show()
    const outcomeOf = (victim: string) => result.current.refused.find(({ victim_ip }) => victim_ip === victim)?.outcome
    await waitFor(() => expect([outcomeOf("198.51.100.40"), outcomeOf("198.51.100.41")]).toEqual(["guardrail_rejected", "guardrail_rejected"]))
    controller.route("GET", "/v1/events", ({ query }) => (query.has("attack") ? failure(500) : answer([end, other])))
    await act(() => handles.mutate()((key) => Array.isArray(key) && key[0] === "events"))
    await waitFor(() => expect(result.current.attacks).toBe("unknown"))
    await waitFor(() => expect([outcomeOf("198.51.100.40"), outcomeOf("198.51.100.41")]).toEqual([undefined, "guardrail_rejected"]))
  })

  it("does not call the list complete when the latest reports or the settings cannot be read again", async () => {
    groups = [group("198.51.100.40")]
    events = [report("198.51.100.40", "awaiting_corroboration")]
    const { result, handles } = show()
    await waitFor(() => expect(result.current.attacks).toBe("known"))
    controller.route("GET", "/v1/events", ({ query }) => (query.has("outcome") || query.has("attack") ? json({ events: [], count: 0, next_cursor: null, has_more: false }) : failure(500)))
    await act(() => handles.mutate()((key) => Array.isArray(key) && key[0] === "events"))
    await waitFor(() => expect(result.current.attacks).toBe("unknown"))

    controller.route("GET", "/v1/events", () => json({ events, count: 1, next_cursor: null, has_more: false }))
    await act(() => handles.mutate()((key) => Array.isArray(key) && key[0] === "events"))
    await waitFor(() => expect(result.current.attacks).toBe("known"))
    controller.route("GET", "/v1/config/correlation", () => failure(500))
    await act(() => handles.mutate()(() => true))
    await waitFor(() => expect(result.current.attacks).toBe("unknown"))
  })

  it("takes the later report when the two answers disagree", async () => {
    controller.route("GET", "/v1/events", ({ query }) => {
      const found = query.has("outcome") ? [report("198.51.100.40", "failed")] : [{ ...report("198.51.100.40", "safelisted"), event_id: "later", ingested_at: at(-3) }]

      return json({ events: found, count: 1, next_cursor: null, has_more: false })
    })
    const { result } = show()
    await waitFor(() => expect(result.current.attacks).toBe("known"))
    expect(result.current.refused).toEqual([])
  })

  it("does not show an old outcome as the last one when later reports are not loaded", async () => {
    controller.route("GET", "/v1/events", ({ query }) => {
      const later = { ...report("203.0.113.9", "mitigated"), event_id: "later", ingested_at: at(-3) }

      return query.has("outcome")
        ? json({ events: [report("198.51.100.40", "failed")], count: 1, next_cursor: null, has_more: false })
        : json({ events: [later], count: 1, next_cursor: null, has_more: true })
    })
    const { result } = show()
    await waitFor(() => expect(result.current.attacks).toBe("unknown"))
    expect(result.current.refused.map(({ victim_ip, outcome }) => [victim_ip, outcome])).toEqual([["198.51.100.40", undefined]])
    // The rule in trouble is certain, the refused attack is not.
    expect(addressesInNeed(result.current)).toEqual({ addresses: ["203.0.113.2"], isComplete: false })
  })

  it("does not give an outcome before the later reports are read", async () => {
    controller.route("GET", "/v1/events", ({ query }) => (query.has("outcome")
      ? json({ events: [report("198.51.100.40", "failed")], count: 1, next_cursor: null, has_more: false })
      : new Promise<Response>(() => {})))
    const { result } = show()
    await waitFor(() => expect(result.current.refused).toHaveLength(1))
    expect(result.current).toMatchObject({ attacks: "loading", refused: [{ victim_ip: "198.51.100.40", outcome: undefined }] })
    expect(addressesInNeed(result.current)).toBeUndefined()
  })

  it("does not count an attack that waits while the reports that can have settled it cannot be read", async () => {
    groups = [group("198.51.100.40")]
    controller.route("GET", "/v1/events", ({ query }) => (query.has("outcome") || query.has("attack") ? json({ events: [], count: 0, next_cursor: null, has_more: false }) : failure(500)))
    const { result } = show()
    await waitFor(() => expect(result.current).toMatchObject({ attacks: "unknown", waiting: [{ isConfirmed: false }] }))
    expect(addressesInNeed(result.current)).toEqual({ addresses: ["203.0.113.2"], isComplete: false })
  })

  it("counts an attack that waits only when a report that settled it would be here", async () => {
    groups = [group("198.51.100.40"), group("198.51.100.41")]
    // The newest reports do not reach back to when the attacks began, and one of the two is not among them.
    controller.route("GET", "/v1/events", ({ query }) => (query.has("outcome") || query.has("attack")
      ? json({ events: [], count: 0, next_cursor: null, has_more: false })
      : json({ events: [report("198.51.100.40", "awaiting_corroboration")], count: 1, next_cursor: null, has_more: true })))
    const { result } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["198.51.100.40", "203.0.113.2"], isComplete: false }))
    expect(result.current.waiting).toHaveLength(2)
  })

  it.each([["iad1", false], ["ams1", true]])("confirms a location without a rule only by its own report: %s", async (pop, isConfirmed) => {
    groups = [group("198.51.100.40", { primary_dimensions: { pops: ["ams1", "iad1"] } })]
    mitigations = [...mitigations, rule("at-iad", "198.51.100.40", { pop: "iad1" })]
    controller.route("GET", "/v1/events", ({ query }) => (query.has("outcome") || query.has("attack")
      ? json({ events: [], count: 0, next_cursor: null, has_more: false })
      : json({ events: [{ ...report("198.51.100.40", "awaiting_corroboration"), pop }], count: 1, next_cursor: null, has_more: true })))
    const { result } = show()
    await waitFor(() => expect(result.current).toMatchObject({ attacks: isConfirmed ? "known" : "unknown", waiting: [{ attack: { places: [{ pop: "ams1" }] }, isConfirmed }] }))
  })

  it("counts an address once in every spelling, and each rule that matches only a source", async () => {
    const sourceOnly = (id: string, src_prefix: string) => rule(id, "any", { dst_prefix: "0.0.0.0/0", src_prefix })
    mitigations = [rule("v6", "2001:db8::10"), rule("mapped", "::ffff:203.0.113.10"), sourceOnly("one", "198.51.100.0/25"), sourceOnly("two", "198.51.100.128/25")]
    events = [{ ...report("2001:0DB8::0010", "failed"), vector: "syn_flood" }, { ...report("203.0.113.10", "failed"), vector: "syn_flood" }]
    const { result } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["203.0.113.10", "2001:db8::10", "198.51.100.0/25 → any", "198.51.100.128/25 → any"], isComplete: true }))
  })

  it("takes the newer of two answers about the same report", async () => {
    events = [report("198.51.100.40", "failed"), report("198.51.100.41", "failed")].map((event) => ({ ...event, ingested_at: at(-60) }))
    let refusals: Event[] | null = events
    controller.route("GET", "/v1/events", ({ query }) => {
      if (query.has("outcome") && !refusals) return failure(503)
      const start = query.get("start")
      const found = refusals && query.has("outcome") ? refusals : events.filter(({ ingested_at }) => !start || ingested_at >= start)

      return json({ events: found, count: found.length, next_cursor: null, has_more: false })
    })
    const { result, handles } = show()
    const refused = () => result.current.refused.map(({ victim_ip }) => victim_ip).toSorted()
    const refresh = () => act(() => handles.mutate()((key) => Array.isArray(key) && key[0] === "events"))
    await waitFor(() => expect(refused()).toEqual(["198.51.100.40", "198.51.100.41"]))

    // The refusals cannot be read, and the reports say what came of the first one since.
    refusals = null
    events = [{ ...events[0], outcome: "safelisted" }, events[1]]
    await refresh()
    await waitFor(() => expect(refused()).toEqual(["198.51.100.41"]))

    // The second one is too old to be read again with the reports, but it is no refusal any more.
    events = [{ ...report("203.0.113.9", "mitigated"), ingested_at: at(-1) }, ...events]
    await refresh()
    refusals = [{ ...report("198.51.100.42", "failed"), ingested_at: at(-30) }]
    await refresh()
    await waitFor(() => expect(refused()).toEqual(["198.51.100.42"]))
  })

  it("finds the later outcome of an attack behind hundreds of other reports", async () => {
    const others = Array.from({ length: 400 }, (_, index) => ({ ...report("203.0.113.9", "mitigated"), event_id: `other-${index}`, ingested_at: at(-2) }))
    events = [...others, { ...report("198.51.100.40", "safelisted"), event_id: "later", ingested_at: at(-3) }, report("198.51.100.40", "failed")]
    controller.route("GET", "/v1/events", ({ query }) => {
      const limit = Number(query.get("limit"))
      const found = query.has("outcome") ? events.filter(({ outcome }) => outcome === "failed") : events

      return json({ events: found.slice(0, limit), count: 1, next_cursor: null, has_more: found.length > limit })
    })
    const { result } = show()
    await waitFor(() => expect(result.current.attacks).toBe("known"))
    expect(result.current.refused).toEqual([])
  })

  it("does not say that an attack has no rule when the rules could not be read", async () => {
    groups = [group("198.51.100.40")]
    events = [report("198.51.100.40", "awaiting_corroboration"), report("198.51.100.41", "failed")]
    controller.route("GET", "/v1/mitigations", () => failure(503))
    const { result } = show()
    await waitFor(() => expect(result.current).toMatchObject({ status: "failed", attacks: "known" }))
    expect(result.current).toMatchObject({ waiting: [], refused: [] })
  })

  it("does not count from old reports when they cannot be read again", async () => {
    const { result, handles } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["203.0.113.2"], isComplete: true }))
    controller.route("GET", "/v1/events", () => failure(500))
    await act(() => handles.mutate()((key) => Array.isArray(key) && key[0] === "events"))
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: ["203.0.113.2"], isComplete: false }))
  })

  it("says that health is old when it cannot be read again, and that an export problem is from then", async () => {
    const problem = { mitigation_id: "held", prefix: "203.0.113.1/32", reason: "family_not_negotiated", message: "Family not negotiated.", observed_at: at(-9), retained: false }
    const exports = { historical: false, observed_at: at(-9), rules: 2, counts: { committed: 1, withheld: 1, pending: 0 }, errors: 0, no_local_route: 0, unexported: [problem] }
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "none", speaker: { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true, flowspec_export: true }, flowspec_exports: exports } }))
    const { result, handles } = show()
    const state = () => result.current.rules.find(({ mitigation }) => mitigation.mitigation_id === "held")?.state
    await waitFor(() => expect(state()?.id).toBe("not_exported"))
    expect(state()?.detail).not.toMatch(/earlier read/)
    expect(result.current.healthIsCurrent).toBe(true)
    controller.route("GET", "/v1/health/detail", () => failure(500))
    await act(() => handles.mutate()("health-detail"))
    await waitFor(() => expect(result.current.healthIsCurrent).toBe(false))
    // A problem that was known does not turn into "active".
    expect(state()).toMatchObject({ id: "not_exported", detail: expect.stringMatching(/from an earlier read/) })
  })

  it("does not call the list complete while health is unknown, because a standby controller lists less", async () => {
    mitigations = [rule("held", "203.0.113.1")]
    const { result, handles } = show()
    await waitFor(() => expect(addressesInNeed(result.current)).toEqual({ addresses: [], isComplete: true }))
    controller.route("GET", "/v1/health/detail", () => failure(500))
    await act(() => handles.mutate()("health-detail"))
    await waitFor(() => expect(addressesInNeed(result.current)).toBeNull())
  })

  it("claims nothing about the rules while the speaker does not answer, and reads again as soon as it does", async () => {
    const problem = { mitigation_id: "held", prefix: "203.0.113.1/32", reason: "family_not_negotiated", message: "Family not negotiated.", observed_at: at(-9), retained: false }
    const exports = { historical: false, observed_at: at(-9), rules: 2, counts: { committed: 1, withheld: 1, pending: 0 }, errors: 0, no_local_route: 0, unexported: [problem] }
    const slow = deferred<Response>()
    let isDown = false
    controller.route("GET", "/v1/health/detail", () => json({ status: "degraded", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: isDown ? "error" : "connected" }, auth_mode: "none", speaker: { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true, flowspec_export: true }, flowspec_exports: exports } }))
    const readAt = at(0)
    const good = json({ backend: "mock", read_at: readAt, observation_scope: "adapter_local_flow_spec", routes: [route("203.0.113.1")] })
    controller.route("GET", "/v1/speaker/routes", () => (isDown ? slow.promise : good.clone()))
    const { result, handles } = show()
    const states = () => result.current.rules.map(({ state }) => state.id)
    await waitFor(() => expect(states()).toEqual(["not_exported", "missing"]))
    isDown = true
    const before = controller.calls("GET", "/v1/speaker/routes").length
    await act(() => handles.mutate()("health-detail"))
    // The last answer about the rules was good, and the next one takes its time.
    await waitFor(() => expect(states()).toEqual(["speaker_unreadable", "speaker_unreadable"]))
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes").length).toBeGreaterThan(before))
    await act(async () => { slow.resolve(failure(502)); await slow.promise })
    expect(states()).toEqual(["speaker_unreadable", "speaker_unreadable"])
    expect(result.current.context.speakerEvidence.lastReadAt).toBe(readAt)
    isDown = false
    await act(() => handles.mutate()("health-detail"))
    await waitFor(() => expect(states()).toEqual(["not_exported", "missing"]))
  })

  it.each(["/v1/mitigations", "/v1/signal-groups", "/v1/config/correlation", "/v1/events"])("never counts zero when %s cannot be read", async (path) => {
    mitigations = []
    const seen: ApiRequest[] = []
    controller.route("GET", path, (request) => {
      seen.push(request)

      return failure(503)
    })

    const { result } = show()
    await waitFor(() => expect(seen).not.toHaveLength(0))
    await waitFor(() => expect(addressesInNeed(result.current)).toBeNull())
  })

  it("keeps the objects of a rule that did not change, so its row is not drawn again", async () => {
    const { result, handles } = show()
    await waitFor(() => expect(result.current.rules.map(({ state }) => state.id)).toEqual(["held", "missing"]))
    const [before] = result.current.rules
    mitigations = [mitigations[0], { ...mitigations[1], expires_at: at(1200) }]
    await act(() => handles.mutate()("live-rules"))
    await waitFor(() => expect(result.current.rules[1].mitigation.expires_at).toBe(mitigations[1].expires_at))
    expect(result.current.rules[0].mitigation).toBe(before.mitigation)
    expect(result.current.rules[0].state).toBe(before.state)
  })
})
