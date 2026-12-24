import { act, cleanup, renderHook, waitFor } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { speakerEvidence, useSpeakerEvidence } from "@/hooks/use-speaker-evidence"
import type { Mitigation, SpeakerRoutesResponse } from "@/lib/api"
import { appWrapper, deferred, failure, json, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const row: Mitigation = {
  mitigation_id: "rule-1", scope_hash: "scope-1", status: "active", customer_id: null, service_id: null,
  pop: "iad1", victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "discard", rate_bps: null,
  dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53],
  created_at: "2026-10-18T11:59:00Z", updated_at: "2026-10-18T11:59:00Z", expires_at: "2026-10-18T12:10:00Z",
  withdrawn_at: null, triggering_event_id: "event-1", last_event_id: "event-1", reason: "DNS flood detected",
  acknowledged_at: null, acknowledged_by: null, origin_mode: "enforced",
}

const empty: SpeakerRoutesResponse = { backend: "rustbgpd", read_at: "2026-10-18T11:59:30Z", observation_scope: "retained_local_flow_spec_intent", routes: [] }

const healthWith = (gobgp: string) => ({ status: "healthy", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: gobgp }, auth_mode: "none" })

afterEach(cleanup)

describe("freshness of the speaker evidence", () => {
  it("never marks a new row Failed from a read sent before the row appeared, and reads again at once", async () => {
    const second = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "none" }))
    controller.route("GET", "/v1/speaker/routes", () => (++reads === 1 ? json(empty) : second.promise))

    const { wrapper } = appWrapper({ withoutAuth: true })
    const noRows: Mitigation[] = []
    const { result, rerender } = renderHook(({ rows }) => useSpeakerEvidence(rows), { wrapper, initialProps: { rows: noRows } })
    const observed = () => speakerEvidence(row, result.current.speaker, result.current.controllerPop)

    await waitFor(() => expect(result.current.speaker.state).toBe("ready"))
    await waitFor(() => expect(result.current.controllerPop).toBe("iad1"))

    rerender({ rows: [row] })
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(2))
    expect(observed()).toBe("not_yet")

    second.resolve(json(empty))
    await waitFor(() => expect(observed()).toBe("failed"))
  })

  it("takes the read for a new row also when the browser's clock did not move in between", async () => {
    vi.spyOn(performance, "now").mockReturnValue(1000)
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "none" }))
    controller.route("GET", "/v1/speaker/routes", () => json(empty))
    const { wrapper } = appWrapper({ withoutAuth: true })
    const { result } = renderHook(() => useSpeakerEvidence([row]), { wrapper })
    await waitFor(() => expect(result.current.coversRule(row)).toBe(true))
    vi.restoreAllMocks()
  })

  it("does not take a finished read from before the row for the read of it when the browser's clock did not move", async () => {
    vi.spyOn(performance, "now").mockReturnValue(1000)
    const second = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/detail", () => json(healthWith("connected")))
    controller.route("GET", "/v1/speaker/routes", () => (++reads === 1 ? json(empty) : second.promise))
    const { wrapper } = appWrapper({ withoutAuth: true })
    const noRows: Mitigation[] = []
    const { result, rerender } = renderHook(({ rows }) => useSpeakerEvidence(rows), { wrapper, initialProps: { rows: noRows } })
    await waitFor(() => expect(result.current).toMatchObject({ controllerPop: "iad1", speaker: { state: "ready" } }))
    rerender({ rows: [row] })
    await waitFor(() => expect(reads).toBe(2))
    expect(result.current.coversRule(row)).toBe(false)
    expect(speakerEvidence(row, result.current.speaker, result.current.controllerPop)).toBe("not_yet")
    second.resolve(json(empty))
    await waitFor(() => expect(speakerEvidence(row, result.current.speaker, result.current.controllerPop)).toBe("failed"))
    vi.restoreAllMocks()
  })

  it("does not use a read from before the speaker was silent, also after it answers again, and each time anew", async () => {
    let gobgp = "connected"
    let next = deferred<Response>()
    const pending = async () => (await next.promise).clone()
    let routes: () => Response | Promise<Response> = () => json(empty)
    controller.route("GET", "/v1/health/detail", () => json(healthWith(gobgp)))
    controller.route("GET", "/v1/speaker/routes", () => routes())
    const { wrapper, handles } = appWrapper({ withoutAuth: true })
    const { result } = renderHook(() => useSpeakerEvidence([row]), { wrapper })
    const state = () => result.current.speaker.state
    const readHealth = (status: string) => { gobgp = status; return act(async () => { await handles.mutate()("health-detail") }) }
    await waitFor(() => expect(state()).toBe("ready"))
    await waitFor(() => expect(result.current.coversRule(row)).toBe(true))

    routes = pending
    await readHealth("error")
    expect(state()).toBe("error")
    await readHealth("connected")
    expect(state()).toBe("error")
    await act(async () => { next.resolve(json(empty)); await next.promise })
    await waitFor(() => expect(state()).toBe("ready"))

    // The list can still be read while the peers cannot.
    routes = () => json(empty)
    await readHealth("error")
    await waitFor(() => expect(state()).toBe("ready"))
    next = deferred<Response>()
    routes = pending
    await readHealth("error")
    expect(state()).toBe("error")
    await act(async () => { next.resolve(json(empty)); await next.promise })
    await waitFor(() => expect(state()).toBe("ready"))
  })

  it("compares health with the latest failed read, not with the first of them", async () => {
    let routes = () => json(empty)
    controller.route("GET", "/v1/health/detail", () => json(healthWith("connected")))
    controller.route("GET", "/v1/speaker/routes", () => routes())
    const { wrapper, handles } = appWrapper({ withoutAuth: true })
    const { result } = renderHook(() => useSpeakerEvidence([row]), { wrapper })
    const readRoutes = () => act(async () => { await handles.mutate()("speaker-routes").catch(() => {}) })
    await waitFor(() => expect(result.current.coversRule(row)).toBe(true))
    expect(result.current.failedLast).toBe(false)
    routes = () => failure(502)
    await readRoutes()
    expect(result.current).toMatchObject({ failedLast: true, speaker: { state: "error" } })
    await act(async () => { await handles.mutate()("health-detail") })
    expect(result.current).toMatchObject({ failedLast: false, speaker: { state: "error" } })
    await readRoutes()
    expect(result.current).toMatchObject({ failedLast: true, speaker: { state: "error" } })
  })

  it("never lets a read already in flight when a row appears cover that row", async () => {
    const first = deferred<Response>()
    const second = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "none" }))
    controller.route("GET", "/v1/speaker/routes", () => (++reads === 1 ? first.promise : second.promise))

    let discarded = false

    const { wrapper } = appWrapper({
      withoutAuth: true,
      onDiscarded: (key) => { if (key === "speaker-routes") discarded = true },
    })

    const noRows: Mitigation[] = []
    const { result, rerender } = renderHook(({ rows }) => useSpeakerEvidence(rows), { wrapper, initialProps: { rows: noRows } })
    const observed = () => speakerEvidence(row, result.current.speaker, result.current.controllerPop)

    await waitFor(() => expect(result.current.controllerPop).toBe("iad1"))
    expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(1)

    rerender({ rows: [row] })
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(2))

    await act(async () => {
      first.resolve(json(empty))
      await first.promise
    })
    await waitFor(() => expect(discarded).toBe(true))
    expect(observed()).toBe("not_yet")

    second.resolve(json(empty))
    await waitFor(() => expect(observed()).toBe("failed"))
  })

  it("keeps an earlier read for the rule state when only the end moved, but never one from before the rule", async () => {
    const third = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "none" }))
    controller.route("GET", "/v1/speaker/routes", () => (++reads <= 2 ? json(empty) : third.promise))

    const { wrapper } = appWrapper({ withoutAuth: true })
    const noRows: Mitigation[] = []
    const { result, rerender } = renderHook(({ rows }) => useSpeakerEvidence(rows), { wrapper, initialProps: { rows: noRows } })

    await waitFor(() => expect(result.current.speaker.state).toBe("ready"))
    rerender({ rows: [row] })
    expect(result.current.coversRule(row)).toBe(false)
    await waitFor(() => expect(result.current.coversRule(row)).toBe(true))

    const extended: Mitigation = { ...row, updated_at: "2026-10-18T12:00:00Z", expires_at: "2026-10-18T12:20:00Z" }
    const later: Mitigation = { ...row, mitigation_id: "rule-2" }
    rerender({ rows: [extended, later] })
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(3))
    expect(result.current.coversRule(extended)).toBe(true)
    expect(result.current.speaker.state === "ready" && result.current.speaker.covers(extended)).toBe(false)
    expect(result.current.coversRule(later)).toBe(false)
  })

  it("treats a status change that keeps updated_at as a new row version", async () => {
    const second = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "none" }))
    controller.route("GET", "/v1/speaker/routes", () => (++reads <= 2 ? json(empty) : second.promise))

    const { wrapper } = appWrapper({ withoutAuth: true })
    const noRows: Mitigation[] = []
    const pending: Mitigation = { ...row, status: "pending" }
    const { result, rerender } = renderHook(({ rows }) => useSpeakerEvidence(rows), { wrapper, initialProps: { rows: noRows } })

    await waitFor(() => expect(result.current.controllerPop).toBe("iad1"))
    await waitFor(() => expect(result.current.speaker.state).toBe("ready"))
    rerender({ rows: [pending] })
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(2))
    await waitFor(() => expect(result.current.speaker.state === "ready" && result.current.speaker.covers(pending)).toBe(true))

    rerender({ rows: [row] })
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(3))
    expect(speakerEvidence(row, result.current.speaker, result.current.controllerPop)).toBe("not_yet")
  })
})
