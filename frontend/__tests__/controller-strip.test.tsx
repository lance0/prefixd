import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { ControllerStrip } from "@/components/dashboard/controller-strip"
import { Shell } from "@/components/dashboard/shell"
import { WebSocketProvider } from "@/components/websocket-provider"
import type { HealthResponse } from "@/lib/api"
import { recordApiResponse } from "@/lib/freshness"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
let served: HealthResponse | undefined
let monotonic = 1000

beforeEach(() => {
  monotonic = 1000
  vi.spyOn(performance, "now").mockImplementation(() => monotonic)
  served = {
    status: "healthy", mode: "enforced", version: "test", pop: "test", uptime_seconds: 10,
    bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" },
    auth_mode: "credentials", bgp_session_up: false,
    protection_warnings: [], playbook_ttl_warnings: [],
    speaker: { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } },
  }
  controller.route("GET", "/v1/health/detail", () => {
    if (!served) return deferred<Response>().promise
    const { bgp_session_up: _derived, ...wire } = served

    return json(wire)
  })
  controller.route("GET", "/v1/speaker/routes", readSpeaker)
  signIn(controller, "credentials", operatorResponse("operator"))
})

const readSpeaker = () => json({ backend: "mock", read_at: "2026-12-21T02:00:00Z", observation_scope: "adapter_local_flow_spec", routes: [] })

afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

function lease(state: NonNullable<NonNullable<HealthResponse["speaker"]>["lease"]>["state"], remaining: number | null = null) {
  served!.speaker!.lease = { state, remaining_seconds: remaining }
}

async function show(url = "/") {
  const view = renderApp(<ControllerStrip />, { url })
  await waitFor(() => expect(controller.calls("GET", "/v1/health/detail")).toHaveLength(1))
  await settle()

  return view
}

describe("controller strip", () => {
  it("mounts exactly one warning inside the page header using health detail", async () => {
    signIn(controller, "none", null)
    served!.status = "standby"
    // Leave the independent realtime transport connecting while HTTP answers.
    vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
    renderApp(<WebSocketProvider><Shell>Page</Shell></WebSocketProvider>)
    await waitFor(() => expect(screen.getByLabelText("Controller warning")).toHaveTextContent("Standby. This controller cannot change rules."))
    const banner = screen.getByLabelText("Controller warning")
    expect(banner.closest("header")).toBeInTheDocument()
    expect(screen.getAllByLabelText("Controller warning")).toHaveLength(1)
    expect(controller.calls("GET", "/v1/health/detail")).toHaveLength(1)
    expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(0)
  })

  it.each(["none", "live"] as const)("shows no warning for fresh %s lease state", async state => {
    lease(state, state === "live" ? 60 : null)
    await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("warns when a live lease is overdue and clears after a successful renewal", async () => {
    lease("live", 0)
    served!.speaker!.lease!.renewal_overdue = true
    const view = await show()
    expect(screen.getByRole("status")).toHaveTextContent("Lease renewal overdue (about 0 s left)")
    expect(screen.getByRole("status")).not.toHaveTextContent("expired")
    lease("live", 60)
    served!.speaker!.lease!.renewal_overdue = false
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("shows an open operations incident with its causes", async () => {
    served!.operations = {
      status: "degraded",
      incidents: [{
        incident_id: "incident-1",
        pop: "test",
        kind: "controller",
        causes: ["withdrawal_pending", "reconciliation_failing"],
        opened_at: "2026-12-21T02:00:00Z",
        updated_at: "2026-12-21T02:01:00Z",
        resolved_at: null,
      }],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(/^Controller incident open since 21 Dec( 2026)? 02:00:00 UTC \(.+ ago\): pending withdrawals, reconciliation failing\.$/)
  })

  it("shows both controller and detector incidents when both classes are open", async () => {
    served!.operations = {
      status: "degraded",
      incidents: [
        {
          incident_id: "incident-ctrl",
          pop: "test",
          kind: "controller",
          causes: ["withdrawal_pending"],
          opened_at: "2026-12-21T02:00:00Z",
          updated_at: "2026-12-21T02:01:00Z",
          resolved_at: null,
        },
        {
          incident_id: "incident-det",
          pop: "test",
          kind: "detector",
          causes: ["detector_silent"],
          opened_at: "2026-12-21T01:00:00Z",
          updated_at: "2026-12-21T01:05:00Z",
          resolved_at: null,
        },
      ],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(/^Controller incident open since .+: pending withdrawals\./)
    fireEvent.click(screen.getByRole("button", { name: "1 more warning" }))
    const dialog = await screen.findByRole("dialog", { name: "More warnings" })
    expect(dialog).toHaveTextContent(/Detector incident open since .+: a detector missed its heartbeat\. See detectors/)
  })

  it("says in plain words which detector check failed and links to the detectors", async () => {
    const incident = { incident_id: "incident-1", pop: "test", opened_at: "2026-12-21T02:00:00Z", updated_at: "2026-12-21T02:01:00Z", resolved_at: null }
    served!.operations = { status: "degraded", incidents: [{ ...incident, kind: "detector", causes: ["detector_silent", "detector_traffic_stale"] }] }
    const view = await show()
    expect(screen.getByRole("status")).toHaveTextContent(/: a detector missed its heartbeat, a detector's traffic counters are not advancing\. See detectors$/)
    expect(screen.getByRole("link", { name: "See detectors" })).toHaveAttribute("href", "/correlation")
    served!.operations = { status: "degraded", incidents: [{ ...incident, kind: "controller", causes: ["speaker_observation"] }] }
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent(/: speaker observation failing\.$/)
    expect(screen.queryByRole("link", { name: "See detectors" })).not.toBeInTheDocument()

    served!.operations = {
      status: "degraded",
      incidents: [{
        ...incident,
        kind: "controller",
        causes: ["router_session_down", "future_unknown_cause"],
        detail: "Router sessions at test: 1 down (192.0.2.1 (edge-1): active)",
      }],
    }
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent(
      /: router session down, future_unknown_cause\. Router sessions at test: 1 down \(192\.0\.2\.1 \(edge-1\): active\)$/,
    )
  })

  it.each([
    [undefined, "Operations incident state is unavailable."],
    ["read_failed", "Operations incident state is unavailable."],
    ["not_confirmed", "Operations state is not confirmed: evidence is missing or still being confirmed. Oldest pending withdrawal: 120 s."],
  ] as const)("tells an unconfirmed evaluation apart from a failed read: %s", async (reason, text) => {
    served!.withdrawal_backlog = { status: "observed", pending: 1, oldest_age_seconds: 120 }
    served!.operations = { status: "unknown", reason, incidents: [] }
    await show()
    expect(screen.getByRole("status").textContent).toBe(text)
  })

  it("names an old pending withdrawal while evaluation is unconfirmed", async () => {
    served!.withdrawal_backlog = { status: "observed", pending: 2, oldest_age_seconds: 150.4 }
    served!.operations = { status: "unknown", reason: "not_confirmed", incidents: [] }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(/^Operations state is not confirmed: evidence is missing or still being confirmed\. Oldest pending withdrawal: 150 s\.$/)
  })

  it("keeps an enforcement warning ahead of an open operations incident", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "flowspec_export_unexported", message: "unexported" }]
    served!.operations = {
      status: "degraded",
      incidents: [{
        incident_id: "incident-1",
        pop: "test",
        kind: "controller",
        causes: ["reconciliation_failing"],
        opened_at: "2026-12-21T02:00:00Z",
        updated_at: "2026-12-21T02:01:00Z",
        resolved_at: null,
      }],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("An active FlowSpec rule is not exported to any Established router.")
  })

  it.each([
    ["the speaker does not answer", { gobgp: "error", errors: 0 }],
    ["no export could be read", { gobgp: "connected", errors: 1 }],
  ])("does not repeat what was exported before when %s", async (_name, { gobgp, errors }) => {
    served!.status = "degraded"
    served!.gobgp = { status: gobgp }
    served!.reasons = ["peer_observation_failed", "flowspec_export_unexported", "flowspec_export_error"].map((code) => ({ code, message: "" }))
    served!.speaker!.flowspec_exports = { historical: false, observed_at: "2026-12-21T02:00:00Z", rules: 1, counts: { committed: 0, withheld: 1, pending: 0 }, errors, no_local_route: 0, unexported: [] }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Router peer observation failed.")
    fireEvent.click(screen.getByRole("button", { name: "1 more warning" }))
    expect(await screen.findByRole("dialog", { name: "More warnings" })).toHaveTextContent(/^FlowSpec export evidence is incomplete or failed\.$/)
  })

  it("says that no blackhole export could be read, for which the controller has no reason of its own", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "blackhole_export_unexported", message: "" }]
    served!.speaker!.blackhole_exports = { historical: false, observed_at: "2026-12-21T02:00:00Z", blackholes: 1, counts: { committed: 0, withheld: 1, pending: 0 }, errors: 1, no_local_route: 0, unexported: [] }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Blackhole exports could not be read.")
  })

  it("says once that the speaker could not be read, with the time of the last read", async () => {
    signIn(controller, "none", null)
    let isDown = false
    vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
    controller.route("GET", "/v1/speaker/routes", () => (isDown ? failure(502) : readSpeaker()))
    const { mutate } = renderApp(<WebSocketProvider><Shell>Page</Shell></WebSocketProvider>)
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes")).not.toHaveLength(0))
    await settle()
    isDown = true
    monotonic = 2000
    served!.status = "degraded"
    served!.gobgp = { status: "error" }
    served!.reasons = ["peer_observation_failed", "daemon_observation_failed", "flowspec_export_unexported", "flowspec_export_error"].map((code) => ({ code, message: "" }))
    await act(() => mutate()("health-detail"))
    await waitFor(() => expect(screen.getByLabelText("Controller warning")).toHaveTextContent(/^The speaker could not be read\. Whether it holds or exports the rules is not known\. Last read .*02:00:00.*UTC\./))
    expect(screen.queryByRole("button", { name: /more warning/ })).not.toBeInTheDocument()
  })

  it("keeps an export problem when only the list of the speaker could not be read", async () => {
    signIn(controller, "none", null)
    vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
    controller.route("GET", "/v1/speaker/routes", () => failure(502))
    served!.status = "degraded"
    served!.reasons = [{ code: "flowspec_export_unexported", message: "" }]
    const { mutate } = renderApp(<WebSocketProvider><Shell>Page</Shell></WebSocketProvider>)
    const strip = () => screen.getByLabelText("Controller warning")
    await waitFor(() => expect(strip()).toHaveTextContent("The speaker could not be read."))
    monotonic = 2000
    await act(() => mutate()("health-detail"))
    await waitFor(() => expect(strip()).toHaveTextContent(/^The speaker could not be read\. Whether it holds the rules is not known\./))
    fireEvent.click(screen.getByRole("button", { name: "1 more warning" }))
    expect(await screen.findByRole("dialog", { name: "More warnings" })).toHaveTextContent("An active FlowSpec rule is not exported to any Established router.")
  })

  it("warns that an active rule is not exported when no router is set up", async () => {
    served!.status = "degraded"
    served!.active_mitigations = 1
    served!.router_sessions = { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} }
    served!.reasons = [{ code: "flowspec_export_unexported", message: "An active FlowSpec rule is committed to no Established peer; see speaker.flowspec_exports.unexported." }]
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("An active FlowSpec rule is not exported to any Established router.")
  })

  it("shows no warning when no router is set up and no rule is active", async () => {
    served!.router_sessions = { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} }
    await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("shows a down router with active rules using its description", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "An enabled router session is not Established; active rules are not applied there. See router_sessions." }]
    served!.router_sessions = {
      status: "observed",
      configured: 2,
      disabled: 0,
      established: 1,
      down: [{ peer: "192.0.2.1", state: "active", description: "edge-router" }],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Router edge-router is not connected. Active rules are not applied there.")
  })

  it("shows the peer address when no router description exists", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "router down" }]
    served!.router_sessions = {
      status: "observed",
      configured: 2,
      disabled: 0,
      established: 1,
      down: [
        { peer: "192.0.2.1", state: "active" },
        { peer: "192.0.2.2", state: "idle" },
      ],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Routers 192.0.2.1 and 192.0.2.2 are not connected. Active rules are not applied there.")
  })

  it("shows a lease expiry before a down router", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "router down" }]
    served!.router_sessions = {
      status: "observed",
      configured: 2,
      disabled: 0,
      established: 1,
      down: [{ peer: "192.0.2.1", state: "active" }],
    }
    lease("expired", 0)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Injection lease expired")
    expect(screen.getByRole("status")).not.toHaveTextContent("not connected")
  })

  it("says how many down routers are hidden", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "router down" }]
    served!.router_sessions = {
      status: "observed",
      configured: 36,
      disabled: 0,
      established: 1,
      down: Array.from({ length: 32 }, (_, index) => ({ peer: `192.0.2.${index + 1}`, state: "active" })),
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Routers 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5, 192.0.2.6, 192.0.2.7, 192.0.2.8, 192.0.2.9, 192.0.2.10, 192.0.2.11, 192.0.2.12, 192.0.2.13, 192.0.2.14, 192.0.2.15, 192.0.2.16, 192.0.2.17, 192.0.2.18, 192.0.2.19, 192.0.2.20, 192.0.2.21, 192.0.2.22, 192.0.2.23, 192.0.2.24, 192.0.2.25, 192.0.2.26, 192.0.2.27, 192.0.2.28, 192.0.2.29, 192.0.2.30, 192.0.2.31, 192.0.2.32, and 3 more are not connected.")
  })

  it.each([
    ["max_prefix_latched", "latched down after reaching its maximum-prefix limit"],
    ["session_crash_latched", "latched down after a session crash"],
    ["pfx_ct", "held down by GoBGP at its prefix-count limit"],
    ["admin_state_unknown", "in an unknown administrative state"],
  ] as const)("shows a human-readable reason for held peer %s", async (state, phrase) => {
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "router down" }]
    served!.router_sessions = {
      status: "observed",
      configured: 2,
      disabled: 0,
      established: 1,
      down: [{ peer: "192.0.2.1", state, description: "edge-held" }],
      admin_state: { "192.0.2.1": state === "admin_state_unknown" ? "unknown" : state },
    }
    await show()
    const banner = screen.getByRole("status")
    expect(banner).toHaveTextContent(`Router edge-held is ${phrase}. Active rules are not applied there.`)
    expect(banner).not.toHaveTextContent(state)
  })

  it("humanizes a latch named by an older controller without admin_state", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "router down" }]
    served!.router_sessions = {
      status: "observed",
      configured: 2,
      disabled: 0,
      established: 1,
      down: [{ peer: "192.0.2.1", state: "max_prefix_latched", description: "edge-held" }],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Router edge-held is latched down after reaching its maximum-prefix limit. Active rules are not applied there.")
  })

  it("shows other degraded reasons without API field paths", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "database_unavailable", message: "The number of active rules could not be read; see database and the controller log." }]
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("The number of active rules could not be read")
    expect(screen.getByRole("status")).not.toHaveTextContent("see database")
  })

  it.each([
    ["blackhole_export_error", "Blackhole export evidence is incomplete or failed."],
    ["upstream_blackhole_not_sent", "A blackhole may not have reached the edge router of a chosen transit provider."],
    ["schema_mismatch", "Database and controller schema versions differ."],
    ["schema_unavailable", "The applied database schema version could not be read."],
  ])("shows plain text for %s", async (code, text) => {
    served!.status = "degraded"
    served!.reasons = [{ code, message: "see schema_migrations" }]
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(text)
    expect(screen.getByRole("status")).not.toHaveTextContent("schema_migrations")
  })

  it("allows an enforced controller without leases", async () => {
    await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
    expect(controller.requests.map(request => request.path)).toEqual(["/v1/health/detail", "/v1/auth/me"])
  })

  it.each(["renewal_failing", "expired", "live", "estimate_lapsed", "unknown"] as const)("suppresses historical %s lease warnings only for known empty intent", async state => {
    lease(state, state === "estimate_lapsed" || state === "unknown" ? null : 0)
    served!.speaker!.lease!.has_leased_intent = false
    served!.speaker!.lease!.renewal_overdue = state === "renewal_failing" || state === "live"
    const view = await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
    served!.speaker!.lease!.has_leased_intent = true
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent(/Lease renewal|Injection lease (expired|estimate elapsed|state is unknown)/)
  })

  it("does not hide a failed health read behind cached empty intent", async () => {
    lease("expired", 0)
    served!.speaker!.lease!.has_leased_intent = false
    const view = await show()
    controller.route("GET", "/v1/health/detail", () => failure(503, "offline"))
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent("Controller health unavailable")
  })

  it.each([
    ["renewal_failing", "Lease renewal failing (about 40 s left)"],
    ["expired", "Injection lease expired"],
    ["not_renewing", "Injection lease is not renewing"],
    ["standby", "Lease state unknown in standby"],
  ] as const)("shows the %s warning", async (state, message) => {
    lease(state, 40)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(message)
    expect(screen.getAllByLabelText("Controller warning")).toHaveLength(1)
  })

  it.each([
    ["estimate_lapsed", "Injection lease estimate elapsed. Waiting for the speaker to confirm the lease; leased rules may lapse."],
    ["unknown", "Injection lease state is unknown. Leased rules may not be active. Refresh health before acting."],
  ] as const)("warns on %s with a null remainder instead of showing a countdown or green", async (state, message) => {
    lease(state, null)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(message)
    expect(screen.getByRole("status")).not.toHaveTextContent(/s left|Time remaining/)
    expect(screen.getAllByLabelText("Controller warning")).toHaveLength(1)
  })

  it.each([null, true] as const)("never treats an unknown lease state as healthy when intent is %s", async intent => {
    lease("unknown", null)
    served!.speaker!.lease!.has_leased_intent = intent
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Injection lease state is unknown. Leased rules may not be active. Refresh health before acting.")
  })

  it.each([
    ["lease_estimate_lapsed", "Injection lease estimate elapsed; waiting for the speaker to confirm it."],
    ["lease_unknown", "Injection lease state is unknown."],
  ] as const)("shows plain text for %s degraded reason", async (code, text) => {
    served!.status = "degraded"
    served!.reasons = [{ code, message: "see speaker.lease" }]
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(text)
    expect(screen.getByRole("status")).not.toHaveTextContent("see speaker.lease")
  })

  it.each(["dry-run", "enforced"] as const)("prioritizes standby over %s and a failed lease", async mode => {
    served!.status = "standby"
    served!.mode = mode
    lease("renewal_failing", 40)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Standby. This controller cannot change rules.")
    expect(screen.getByRole("status")).not.toHaveTextContent(/Dry run|s left/)
  })

  it.each(["expired", "not_renewing"] as const)("prioritizes dry-run over %s", async state => {
    served!.mode = "dry-run"
    lease(state)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Dry run. This controller sends no routing changes.")
    expect(screen.getByRole("status")).not.toHaveTextContent(/expired|not renewing/)
  })

  it("shows dry-run even without a lease", async () => {
    served!.mode = "dry-run"
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Dry run.")
  })

  it("keeps missing mode unknown", async () => {
    delete served!.mode
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Controller operation mode is unknown")
  })

  it("keeps an unknown lease state visible", async () => {
    controller.route("GET", "/v1/health/detail", () => json({
      ...served, speaker: { ...served!.speaker, lease: { state: "future", remaining_seconds: 60 } },
    }))
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Injection lease state is unknown")
  })

  it.each([null, -1, Number.NaN])("does not invent a countdown from %s", async remaining => {
    lease("renewal_failing", remaining)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Time remaining is unavailable")
    expect(screen.getByRole("status")).not.toHaveTextContent("s left")
  })

  it("shows loading without claiming health", async () => {
    served = undefined
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Checking controller health")
  })

  it("counts down from receipt age, clamps at zero, then marks a stalled read stale", async () => {
    lease("renewal_failing", 12)
    vi.useFakeTimers()
    renderApp(<ControllerStrip />, { withoutAuth: true })
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(screen.getByRole("status")).toHaveTextContent("about 12 s left")
    controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)
    monotonic += 5000
    act(() => { vi.advanceTimersByTime(5000) })
    expect(screen.getByRole("status")).toHaveTextContent("about 7 s left")
    monotonic += 9999
    act(() => { vi.advanceTimersByTime(9999) })
    expect(screen.getByRole("status")).toHaveTextContent("about 0 s left")
    monotonic += 1
    act(() => { vi.advanceTimersByTime(1) })
    expect(screen.getByRole("status")).toHaveTextContent("Controller health is stale")
    expect(screen.getByRole("status")).not.toHaveTextContent("s left")
    vi.setSystemTime(new Date("2000-01-01T00:00:00Z"))
    act(() => { vi.advanceTimersByTime(5000) })
    expect(screen.getByRole("status")).toHaveTextContent(/^The controller has not answered for 20 seconds\. This page shows what was true at \d\d:\d\d:\d\d UTC\.$/)
  })

  it.each(["live", "renewal_failing", "expired"] as const)("replaces cached %s state on error and clears the warning after recovery", async state => {
    lease(state, 40)
    const view = await show()
    controller.route("GET", "/v1/health/detail", () => failure(503, "offline"))
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent("Controller health unavailable")
    expect(screen.getByRole("status")).not.toHaveTextContent(/s left|expired|live/)
    lease("live", 60)
    controller.route("GET", "/v1/health/detail", () => json(served))
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("replaces a cached live lease after its receipt becomes stale", async () => {
    lease("live", 60)
    const view = await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
    monotonic += 20000
    // Another request answered, so only health is old.
    recordApiResponse(true)
    view.rerender(<ControllerStrip />)
    expect(screen.getByRole("status")).toHaveTextContent("Controller health is stale")
  })

  it("leads with the most serious of several warnings and lists the others in order", async () => {
    served!.mode = "dry-run"
    served!.status = "degraded"
    served!.reasons = [{ code: "router_session_down", message: "router down" }]
    served!.router_sessions = { status: "observed", configured: 2, disabled: 0, established: 1, down: [{ peer: "192.0.2.1", state: "active", description: "edge2" }] }
    served!.automation = { state: "paused", paused_at: "2026-12-21T02:00:00Z", paused_by: "alice", reason: "maintenance" }
    served!.operations = {
      status: "degraded",
      incidents: [{ incident_id: "incident-1", pop: "test", kind: "controller", causes: ["withdrawal_pending"], opened_at: "2026-12-21T02:00:00Z", updated_at: "2026-12-21T02:01:00Z", resolved_at: null }],
    }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(/^Dry run\. This controller sends no routing changes\.Automation is paused\./)
    fireEvent.click(screen.getByRole("button", { name: "2 more warnings" }))
    const items = within(await screen.findByRole("dialog", { name: "More warnings" })).getAllByRole("listitem")
    expect(items.map((item) => item.querySelector("strong")?.textContent?.replace(/ since.*/, ""))).toEqual([
      "Router edge2 is not connected.", "Controller incident open",
    ])
  })

  it("shows a database failure and paused automation without a click", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "database_unavailable", message: "" }]
    served!.automation = { state: "paused" }
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("The number of active rules could not be read.")
    expect(screen.getByRole("status")).toHaveTextContent("Automation is paused. Detectors add and extend nothing,")
    expect(screen.queryByRole("button", { name: /more warning/ })).not.toBeInTheDocument()
  })

  it("orders every kind of warning by how serious it is", async () => {
    served = {
      ...served!, status: "standby", mode: undefined, auth_mode: "none",
      reasons: [{ code: "database_unavailable", message: "" }],
      automation: { state: "unknown" },
      operations: { status: "unknown", reason: "read_failed", incidents: [] },
    }
    lease("expired", 0)
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Standby.")
    expect(screen.getByRole("status")).toHaveTextContent("Authentication disabled. Anyone who can reach this page has full access.")
    fireEvent.click(screen.getByRole("button", { name: "3 more warnings" }))
    const texts = within(await screen.findByRole("dialog", { name: "More warnings" })).getAllByRole("listitem").map((item) => item.textContent)
    expect(texts).toEqual([
      "Controller operation mode is unknown. Refresh health before acting.",
      "Injection lease expired. Leased rules may no longer be active.",
      "Operations incident state is unavailable.",
    ])
  })

  it("lists every reason for degraded once, without those that a more exact warning names", async () => {
    served!.status = "degraded"
    served!.reasons = ["lease_expired", "router_session_down", "database_unavailable", "daemon_not_ready", "future_one", "future_two"].map((code) => ({ code, message: "" }))
    served!.router_sessions = { status: "observed", configured: 1, disabled: 0, established: 0, down: [{ peer: "192.0.2.1", state: "active" }] }
    lease("expired", 0)
    await show()
    fireEvent.click(screen.getByRole("button", { name: "4 more warnings" }))
    const texts = within(await screen.findByRole("dialog", { name: "More warnings" })).getAllByRole("listitem").map((item) => item.textContent)
    expect(texts).toEqual([
      "Router 192.0.2.1 is not connected. Active rules are not applied there.",
      "The number of active rules could not be read.",
      "The speaker daemon reported not ready.",
      "Controller health is degraded.",
    ])
  })

  it.each([
    [{ state: "paused", paused_at: "2026-12-21T02:00:00Z", paused_by: "alice", reason: "maintenance" }, /still end on time\. Paused by alice at 21 Dec( 2026)? 02:00:00 UTC: maintenance\. An admin can resume it\.$/],
    [{ state: "paused", paused_at: "2026-12-21T02:00:00Z" }, /still end on time\. Paused at 21 Dec( 2026)? 02:00:00 UTC\. An admin can resume it\.$/],
    [{ state: "paused" }, /^Automation is paused\. Detectors add and extend nothing, and rules still end on time\. An admin can resume it\.$/],
    [{ state: "unknown" }, /^Whether automation is paused is unknown\. Detectors may be adding nothing\.$/],
    [{ state: "future" }, /^Whether automation is paused is unknown\. Detectors may be adding nothing\.$/],
  ])("says what is known about paused automation: %j", async (automation, text) => {
    controller.route("GET", "/v1/health/detail", () => json({ ...served, automation }))
    await show()
    expect(screen.getByRole("status")).toHaveTextContent(text)
  })

  it.each([
    ["credentials", operatorResponse("admin"), true],
    ["none", null, true],
    ["credentials", operatorResponse("operator"), false],
    ["credentials", operatorResponse("viewer"), false],
  ] as const)("links to the page that resumes automation only for an admin: %s %j", async (mode, operator, isLinked) => {
    signIn(controller, mode, operator)
    served!.automation = { state: "paused" }
    await show()
    const strip = screen.getByRole("status")

    if (isLinked) expect(within(strip).getByRole("link", { name: "Settings > System" })).toHaveAttribute("href", "/admin")
    else expect(within(strip).queryByRole("link")).not.toBeInTheDocument()
    expect(strip).toHaveTextContent(isLinked ? "Resume it in Settings > System." : "An admin can resume it.")
    expect(screen.queryByRole("button")).not.toBeInTheDocument()
  })

  it.each([
    ["/admin", "admin", ""],
    ["/admin", "operator", " An admin can resume it."],
    ["/admin?tab=users", "admin", " Resume it in Settings > System."],
  ] as const)("does not send an admin to the page that is open: %s as %s", async (url, role, how) => {
    signIn(controller, "credentials", operatorResponse(role))
    served!.automation = { state: "paused" }
    await show(url)
    expect(screen.getByRole("status").textContent?.trim()).toBe(`Automation is paused. Detectors add and extend nothing, and rules still end on time.${how}`)
  })

  it.each([undefined, { state: "active" as const }])("says nothing about automation when it is %j", async (automation) => {
    served!.automation = automation
    await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("always says that authentication is disabled", async () => {
    served!.auth_mode = "none"
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Authentication disabled. Anyone who can reach this page has full access.")
  })

  it.each(["not_confirmed", "detector_waiting"] as const)("leaves an evaluation that is %s to the Live panel", async (reason) => {
    served!.withdrawal_backlog = { status: "observed", pending: 1, oldest_age_seconds: 119 }
    served!.operations = { status: "unknown", reason, incidents: [] }
    await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("does not announce text that only counts", async () => {
    served!.operations = {
      status: "degraded",
      incidents: [{ incident_id: "incident-1", pop: "test", kind: "controller", causes: ["withdrawal_pending"], opened_at: "2026-12-21T02:00:00Z", updated_at: "2026-12-21T02:01:00Z", resolved_at: null }],
    }
    await show()
    const spoken = screen.getByRole("status").cloneNode(true)

    if (!(spoken instanceof HTMLElement)) throw new Error("no element")
    spoken.querySelectorAll("[aria-hidden='true']").forEach((node) => node.remove())
    expect(spoken).toHaveTextContent(/^Controller incident open since .+: pending withdrawals\.$/)
    expect(spoken).not.toHaveTextContent("ago")
  })

  it("does not repeat old warnings while the controller does not answer", async () => {
    served!.mode = "dry-run"
    served!.auth_mode = "none"
    vi.useFakeTimers()
    renderApp(<ControllerStrip />, { withoutAuth: true })
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(screen.getByRole("status")).toHaveTextContent("Dry run.")
    controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)
    act(() => { vi.advanceTimersByTime(185_000) })
    expect(screen.getByRole("status")).toHaveTextContent("The controller has not answered for 3 minutes.")
    expect(screen.queryByRole("button")).not.toBeInTheDocument()
  })

  it("shows protection warnings and playbook TTL warnings in the shared controller strip", async () => {
    served!.protection_warnings = [
      "inventory is empty: no customer addresses are eligible for new bans",
      "safelist covers all addresses of 2 customer(s) in at least one address family",
    ]
    served!.playbook_ttl_warnings = ["playbook edge has a FlowSpec step beyond the running TTL limits"]
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("inventory is empty: no customer addresses are eligible for new bans")
    fireEvent.click(screen.getByRole("button", { name: "2 more warnings" }))
    const items = within(await screen.findByRole("dialog", { name: "More warnings" })).getAllByRole("listitem")
    expect(items.map((item) => item.textContent)).toEqual([
      "safelist covers all addresses of 2 customer(s) in at least one address family",
      "playbook edge has a FlowSpec step beyond the running TTL limits",
    ])
  })

  it("shows unknown protection coverage instead of an empty warning list", async () => {
    served!.protection_warnings = null
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("Protection coverage is unknown. Inventory and safelist coverage could not be read.")
  })

  it("shows no warning for empty protection and playbook TTL warning lists", async () => {
    await show()
    expect(screen.queryByRole("status")).not.toBeInTheDocument()
  })

  it("keeps a serious warning ahead of protection warnings in the shared strip", async () => {
    served!.status = "degraded"
    served!.reasons = [{ code: "database_unavailable", message: "" }]
    served!.protection_warnings = ["inventory is empty: no customer addresses are eligible for new bans"]
    await show()
    expect(screen.getByRole("status")).toHaveTextContent("The number of active rules could not be read.")
    expect(screen.getByRole("button", { name: "1 more warning" })).toBeInTheDocument()
  })

  it("shows protection warnings inside the shell on a page other than administration", async () => {
    signIn(controller, "none", null)
    served!.protection_warnings = ["inventory is empty: no customer addresses are eligible for new bans"]
    vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
    renderApp(<WebSocketProvider><Shell>Page</Shell></WebSocketProvider>)
    await waitFor(() => expect(screen.getByLabelText("Controller warning")).toHaveTextContent("inventory is empty: no customer addresses are eligible for new bans"))
  })
})
