import type { ReactElement } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { BgpSessionStatus } from "@/components/dashboard/bgp-session-status"
import AdminPage from "@/app/(dashboard)/admin/page"
import { healthReceiptAge } from "@/hooks/use-api"
import { getPeerSessions, type HealthResponse, type PeerSessionsResponse } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

/** The System page has the same peers in its status line. */
const peerCard = () => within(screen.getByText("BGP peers").closest<HTMLElement>("[data-slot='card']")!)

/** What /v1/health/detail answers; undefined keeps the first poll in flight. */
let served: HealthResponse | undefined

/** Milliseconds added to the browser's monotonic clock, to age a received snapshot. */
let clockOffset = 0

beforeEach(() => {
  served = undefined
  clockOffset = 0
  const realNow = performance.now.bind(performance)
  vi.spyOn(performance, "now").mockImplementation(() => realNow() + clockOffset)
  signIn(controller, "credentials", operatorResponse("viewer"))
  controller.route("GET", "/v1/health/detail", () => {
    if (!served) return deferred<Response>().promise
    const { bgp_session_up: _derived, ...wire } = served

    return json(wire)
  })
  controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
  controller.route("GET", "/v1/safelist", () => json([]))
  controller.route("GET", "/v1/pops", () => json([]))
  controller.route("GET", "/v1/operators", () => json({ operators: [], count: 0 }))
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
})

afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

function health(status: string, peers: Record<string, string> = {}): HealthResponse {
  return {
    status: "healthy", version: "test", pop: "test", uptime_seconds: 10,
    bgp_sessions: peers, active_mitigations: 0, database: "connected",
    gobgp: { status }, auth_mode: "none",
    bgp_session_up: status === "connected" && Object.keys(peers).length > 0 && Object.values(peers).every(state => state === "established"),
  }
}

function observed(): HealthResponse {
  served = health("connected", { router: "established" })

  return served
}

/** Renders a view once its first health poll has answered (or is still in flight). */
async function show(ui: ReactElement) {
  const view = renderApp(ui, { url: "/admin" })
  await waitFor(() => expect(controller.calls("GET", "/v1/health/detail").length).toBeGreaterThan(0))
  await settle()

  return view
}

/** Ages the received snapshot past three poll intervals without another response. */
function ageSnapshot(view: Awaited<ReturnType<typeof show>>, ui: ReactElement) {
  clockOffset += 20000
  view.rerender(ui)
}

/** Fails the next poll while SWR still holds the last successful snapshot. */
async function failNextPoll(view: Awaited<ReturnType<typeof show>>) {
  controller.route("GET", "/v1/health/detail", () => failure(503, "offline"))
  await act(() => view.mutate()("health-detail"))
  await settle()
}

interface PeerCase {
  status: string
  peers: Record<string, string>
  badge: string
  detail: string
}

const peerCases: PeerCase[] = [
  { status: "unsupported", peers: {}, badge: "unsupported", detail: "BGP peer observation is unsupported by this speaker" },
  { status: "error", peers: {}, badge: "error", detail: "BGP peer observation failed" },
  { status: "connected", peers: {}, badge: "no peers", detail: "No BGP peers configured" },
  { status: "connected", peers: { router: "established" }, badge: "up", detail: "router" },
  { status: "connected", peers: { router: "idle" }, badge: "down", detail: "router" },
]

// Full-page integration budget on throttled runners; see CONTRIBUTING.md.
describe("speaker observation UI", { timeout: 10_000 }, () => {
  it("accepts every peer state and admin state the server can send", async () => {
    const states = ["idle", "connect", "active", "opensent", "openconfirm", "established"] as const

    const adminStates = [
      "enabled", "unspecified", "admin_disabled", "operator_disabled", "config_admin_down",
      "max_prefix_latched", "session_crash_latched", "pfx_ct", "unknown",
    ] as const

    const peers = adminStates.map((admin_state, index) => {
      const peer = index === 0 ? "2001:db8::1" : index === 1 ? "interface:eth0" : `192.0.2.${index + 1}`

      const row = {
        peer,
        address: index === 1 ? "fe80::1%eth0" : peer,
        state: states[index % states.length],
        admin_state,
        future_peer_field: { accepted: true },
      }

      if (index === 1) return row

      return { ...row, session_age_seconds: index === 2 ? 0 : index === 3 ? 90.5 : 12 }
    })

    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed",
      observed_at: "2026-10-18T12:00:00.123456789Z",
      peers,
      future_top_level: "accepted",
    }))

    const result = await getPeerSessions()

    expect(result.status).toBe("observed")
    expect(result.observed_at).toBe("2026-10-18T12:00:00.123456789Z")
    expect(result.peers).toHaveLength(adminStates.length)
    expect(new Set(result.peers?.map(peer => peer.state))).toEqual(new Set(states))
    expect(new Set(result.peers?.map(peer => peer.admin_state))).toEqual(new Set(adminStates))
    expect(result.peers?.find(peer => peer.peer === "2001:db8::1")).toMatchObject({
      address: "2001:db8::1", state: "idle", admin_state: "enabled",
    })
    expect(result.peers?.find(peer => peer.peer === "interface:eth0")).toMatchObject({
      address: "fe80::1%eth0", state: "connect", admin_state: "unspecified",
    })
    expect(result.peers?.[1]?.session_age_seconds).toBeUndefined()
    expect(result.peers?.[2]?.session_age_seconds).toBe(0)
    expect(result.peers?.[3]?.session_age_seconds).toBe(90.5)
  })
  it.each(peerCases)("renders $status with $peers peers distinctly in both views", async ({ status, peers, badge, detail }) => {
    // Older servers omit additive speaker metadata.
    served = health(status, peers)
    const strip = await show(<BgpSessionStatus />)
    expect(screen.getByText(badge)).toBeInTheDocument()
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent(`Peers ${badge}`)
    strip.unmount()
    await show(<AdminPage />)
    expect(screen.getByText(detail)).toBeInTheDocument()
    expect(screen.queryByText(/FlowSpec announcements are active/)).not.toBeInTheDocument()
  })

  it.each([false, true, undefined])("annotates rule-reader availability only when explicitly false (%s)", async (reader) => {
    const snapshot = observed()

    if (reader !== undefined) {
      snapshot.speaker = { backend: "test", capabilities: { rule_reader: reader, peer_observer: true } }
    }

    await show(<AdminPage />)
    const annotation = screen.queryByText("Rule observation is unsupported by this speaker")

    if (reader === false) expect(annotation).toBeInTheDocument()
    else expect(annotation).not.toBeInTheDocument()
    expect(screen.getByText("router")).toBeInTheDocument()
    expect(peerCard().getByText("established")).toBeInTheDocument()
  })

  it("labels version and uptime as controller data, with backend and session counts separate", async () => {
    const snapshot = health("connected", { edge1: "established", edge2: "idle" })
    snapshot.version = "0.22.0"
    snapshot.uptime_seconds = 3660
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    served = snapshot
    await show(<BgpSessionStatus />)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(screen.getByText("rustbgpd")).toBeInTheDocument()
    expect(screen.getByText("down")).toBeInTheDocument()
    expect(strip).toHaveTextContent("Peers down")
    expect(strip).toHaveTextContent("1/2 established")
    expect(strip).toHaveTextContent("Controller v0.22.0 · up 1h 1m")
    expect(strip).not.toHaveTextContent(/installed|speaker version|speaker uptime/i)
  })

  it("shows router session counts, disabled peers, and latch states", async () => {
    const snapshot = health("connected", { edge1: "established", edge2: "idle", disabled: "idle" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.status = "degraded"
    snapshot.reasons = [{ code: "router_session_down", message: "router down" }]
    snapshot.router_sessions = {
      status: "observed",
      configured: 3,
      disabled: 1,
      established: 1,
      down: [{ peer: "192.0.2.2", state: "max_prefix_latched", description: "edge max" }],
    }
    served = snapshot
    await show(<BgpSessionStatus />)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("1/2 established (1 disabled)")
    expect(strip).toHaveTextContent("Not connected: edge max (Max-prefix latched)")
    expect(strip).not.toHaveTextContent("max_prefix_latched")
  })

  it("labels every disabled, latched, GoBGP and unknown admin state without a healthy FSM label", async () => {
    const snapshot = health("connected", {
      "192.0.2.1": "established",
      "192.0.2.2": "established",
      "192.0.2.3": "established",
      "192.0.2.4": "established",
      "192.0.2.5": "established",
      "192.0.2.6": "established",
      "192.0.2.7": "established",
      "192.0.2.8": "established",
      "192.0.2.9": "established",
      "192.0.2.10": "established",
    })

    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed",
      configured: 10,
      disabled: 3,
      established: 2,
      down: [
        { peer: "192.0.2.4", state: "max_prefix_latched", description: "edge max" },
        { peer: "192.0.2.5", state: "session_crash_latched" },
        { peer: "192.0.2.6", state: "pfx_ct" },
        { peer: "192.0.2.7", state: "admin_state_unknown" },
        { peer: "192.0.2.8", state: "admin_state_unknown" },
      ],
      admin_state: {
        "192.0.2.1": "operator_disabled",
        "192.0.2.2": "config_admin_down",
        "192.0.2.3": "admin_disabled",
        "192.0.2.4": "max_prefix_latched",
        "192.0.2.5": "session_crash_latched",
        "192.0.2.6": "pfx_ct",
        "192.0.2.7": "unknown",
        "192.0.2.8": "future_admin_state",
        "192.0.2.9": "enabled",
        "192.0.2.10": "unspecified",
      },
    }
    served = snapshot
    await show(<AdminPage />)

    const visible = [
      ["Operator disabled", 1],
      ["Disabled by an operator.", 1],
      ["Configuration disabled", 1],
      ["Disabled by the speaker configuration.", 1],
      ["Administratively disabled", 1],
      ["GoBGP reports this peer as administratively disabled.", 1],
      ["Max-prefix latched", 1],
      ["Held down after reaching the maximum-prefix limit.", 1],
      ["Session-crash latched", 1],
      ["Held down after a session crash.", 1],
      ["Prefix-count limit", 1],
      ["GoBGP holds this peer down at its prefix-count limit.", 1],
      ["Admin state unknown", 2],
      ["The speaker reported an administrative state this controller does not recognize.", 2],
    ] as const

    for (const [text, count] of visible) {
      expect(peerCard().getAllByText(text)).toHaveLength(count)
    }

    expect(peerCard().getByText("edge max")).toBeInTheDocument()
    expect(peerCard().getAllByText("FSM established")).toHaveLength(8)
    expect(peerCard().getAllByText("established")).toHaveLength(2)

    for (const healthy of peerCard().getAllByText("established")) {
      expect(healthy).toHaveAttribute("data-tone", "success")
    }

    expect(peerCard().queryByText(/operator_disabled|config_admin_down|max_prefix_latched|session_crash_latched|pfx_ct|admin_disabled/)).not.toBeInTheDocument()
  })

  it("shows disabled, GoBGP and held peer reasons on the overview without a healthy pill", async () => {
    const snapshot = health("connected", {
      "192.0.2.1": "established",
      "192.0.2.2": "established",
      "192.0.2.3": "established",
    })

    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.status = "degraded"
    snapshot.reasons = [{ code: "router_session_down", message: "router down" }]
    snapshot.router_sessions = {
      status: "observed",
      configured: 3,
      disabled: 1,
      established: 0,
      down: [
        { peer: "192.0.2.2", state: "pfx_ct", description: "edge bgp" },
        { peer: "192.0.2.3", state: "admin_state_unknown" },
      ],
      admin_state: {
        "192.0.2.1": "operator_disabled",
        "192.0.2.2": "pfx_ct",
        "192.0.2.3": "unknown",
      },
    }
    served = snapshot
    await show(<BgpSessionStatus />)
    const notice = screen.getByLabelText("Peer administrative state")
    expect(notice).toHaveTextContent("Operator disabled")
    expect(notice).toHaveTextContent("edge bgp")
    expect(notice).toHaveTextContent("192.0.2.2")
    expect(notice).toHaveTextContent("Prefix-count limit")
    expect(notice).toHaveTextContent("Admin state unknown")
    expect(notice).toHaveTextContent("FSM established")
    expect(notice.querySelector('[data-tone="success"]')).toBeNull()
    expect(notice).not.toHaveTextContent(/operator_disabled|pfx_ct|admin_state_unknown/)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).not.toHaveTextContent("Not connected:")
  })

  it("does not show peers up while admin_state holds a peer", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed",
      configured: 1,
      disabled: 0,
      established: 1,
      down: [],
      admin_state: { "192.0.2.1": "max_prefix_latched" },
    }
    served = snapshot
    await show(<BgpSessionStatus />)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers down")
    expect(strip).not.toHaveTextContent("Peers up")
    expect(screen.getByLabelText("Peer administrative state")).toHaveTextContent("Max-prefix latched")
  })

  it("keeps enabled peers healthy when an older controller omits admin_state", async () => {
    const snapshot = health("connected", { router: "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = { status: "observed", configured: 1, disabled: 0, established: 1, down: [] }
    served = snapshot
    const view = await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Peers up")
    expect(screen.queryByLabelText("Peer administrative state")).not.toBeInTheDocument()
    view.unmount()
    await show(<AdminPage />)
    expect(peerCard().getByText("established")).toHaveAttribute("data-tone", "success")
  })

  it("shows a peer missing from a present admin_state map as unknown, never healthy", async () => {
    const snapshot = health("connected", { "192.0.2.4": "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = { status: "observed", configured: 1, disabled: 0, established: 1, down: [], admin_state: {} }
    served = snapshot
    const view = await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).not.toHaveTextContent("Peers up")
    expect(screen.getByLabelText("Peer administrative state")).toHaveTextContent("Admin state unknown")
    view.unmount()
    await show(<AdminPage />)
    expect(peerCard().getByText("Admin state unknown")).toBeInTheDocument()
    expect(peerCard().getByText("FSM established")).toBeInTheDocument()
    // The healthy FSM pill reads exactly "established"; a held peer shows the FSM as a tag.
    expect(peerCard().queryByText("established")).not.toBeInTheDocument()
  })

  it("keeps an observed empty roster without admin notices", async () => {
    const snapshot = health("connected", {})
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} }
    served = snapshot
    const view = await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Peers no peers")
    expect(screen.queryByLabelText("Peer administrative state")).not.toBeInTheDocument()
    view.unmount()
    await show(<AdminPage />)
    expect(screen.getByText("No BGP peers configured")).toBeInTheDocument()
  })

  it("humanizes a latch named in down[] by an older controller on the Administration page", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed",
      configured: 1,
      disabled: 0,
      established: 0,
      down: [{ peer: "192.0.2.1", state: "max_prefix_latched" }],
    }
    served = snapshot
    await show(<AdminPage />)
    expect(screen.getByText("Max-prefix latched")).toBeInTheDocument()
    expect(screen.getByText("Held down after reaching the maximum-prefix limit.")).toBeInTheDocument()
    // The healthy FSM pill reads exactly "established"; a held peer shows the FSM as a tag.
    expect(peerCard().queryByText("established")).not.toBeInTheDocument()
    expect(screen.queryByText("max_prefix_latched")).not.toBeInTheDocument()
  })

  it("lets keyboard users scroll the overview notice list", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established" })
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 1, established: 0, down: [],
      admin_state: { "192.0.2.1": "operator_disabled" },
    }
    served = snapshot
    await show(<BgpSessionStatus />)
    const list = screen.getByRole("list", { name: "Peers with an administrative state" })
    expect(list).toHaveAttribute("tabindex", "0")
  })

  it("says clearly when no router session is established", async () => {
    const snapshot = health("connected", { edge1: "idle" })
    snapshot.status = "healthy"
    snapshot.reasons = []
    snapshot.router_sessions = {
      status: "observed",
      configured: 1,
      disabled: 0,
      established: 0,
      down: [{ peer: "192.0.2.1", state: "active" }],
    }
    served = snapshot
    await show(<BgpSessionStatus />)
    expect(screen.getByRole("status", { name: "" })).toBeInTheDocument()
    expect(screen.getByText("No router session established")).toBeInTheDocument()
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("0/1 established")
  })

  it("keeps unknown and error router session states distinct", async () => {
    const snapshot = health("connected", {})
    snapshot.router_sessions = { status: "unknown" }
    served = snapshot
    const view = await show(<BgpSessionStatus />)
    expect(screen.getByText("unknown")).toBeInTheDocument()
    expect(screen.getByText("Router session state unknown")).toBeInTheDocument()
    snapshot.router_sessions = { status: "error" }
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByText("Router session state unavailable")).toBeInTheDocument()
  })

  it("keeps an initial health fetch separate from successful empty peers", async () => {
    await show(<BgpSessionStatus />)
    expect(screen.getByText("loading")).toBeInTheDocument()
    expect(screen.queryByText("no peers")).not.toBeInTheDocument()
  })

  it("shows a fetch error instead of stale successful peer state", async () => {
    observed()
    const view = await show(<BgpSessionStatus />)
    expect(screen.getByText("up")).toBeInTheDocument()
    await failNextPoll(view)
    expect(screen.getByText("error")).toBeInTheDocument()
    expect(screen.queryByText("up")).not.toBeInTheDocument()
  })

  it.each([0, 3660])("shows observed daemon metadata independently of controller uptime (%s)", async (uptime) => {
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true, daemon_health: true },
      daemon: { status: "observed", version: "actual-daemon-version", uptime_seconds: uptime, ready: true, observed_at: new Date().toISOString() } }
    await show(<BgpSessionStatus />)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Daemon actual-daemon-version")
    expect(strip).toHaveTextContent(`up ${uptime === 0 ? "0s" : "1h 1m"} · ready`)
    expect(strip).toHaveTextContent("Controller vtest · up 10s")
    expect(strip).toHaveTextContent("Received 0s ago")
  })

  it.each(["unsupported", "error"] as const)("does not substitute controller metadata when daemon observation is %s", async (status) => {
    const snapshot = observed()
    snapshot.speaker = { backend: "gobgp", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status, version: null, uptime_seconds: null, ready: null, observed_at: null } }
    await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent(`Daemon ${status === "error" ? "unavailable" : "unsupported"}`)
  })

  it("preserves missing version and not-ready process state", async () => {
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status: "observed", version: null, uptime_seconds: 0, ready: false, observed_at: new Date().toISOString() } }
    await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Daemon version unavailable · up 0s · not ready")
    expect(screen.getByText("not ready")).toHaveClass("text-destructive")
  })

  it("does not retain a healthy peer badge or old daemon metadata beyond three poll intervals", async () => {
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status: "observed", version: "old-version", uptime_seconds: 123, ready: true, observed_at: new Date(Date.now() - 20000).toISOString() } }
    const view = await show(<BgpSessionStatus />)
    ageSnapshot(view, <BgpSessionStatus />)
    expect(screen.getByText("stale")).toBeInTheDocument()
    expect(screen.queryByText("up")).not.toBeInTheDocument()
    expect(screen.queryByText("old-version")).not.toBeInTheDocument()
    expect(screen.getByText("Health observation is stale. Retrying automatically.")).toBeInTheDocument()
    expect(screen.queryByText("connected")).not.toBeInTheDocument()
  })

  it("hides cached daemon and controller observations on fetch failure", async () => {
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status: "observed", version: "cached-version", uptime_seconds: 123, ready: true, observed_at: new Date().toISOString() } }
    const view = await show(<BgpSessionStatus />)
    expect(screen.getByText("cached-version")).toBeInTheDocument()
    await failNextPoll(view)
    expect(screen.queryByText("cached-version")).not.toBeInTheDocument()
    expect(screen.getByText("error")).toBeInTheDocument()
  })

  it("uses only local receipt time, independent of server clock skew", async () => {
    const now = performance.now()
    expect(healthReceiptAge(undefined, now)).toBeNull()
    expect(healthReceiptAge(Number.NaN, now)).toBeNull()
    expect(healthReceiptAge(now + 1000, now)).toBeNull()
    expect(healthReceiptAge(now - 5000, now)).toBe(5000)
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status: "observed", version: "real-version", uptime_seconds: 0, ready: true, observed_at: "2099-01-01T00:00:00Z" } }
    await show(<BgpSessionStatus />)
    expect(screen.getByText("up")).toBeInTheDocument()
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("real-version")
  })

  it("expires a cached GoBGP UP snapshot while preserving unsupported daemon metadata", async () => {
    const snapshot = observed()
    snapshot.speaker = { backend: "gobgp", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status: "unsupported", version: null, uptime_seconds: null, ready: null, observed_at: null } }
    const view = await show(<BgpSessionStatus />)
    ageSnapshot(view, <BgpSessionStatus />)
    expect(screen.getByText("stale")).toBeInTheDocument()
    expect(screen.queryByText("up")).not.toBeInTheDocument()
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Daemon unsupported")
  })

  it("expires a stalled successful fetch by browser receipt age without another response", async () => {
    const { bgp_session_up: _derived, ...wire } = observed()
    // Answer the first poll only; later polls stall.
    controller.route("GET", "/v1/health/detail", () => {
      controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)

      return json(wire)
    })
    vi.useFakeTimers()
    let monotonic = 1000
    vi.spyOn(performance, "now").mockImplementation(() => monotonic)
    renderApp(<BgpSessionStatus />, { url: "/admin" })
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(screen.getByText("up")).toBeInTheDocument()
    monotonic += 20000
    act(() => { vi.advanceTimersByTime(20000) })
    expect(screen.getByText("stale")).toBeInTheDocument()
    expect(screen.queryByText("up")).not.toBeInTheDocument()
    expect(screen.queryByText("connected")).not.toBeInTheDocument()
    vi.setSystemTime(new Date("2000-01-01T00:00:00Z"))
    act(() => { vi.advanceTimersByTime(5000) })
    expect(screen.getByText("stale")).toBeInTheDocument()
  })

  it.each(["stale", "error"])("hides Admin established badges for %s cached health", async (state) => {
    observed()
    const view = await show(<AdminPage />)
    expect(peerCard().getByText("established")).toBeInTheDocument()

    if (state === "stale") ageSnapshot(view, <AdminPage />)
    else await failNextPoll(view)
    expect(peerCard().queryByText("established")).not.toBeInTheDocument()
    expect(screen.queryByText("router")).not.toBeInTheDocument()
  })

  it("lets an authenticated viewer expand per-peer state in the Overview strip", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established", "192.0.2.2": "idle" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 2, disabled: 0, established: 1,
      down: [{ peer: "192.0.2.2", state: "active", description: "edge two" }],
      admin_state: { "192.0.2.1": "enabled", "192.0.2.2": "enabled" },
    }
    served = snapshot
    const timestamp = "2000-01-01T00:00:00Z"
    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-10-18T12:00:00Z"))
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: timestamp, peers: [
        { peer: "192.0.2.1", address: "192.0.2.1", state: "established", admin_state: "enabled", description: "edge one", session_age_seconds: 90 },
        { peer: "192.0.2.2", address: "192.0.2.2", state: "active", admin_state: "enabled", description: "edge two" },
      ],
    }))
    await show(<BgpSessionStatus />)
    const toggle = screen.getByRole("button", { name: "Show peers (2)" })
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    expect(toggle).not.toHaveAttribute("aria-controls")
    expect(toggle).toHaveClass("focus-visible:ring-ring")
    expect(screen.queryByLabelText("BGP peer sessions")).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/health/peers")).toHaveLength(0)

    fireEvent.click(toggle)
    const list = await screen.findByRole("region", { name: "BGP peer sessions" })
    expect(await within(list).findByText("192.0.2.1")).toBeInTheDocument()
    expect(document.getElementById(toggle.getAttribute("aria-controls")!)).toContainElement(list)
    expect(list).toHaveAttribute("tabindex", "0")
    expect(within(list).queryByText(/edge one|edge two/)).not.toBeInTheDocument()
    expect(within(list).getByText("192.0.2.2")).toBeInTheDocument()
    expect(within(list).getByText("Session age 1m")).toBeInTheDocument()
    expect(screen.getByText("Received 0s ago", { selector: "time" })).toHaveAttribute("datetime", timestamp)
    expect(within(list).getByText("established")).toBeInTheDocument()
    expect(within(list).getByText("active")).toBeInTheDocument()
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("not evidence that mitigations are installed or enforced")
    expect(screen.getByRole("button", { name: "Hide peers (2)" })).toHaveAttribute("aria-expanded", "true")

    fireEvent.click(screen.getByRole("button", { name: "Hide peers (2)" }))
    expect(screen.queryByLabelText("BGP peer sessions")).not.toBeInTheDocument()
  })

  it("uses the fresh peer observation for the open strip when health detail says down", async () => {
    const snapshot = health("connected", { router: "idle" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 0, established: 0,
      down: [{ peer: "router", state: "idle", description: "edge router" }],
      admin_state: { router: "enabled" },
    }
    served = snapshot
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: new Date().toISOString(),
      peers: [{ peer: "router", address: "192.0.2.1", state: "established", admin_state: "enabled" }],
    }))
    await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Peers down")
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    const list = await screen.findByRole("region", { name: "BGP peer sessions" })
    expect(await within(list).findByText("established")).toBeInTheDocument()
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers up")
    expect(strip).toHaveTextContent("1/1 established")
    expect(strip).not.toHaveTextContent("Not connected")
    expect(strip).not.toHaveTextContent("edge router")
    expect(screen.getByRole("button", { name: "Hide peers (1)" })).toBeInTheDocument()
  })

  it("uses the fresh peer observation for the open strip when health detail says up", async () => {
    const snapshot = health("connected", { router: "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 0, established: 1,
      down: [], admin_state: { router: "enabled" },
    }
    served = snapshot
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: new Date().toISOString(),
      peers: [{ peer: "router", address: "192.0.2.1", state: "idle", admin_state: "enabled" }],
    }))
    await show(<BgpSessionStatus />)
    expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Peers up")
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    const list = await screen.findByRole("region", { name: "BGP peer sessions" })
    expect(await within(list).findByText("idle")).toBeInTheDocument()
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers down")
    expect(strip).toHaveTextContent("0/1 established")
    expect(strip).toHaveTextContent("Not connected: router (idle)")
    expect(screen.getByRole("button", { name: "Hide peers (1)" })).toBeInTheDocument()
  })

  it("derives administrative notices and disabled counts from the fresh peer observation", async () => {
    const snapshot = health("connected", { router: "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 0, established: 1,
      down: [], admin_state: { router: "enabled" },
    }
    served = snapshot
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: new Date().toISOString(),
      peers: [{ peer: "router", address: "192.0.2.1", state: "idle", admin_state: "operator_disabled" }],
    }))
    await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    const list = await screen.findByRole("region", { name: "BGP peer sessions" })
    expect(await within(list).findByText("FSM idle")).toBeInTheDocument()
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers disabled")
    expect(strip).toHaveTextContent("0/0 established (1 disabled)")
    expect(screen.getByLabelText("Peer administrative state")).toHaveTextContent("Operator disabled")
    expect(strip).not.toHaveTextContent("Not connected")
    expect(within(list).getByText("Operator disabled")).toBeInTheDocument()
  })

  it("keeps health detail peer names in the strip and notices, open and closed", async () => {
    const snapshot = health("connected", { "192.0.2.2": "idle", "192.0.2.3": "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 2, disabled: 0, established: 0,
      down: [
        { peer: "192.0.2.2", state: "idle", description: "edge-1" },
        { peer: "192.0.2.3", state: "max_prefix_latched", description: "edge-latched" },
      ],
      admin_state: { "192.0.2.2": "enabled", "192.0.2.3": "max_prefix_latched" },
    }
    served = snapshot
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: new Date().toISOString(),
      peers: [
        { peer: "192.0.2.2", address: "192.0.2.2", state: "idle", admin_state: "enabled" },
        { peer: "192.0.2.3", address: "192.0.2.3", state: "established", admin_state: "max_prefix_latched" },
      ],
    }))
    await show(<BgpSessionStatus />)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Not connected: edge-1 (idle)")
    expect(screen.getByLabelText("Peer administrative state")).toHaveTextContent("edge-latched")
    fireEvent.click(screen.getByRole("button", { name: "Show peers (2)" }))
    const list = await screen.findByRole("region", { name: "BGP peer sessions" })
    expect(await within(list).findByText("192.0.2.2")).toBeInTheDocument()
    expect(strip).toHaveTextContent("Not connected: edge-1 (idle)")
    expect(screen.getByLabelText("Peer administrative state")).toHaveTextContent("edge-latched")
    expect(strip).toHaveTextContent("0/2 established")
    expect(within(list).getByText("192.0.2.2")).toBeInTheDocument()
    expect(within(list).getByText("192.0.2.3")).toBeInTheDocument()
    expect(within(list).queryByText("edge-1")).not.toBeInTheDocument()
    expect(within(list).queryByText("edge-latched")).not.toBeInTheDocument()
  })

  it("keeps one polite peer status mounted across empty, unsupported and observed reads", async () => {
    const snapshot = health("connected", { router: "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 0, established: 1,
      down: [], admin_state: { router: "enabled" },
    }
    served = snapshot
    let projection: PeerSessionsResponse = { status: "unsupported", observed_at: new Date().toISOString() }
    controller.route("GET", "/v1/health/peers", () => json({
      ...projection, observed_at: new Date().toISOString(),
    }))
    const view = await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    const region = await screen.findByRole("region", { name: "BGP peer sessions" })
    const status = within(region).getByRole("status")
    await waitFor(() => expect(status).toHaveTextContent("BGP peer observation is unsupported by this speaker"))
    expect(status).toHaveAttribute("aria-live", "polite")
    expect(within(region).getAllByText("BGP peer observation is unsupported by this speaker")).toHaveLength(1)

    await act(() => view.mutate()("health-peers"))
    await settle()
    expect(within(region).getByRole("status")).toBe(status)
    expect(within(region).getAllByText("BGP peer observation is unsupported by this speaker")).toHaveLength(1)

    projection = { status: "no_peers", observed_at: new Date().toISOString(), peers: [] }
    await act(() => view.mutate()("health-peers"))
    await settle()
    expect(within(region).getByRole("status")).toBe(status)
    expect(status).toHaveTextContent("No BGP peers configured")
    expect(within(region).getAllByText("No BGP peers configured")).toHaveLength(1)

    projection = {
      status: "observed", observed_at: new Date().toISOString(),
      peers: [{ peer: "router", address: "192.0.2.1", state: "established", admin_state: "enabled" }],
    }
    await act(() => view.mutate()("health-peers"))
    await settle()
    expect(within(region).getByRole("status")).toBe(status)
    expect(status).toHaveTextContent("")
    expect(within(region).getByText("established")).toBeInTheDocument()

    projection = { status: "error", observed_at: new Date().toISOString() }
    await act(() => view.mutate()("health-peers"))
    await settle()
    expect(within(region).getByRole("alert")).toHaveTextContent("BGP peer observation failed")
    expect(within(region).getByRole("status")).toBe(status)
    expect(status).toHaveTextContent("")
    expect(within(region).getAllByText("BGP peer observation failed")).toHaveLength(1)
  })

  it.each([
    ["unsupported", { status: "unsupported" }, "BGP peer observation is unsupported by this speaker"],
    ["error", { status: "error" }, "BGP peer observation failed"],
    ["failed request", null, "Peer list unavailable. Retrying automatically."],
  ] as const)("falls back to health detail when the open peer read is %s", async (_, projection, message) => {
    const snapshot = health("connected", { router: "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 0, established: 1,
      down: [], admin_state: { router: "enabled" },
    }
    served = snapshot
    controller.route("GET", "/v1/health/peers", () => projection
      ? json({ observed_at: new Date().toISOString(), ...projection })
      : failure(503, "offline"))
    await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    expect(await screen.findByText(message)).toBeInTheDocument()
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers up")
    expect(strip).toHaveTextContent("1/1 established")
  })

  it("expires the peer observation 15 seconds after its own receipt, not on the next poll tick", async () => {
    vi.useFakeTimers()
    let monotonic = 0
    vi.spyOn(performance, "now").mockImplementation(() => monotonic)
    const snapshot = health("connected", { router: "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 1, disabled: 0, established: 1,
      down: [], admin_state: { router: "enabled" },
    }
    served = snapshot
    const pending = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/peers", () => {
      reads += 1

      return reads === 1 ? pending.promise : deferred<Response>().promise
    })
    renderApp(<BgpSessionStatus />, { url: "/admin" })
    await act(() => vi.advanceTimersByTimeAsync(0))
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    await act(() => vi.advanceTimersByTimeAsync(0))

    monotonic = 1
    act(() => { vi.advanceTimersByTime(1) })
    pending.resolve(json({
      status: "observed", observed_at: "2000-01-01T00:00:00Z",
      peers: [{ peer: "router", address: "192.0.2.1", state: "established", admin_state: "enabled" }],
    }))
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(screen.getByText("established")).toBeInTheDocument()
    const region = screen.getByRole("region", { name: "BGP peer sessions" })
    region.focus()
    expect(region).toHaveFocus()

    monotonic = 5_000
    await act(() => vi.advanceTimersByTimeAsync(4_999))
    monotonic = 10_000
    await act(() => vi.advanceTimersByTimeAsync(5_000))
    monotonic = 15_000
    await act(() => vi.advanceTimersByTimeAsync(5_000))
    expect(screen.getByText("established")).toBeInTheDocument()
    expect(screen.queryByText(/Peer observation is stale/)).not.toBeInTheDocument()

    monotonic = 15_001
    act(() => { vi.advanceTimersByTime(1) })
    await settle()
    expect(screen.getByText(/Peer observation is stale/)).toBeInTheDocument()
    expect(screen.queryByText("established")).not.toBeInTheDocument()
    expect(screen.getByRole("region", { name: "BGP peer sessions" })).toBe(region)
    expect(region).toHaveFocus()
  })

  it.each([
    ["unsupported", "unsupported", "BGP peer observation is unsupported by this speaker", false],
    ["error", "error", "BGP peer observation failed", true],
    ["connected", "no_peers", "No BGP peers configured", false],
  ] as const)("keeps %s observation distinct when the Overview peer list expands", async (gobgp, projectionStatus, message, alert) => {
    served = health(gobgp, {})

    const projection: PeerSessionsResponse = {
      status: projectionStatus,
      observed_at: new Date().toISOString(),
    }

    if (projectionStatus === "no_peers") projection.peers = []

    controller.route("GET", "/v1/health/peers", () => json(projection))
    await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: "Show peers" }))
    const panel = await screen.findByText(message)
    expect(panel).toBeInTheDocument()

    if (alert) expect(panel).toHaveAttribute("role", "alert")
    else expect(panel).toHaveAttribute("aria-live", "polite")

    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent(message)

    if (gobgp === "unsupported") expect(strip).not.toHaveTextContent("No BGP peers configured")

    if (gobgp === "error") {
      expect(strip).not.toHaveTextContent("BGP peer observation is unsupported by this speaker")
      expect(strip).not.toHaveTextContent("No BGP peers configured")
    }

    if (gobgp === "connected") expect(strip).not.toHaveTextContent("BGP peer observation failed")
  })

  const peer = { peer: "router", address: "192.0.2.1", state: "established", admin_state: "enabled" }

  it.each([
    ["missing roster", { status: "observed" }],
    ["empty observation", { status: "observed", peers: [] }],
    ["unknown status", { status: "other", peers: [peer] }],
    ["missing empty array", { status: "no_peers" }],
    ["nonempty no_peers", { status: "no_peers", peers: [peer] }],
    ["unsupported with rows", { status: "unsupported", peers: [peer] }],
    ["error with array", { status: "error", peers: [] }],
    ["partial roster", { status: "observed", peers: [peer, null] }],
    ["duplicate peer", { status: "observed", peers: [peer, peer] }],
    ["missing state", { status: "observed", peers: [{ ...peer, state: undefined }] }],
    ["invalid administrative state", { status: "observed", peers: [{ ...peer, admin_state: false }] }],
    ["missing address", { status: "observed", peers: [{ ...peer, address: "" }] }],
    ["negative age", { status: "observed", peers: [{ ...peer, session_age_seconds: -1 }] }],
    ["invalid timestamp", { status: "observed", peers: [peer], observed_at: "invalid" }],
  ] as const)("rejects the whole peer observation: %s", async (_, payload) => {
    observed()
    controller.route("GET", "/v1/health/peers", () => json({ observed_at: new Date().toISOString(), ...payload }))
    await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: /Show peers/ }))
    expect(await screen.findByText(/Peer list unavailable/)).toHaveAttribute("role", "alert")
    expect(screen.queryByText("No BGP peers configured")).not.toBeInTheDocument()
    const region = screen.getByRole("region", { name: "BGP peer sessions" })
    expect(region).toHaveTextContent("Peer list unavailable")
    expect(within(region).queryByText("established")).not.toBeInTheDocument()
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers up")
    expect(strip).toHaveTextContent("1/1 established")
  })

  it("hides established rows when only the peer receipt expires", async () => {
    observed()
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: new Date().toISOString(), peers: [peer],
    }))
    const view = await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: /Show peers/ }))
    const region = await screen.findByRole("region", { name: "BGP peer sessions" })
    expect(await within(region).findByText("established")).toBeInTheDocument()

    clockOffset += 20000
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(screen.getByText(/Peer observation is stale/)).toBeInTheDocument()
    expect(screen.queryByText("established")).not.toBeInTheDocument()
    expect(screen.getByRole("region", { name: "BGP peer sessions" })).toHaveTextContent(/Peer observation is stale/)
    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).toHaveTextContent("Peers up")
    expect(strip).toHaveTextContent("1/1 established")
  })

  it("never shows established peer state from stale data", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = { status: "observed", configured: 1, disabled: 0, established: 1, down: [], admin_state: { "192.0.2.1": "enabled" } }
    served = snapshot
    controller.route("GET", "/v1/health/peers", () => json({
      status: "observed", observed_at: new Date().toISOString(),
      peers: [{ peer: "192.0.2.1", address: "192.0.2.1", state: "established", admin_state: "enabled" }],
    }))
    const view = await show(<BgpSessionStatus />)
    fireEvent.click(screen.getByRole("button", { name: "Show peers (1)" }))
    const list = await screen.findByLabelText("BGP peer sessions")
    expect(await within(list).findByText("established")).toBeInTheDocument()

    ageSnapshot(view, <BgpSessionStatus />)

    expect(screen.getByText("stale")).toBeInTheDocument()
    expect(screen.queryByText("established")).not.toBeInTheDocument()
    expect(screen.queryByLabelText("BGP peer sessions")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /peers/ })).not.toBeInTheDocument()
  })
})
