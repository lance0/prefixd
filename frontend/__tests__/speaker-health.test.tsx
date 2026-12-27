import type { ReactElement } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import AdminPage from "@/app/(dashboard)/admin/page"
import { healthReceiptAge } from "@/hooks/use-api"
import { getPeerSessions, type HealthResponse } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const card = (name: string) => screen.getByRole("region", { name })
const routers = () => within(card("Routers"))

/** The router with this name: its state, the reason and the age. */
const router = (name: string) => routers().getByText(name).closest("li")!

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
  verdict: string
}

const EXPIRED = ["stale", "error"] as const

/** What a controller with one router reports, and its own read of the sessions. */
function oneRouter(state: string, admin = "enabled") {
  const snapshot = health("connected", { router: state })
  snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
  const up = state === "established" ? 1 : 0
  snapshot.router_sessions = { status: "observed", configured: 1, disabled: 0, established: up, down: up ? [] : [{ peer: "router", state, description: "edge router" }], admin_state: { router: admin } }
  served = snapshot

  return snapshot
}

const servePeers = (payload: object) => controller.route("GET", "/v1/health/peers", () => json({ observed_at: new Date().toISOString(), ...payload }))

const peerCases: PeerCase[] = [
  { status: "unsupported", peers: {}, verdict: "This speaker can't tell which routers are connected" },
  { status: "error", peers: {}, verdict: "The routers could not be read" },
  { status: "connected", peers: {}, verdict: "No router is set up" },
  { status: "connected", peers: { router: "established" }, verdict: "The router is connected" },
  { status: "connected", peers: { router: "idle" }, verdict: "No router is connected" },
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
  it.each(peerCases)("says $status with $peers in its own words", async ({ status, peers, verdict }) => {
    // Older servers omit additive speaker metadata.
    served = health(status, peers)
    await show(<AdminPage />)
    expect(routers().getByRole("status")).toHaveTextContent(verdict)

    for (const other of peerCases) {
      if (other.verdict !== verdict) expect(routers().queryByText(other.verdict)).not.toBeInTheDocument()
    }

    expect(routers().getByText(/A connected router is no proof that it has a rule or applies it/)).toBeInTheDocument()
  })

  it.each([false, true, undefined])("annotates rule-reader availability only when explicitly false (%s)", async (reader) => {
    const snapshot = observed()

    if (reader !== undefined) {
      snapshot.speaker = { backend: "test", capabilities: { rule_reader: reader, peer_observer: true } }
    }

    await show(<AdminPage />)
    const annotation = within(card("Speaker")).queryByText("Which rules it holds")

    if (reader === false) expect(annotation).toBeInTheDocument()
    else expect(annotation).not.toBeInTheDocument()
    expect(router("router")).toHaveTextContent("Connected")
  })

  it("keeps the data of the controller, the speaker and the routers apart", async () => {
    const snapshot = health("connected", { edge1: "established", edge2: "idle" })
    snapshot.version = "0.22.0"
    snapshot.uptime_seconds = 3660
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    served = snapshot
    await show(<AdminPage />)
    expect(card("This controller")).toHaveTextContent("Version0.22.0")
    expect(card("This controller")).toHaveTextContent("Running for1h 1m")
    expect(card("Speaker")).toHaveTextContent("Kindrustbgpd")
    // Its own version and age are not known, and those of the controller are no answer to that.
    expect(card("Speaker")).toHaveTextContent("StateNot known")
    expect(card("Speaker")).not.toHaveTextContent(/0\.22\.0|1h 1m/)
    expect(card("Routers")).toHaveTextContent("1 of 2 routers is connected")
  })

  it("counts the routers that should be up, and names what holds one down", async () => {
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
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("1 of 2 routers is connected")
    expect(card("Routers")).toHaveTextContent("1 more is turned off.")
    expect(router("edge max")).toHaveTextContent("Max-prefix latched")
    expect(card("Routers")).not.toHaveTextContent("max_prefix_latched")
    expect(card("Health")).toHaveTextContent("Router edge max is latched down after reaching its maximum-prefix limit.")
  })

  it("labels every disabled, latched, GoBGP and unknown admin state without calling it connected", async () => {
    const snapshot = health("connected", Object.fromEntries(Array.from({ length: 10 }, (_, index) => [`192.0.2.${index + 1}`, "established"])))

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

    const words = [
      ["192.0.2.1", "Operator disabled", "Disabled by an operator."],
      ["192.0.2.2", "Configuration disabled", "Disabled by the speaker configuration."],
      ["192.0.2.3", "Administratively disabled", "GoBGP reports this peer as administratively disabled."],
      ["edge max", "Max-prefix latched", "Held down after reaching the maximum-prefix limit."],
      ["192.0.2.5", "Session-crash latched", "Held down after a session crash."],
      ["192.0.2.6", "Prefix-count limit", "GoBGP holds this peer down at its prefix-count limit."],
      ["192.0.2.7", "Admin state unknown", "The speaker reported an administrative state this controller does not recognize."],
      ["192.0.2.8", "Admin state unknown", "The speaker reported an administrative state this controller does not recognize."],
    ] as const

    for (const [name, word, reason] of words) {
      expect(router(name)).toHaveTextContent(word)
      expect(router(name)).toHaveTextContent(`${reason} The BGP session is established.`)
      expect(router(name)).not.toHaveTextContent("Connected")
    }

    expect(routers().getAllByText("Connected")).toHaveLength(2)
    expect(card("Routers")).toHaveTextContent("2 of 7 routers are connected")
    expect(card("Routers")).toHaveTextContent("3 more are turned off.")
    expect(card("Routers")).not.toHaveTextContent(/operator_disabled|config_admin_down|max_prefix_latched|session_crash_latched|pfx_ct|admin_disabled|admin_state_unknown/)
    // What is down comes first, and what somebody turned off after it.
    const order = routers().getAllByRole("listitem").map((row) => row.textContent)
    expect(order[0]).toContain("192.0.2.5")
    expect(order[4]).toContain("edge max")
    expect(order[5]).toContain("192.0.2.1")
    expect(order.slice(-2).every((text) => text?.includes("Connected"))).toBe(true)
  })

  it("does not call routers connected while admin_state holds one", async () => {
    const snapshot = oneRouter("established", "max_prefix_latched")
    snapshot.router_sessions!.established = 1
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("No router is connected")
    expect(router("router")).toHaveTextContent("Max-prefix latched")
  })

  it("keeps enabled peers healthy when an older controller omits admin_state", async () => {
    delete oneRouter("established").router_sessions!.admin_state
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("The router is connected")
    expect(router("router")).toHaveTextContent("Connected")
  })

  it("shows a peer missing from a present admin_state map as unknown, never healthy", async () => {
    oneRouter("established").router_sessions!.admin_state = {}
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("No router is connected")
    expect(router("router")).toHaveTextContent("Admin state unknown")
    expect(router("router")).toHaveTextContent("The BGP session is established.")
  })

  it("humanizes a latch named in down[] by an older controller", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = { status: "observed", configured: 1, disabled: 0, established: 0, down: [{ peer: "192.0.2.1", state: "max_prefix_latched" }] }
    served = snapshot
    await show(<AdminPage />)
    expect(router("192.0.2.1")).toHaveTextContent("Max-prefix latched")
    expect(routers().queryByText("Connected")).not.toBeInTheDocument()
    expect(screen.queryByText("max_prefix_latched")).not.toBeInTheDocument()
  })

  it("shows the routers that are down among many, and the others on request", async () => {
    const snapshot = health("connected", Object.fromEntries(Array.from({ length: 40 }, (_, index) => [`edge-${index + 1}`, index === 38 ? "idle" : "established"])))
    served = snapshot
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("39 of 40 routers are connected")
    expect(routers().getAllByRole("listitem")).toHaveLength(10)
    expect(routers().getAllByRole("listitem")[0]).toHaveTextContent("edge-39Not connectedThe BGP session is not up. Its state is Idle.")
    fireEvent.click(routers().getByRole("button", { name: /40/ }))
    expect(routers().getAllByRole("listitem")).toHaveLength(40)
  })

  it("keeps unknown and error router session states distinct", async () => {
    const snapshot = health("connected", {})
    snapshot.router_sessions = { status: "unknown" }
    served = snapshot
    const view = await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("Whether the routers are connected is not known")
    snapshot.router_sessions = { status: "error" }
    snapshot.gobgp.error = "peer read timed out"
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(card("Routers")).toHaveTextContent("The routers could not be read")
    expect(card("Routers")).toHaveTextContent("peer read timed out.")
  })

  it("keeps an initial health fetch separate from every answer", async () => {
    await show(<AdminPage />)
    expect(screen.getByRole("status", { name: "Loading the state of the controller" })).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Routers" })).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Health" })).not.toBeInTheDocument()
  })

  it.each([0, 3660])("shows observed daemon metadata independently of controller uptime (%s)", async (uptime) => {
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true, daemon_health: true },
      daemon: { status: "observed", version: "actual-daemon-version", uptime_seconds: uptime, ready: true, observed_at: new Date().toISOString() } }
    await show(<AdminPage />)
    expect(card("Speaker")).toHaveTextContent("Versionactual-daemon-version")
    expect(card("Speaker")).toHaveTextContent(`Running for${uptime === 0 ? "0s" : "1h 1m"}`)
    expect(card("Speaker")).toHaveTextContent("StateReady")
    expect(card("This controller")).toHaveTextContent("Versiontest")
    expect(card("This controller")).toHaveTextContent("Running for10s")
  })

  it.each([
    ["unsupported", "This speaker does not report its own health."],
    ["error", "The last read of its own health failed."],
  ] as const)("does not substitute controller metadata when daemon observation is %s", async (status, words) => {
    const snapshot = observed()
    snapshot.speaker = { backend: "gobgp", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status, version: null, uptime_seconds: null, ready: null, observed_at: null } }
    await show(<AdminPage />)
    expect(card("Speaker")).toHaveTextContent(words)
    expect(card("Speaker")).not.toHaveTextContent(/Version|Running for/)
  })

  it("preserves missing version and not-ready process state", async () => {
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status: "observed", version: null, uptime_seconds: 0, ready: false, observed_at: new Date().toISOString() } }
    await show(<AdminPage />)
    expect(card("Speaker")).toHaveTextContent("VersionNot known")
    expect(card("Speaker")).toHaveTextContent("Running for0s")
    expect(within(card("Speaker")).getByText("Not ready")).toHaveClass("text-destructive")
  })

  it.each(EXPIRED.flatMap((state) => (["observed", "unsupported"] as const).map((status) => [state, status] as const)))("keeps nothing of a %s answer with %s daemon metadata", async (state, status) => {
    const isRead = status === "observed"
    const snapshot = observed()
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      daemon: { status, version: isRead ? "cached-version" : null, uptime_seconds: isRead ? 123 : null, ready: isRead || null, observed_at: isRead ? new Date().toISOString() : null } }
    const view = await show(<AdminPage />)
    expect(router("router")).toHaveTextContent("Connected")

    if (isRead) expect(screen.getByText("cached-version")).toBeInTheDocument()

    if (state === "stale") ageSnapshot(view, <AdminPage />)
    else await failNextPoll(view)

    expect(screen.getByRole("alert")).toHaveTextContent(state === "stale" ? "Health observation is stale" : "The controller could not be reached")
    expect(screen.getByRole("alert")).toHaveTextContent("Retrying automatically")
    expect(screen.queryByText("cached-version")).not.toBeInTheDocument()
    expect(screen.queryByText("router")).not.toBeInTheDocument()

    for (const name of ["Health", "This controller", "Speaker", "Routers"]) expect(screen.queryByRole("region", { name })).not.toBeInTheDocument()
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
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent("The router is connected")
    expect(card("Speaker")).toHaveTextContent("real-version")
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
    renderApp(<AdminPage />, { url: "/admin" })
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(card("Routers")).toHaveTextContent("The router is connected")
    monotonic += 20000
    act(() => { vi.advanceTimersByTime(20000) })
    expect(screen.getByText("Health observation is stale")).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Routers" })).not.toBeInTheDocument()
    vi.setSystemTime(new Date("2000-01-01T00:00:00Z"))
    act(() => { vi.advanceTimersByTime(5000) })
    expect(screen.getByText("Health observation is stale")).toBeInTheDocument()
  })

  it("gives an authenticated viewer the session of each router, with the names of health detail", async () => {
    const snapshot = health("connected", { "192.0.2.1": "established", "192.0.2.2": "idle" })
    snapshot.speaker = { backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true } }
    snapshot.router_sessions = {
      status: "observed", configured: 2, disabled: 0, established: 1,
      down: [{ peer: "192.0.2.2", state: "active", description: "edge two" }],
      admin_state: { "192.0.2.1": "enabled", "192.0.2.2": "enabled" },
    }
    served = snapshot
    servePeers({ status: "observed", peers: [
      { peer: "192.0.2.1", address: "192.0.2.1", state: "established", admin_state: "enabled", session_age_seconds: 90 },
      { peer: "192.0.2.2", address: "192.0.2.2", state: "active", admin_state: "enabled" },
    ] })
    await show(<AdminPage />)
    await waitFor(() => expect(router("192.0.2.1")).toHaveTextContent("Connectedfor 1m"))
    expect(router("edge two")).toHaveTextContent("192.0.2.2")
    expect(router("edge two")).toHaveTextContent("Not connectedThe BGP session is not up. Its state is Active.")
  })

  it.each([
    ["idle", "established", "enabled", "The router is connected", "Connected"],
    ["established", "idle", "enabled", "No router is connected", "Not connected"],
    ["established", "idle", "operator_disabled", "Every router is turned off", "Operator disabled"],
  ])("believes the read of the sessions before health detail: %s, then %s and %s", async (before, state, admin, verdict, word) => {
    oneRouter(before)
    const pending = deferred<Response>()
    controller.route("GET", "/v1/health/peers", () => pending.promise)
    await show(<AdminPage />)
    expect(card("Routers")).toHaveTextContent(before === "established" ? "The router is connected" : "No router is connected")

    await act(async () => pending.resolve(json({ status: "observed", observed_at: new Date().toISOString(), peers: [{ peer: "router", address: "192.0.2.1", state, admin_state: admin }] })))
    await settle()
    expect(routers().getByRole("status")).toHaveTextContent(verdict)
    expect(routers().getByRole("listitem")).toHaveTextContent(word)
    expect(routers().getByRole("listitem")).toHaveTextContent("192.0.2.1")
  })

  it("keeps one polite status mounted across empty, observed, failed and unsupported reads", async () => {
    const snapshot = health("connected", {})
    snapshot.router_sessions = { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} }
    served = snapshot
    servePeers({ status: "no_peers", peers: [] })
    const view = await show(<AdminPage />)
    const status = routers().getByRole("status")
    expect(status).toHaveTextContent("No router is set up")
    expect(status.querySelector('[data-tone="bad"]')).toBeNull()

    servePeers({ status: "observed", peers: [{ peer: "router", address: "192.0.2.1", state: "established", admin_state: "enabled" }] })
    await act(() => view.mutate()("health-peers"))
    await settle()
    expect(routers().getByRole("status")).toBe(status)
    expect(status).toHaveTextContent("The router is connected")

    snapshot.router_sessions = { status: "error" }
    servePeers({ status: "error" })
    await act(() => view.mutate()("health-peers"))
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(routers().getByRole("status")).toBe(status)
    expect(status).toHaveTextContent("The routers could not be read")
    expect(routers().queryByRole("listitem")).not.toBeInTheDocument()

    snapshot.router_sessions = { status: "unknown" }
    snapshot.gobgp = { status: "unsupported" }
    servePeers({ status: "unsupported" })
    await act(() => view.mutate()("health-peers"))
    await act(() => view.mutate()("health-detail"))
    await settle()
    expect(routers().getByRole("status")).toBe(status)
    expect(status).toHaveTextContent("This speaker can't tell which routers are connected")
  })

  const peer = { peer: "router", address: "192.0.2.1", state: "established", admin_state: "enabled" }
  const FALLBACK = /How long each session is up could not be read/

  it.each([
    ["unsupported", { status: "unsupported" }],
    ["error", { status: "error" }],
    ["failed request", null],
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
  ] as const)("falls back to health detail, and says so, when the read of the sessions is: %s", async (_, payload) => {
    oneRouter("idle")

    if (payload) servePeers(payload)
    else controller.route("GET", "/v1/health/peers", () => failure(503, "offline"))
    await show(<AdminPage />)
    expect(await routers().findByText(FALLBACK)).toBeInTheDocument()
    expect(routers().getByRole("status")).toHaveTextContent("No router is connected")
    expect(router("edge router")).not.toHaveTextContent("192.0.2.1")
  })

  it.each([
    ["idle", "established", "The router is connected", "No router is connected"],
    ["established", "idle", "No router is connected", "The router is connected"],
  ])("expires the read of the sessions 15 seconds after its own receipt, not on the next poll tick: %s in health detail", async (detail, state, before, after) => {
    vi.useFakeTimers()
    let monotonic = 0
    vi.spyOn(performance, "now").mockImplementation(() => monotonic)
    oneRouter(detail)
    const pending = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health/peers", () => {
      reads += 1

      return reads === 1 ? pending.promise : deferred<Response>().promise
    })
    renderApp(<AdminPage />, { url: "/admin" })
    await act(() => vi.advanceTimersByTimeAsync(0))

    monotonic = 1
    act(() => { vi.advanceTimersByTime(1) })
    pending.resolve(json({ status: "observed", observed_at: "2000-01-01T00:00:00Z", peers: [{ ...peer, state }] }))
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(card("Routers")).toHaveTextContent(before)

    monotonic = 5_000
    await act(() => vi.advanceTimersByTimeAsync(4_999))
    monotonic = 10_000
    await act(() => vi.advanceTimersByTimeAsync(5_000))
    monotonic = 15_000
    await act(() => vi.advanceTimersByTimeAsync(5_000))
    expect(card("Routers")).toHaveTextContent(before)
    expect(routers().queryByText(FALLBACK)).not.toBeInTheDocument()

    monotonic = 15_001
    act(() => { vi.advanceTimersByTime(1) })
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(routers().getByText(FALLBACK)).toBeInTheDocument()
    expect(card("Routers")).toHaveTextContent(after)
  })
})
