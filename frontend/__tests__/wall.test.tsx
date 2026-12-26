import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest"
import { DashboardFrame } from "@/components/dashboard/frame"
import { MainPage } from "@/components/dashboard/overview/main-page"
import { Shell } from "@/components/dashboard/shell"
import { Stopped } from "@/components/dashboard/wall/stopped"
import { ThemeProvider } from "@/components/theme-provider"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { WebSocketProvider } from "@/components/websocket-provider"
import type { Event, EventsResponse, LocalFlowSpecRule, Mitigation, SignalGroup } from "@/lib/api"
import type { Operator } from "@/lib/auth"
import { RETURN_KEY, WALL } from "@/lib/navigation"
import { page } from "@/lib/reload"
import { howManyFit, lostOf, needReason, wallAttacks } from "@/lib/wall"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

// The frame loads the wall when it is needed. Here nothing waits for that.
beforeAll(() => import("@/components/dashboard/wall/wall"))

const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString()

const rule = (victim_ip: string): Mitigation => ({
  mitigation_id: victim_ip, scope_hash: victim_ip, status: "active", customer_id: "acme", service_id: null, pop: "iad1", victim_ip, vector: "udp_flood",
  action_type: "discard", rate_bps: null, dst_prefix: `${victim_ip}/32`, protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600),
  expires_at: at(900), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: victim_ip, last_event_id: victim_ip, reason: "", acknowledged_at: null,
  acknowledged_by: null, origin_mode: "enforced",
})

const route = ({ dst_prefix }: Mitigation): LocalFlowSpecRule => ({ nlri: { dst_prefix, src_prefix: null, protocol: 17, dst_ports: [53] }, actions: [{ action_type: "discard" }] })

const group = (victim_ip: string): SignalGroup => ({
  group_id: `group-${victim_ip}`, victim_ip, vector: "udp_flood", created_at: at(-60), window_expires_at: at(240), derived_confidence: 0.8,
  source_count: 1, status: "open", corroboration_met: false, playbook_name: "udp_flood_large", primary_dimensions: { pops: ["iad1"] },
})

const report = (victim_ip: string, outcome: Event["outcome"] = "mitigated"): Event => ({
  event_id: `event-${victim_ip}`, external_event_id: null, source: "edge-sflow", event_timestamp: at(-9), ingested_at: at(-9), victim_ip, vector: "udp_flood",
  action: "ban", pop: "iad1", protocol: 17, bps: 5e9, pps: 1, top_dst_ports_json: "[]", confidence: 0.8, outcome,
})

const list = <T,>(name: string, rows: T[]) => json({ [name]: rows, count: rows.length, next_cursor: null, has_more: false })
const refused = () => json({ error: "Authentication required", code: "authentication_required" }, 401)

const DATA = ["/v1/mitigations", "/v1/events", "/v1/signal-groups", "/v1/speaker/routes", "/v1/health/detail"]

let live: Mitigation[]
let events: Event[]
let groups: SignalGroup[]

function answer() {
  controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials" }))
  controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec", routes: live.map(route) }))
  controller.route("GET", "/v1/mitigations", ({ query }) => list("mitigations", query.get("status") && !query.get("status")?.includes("active") ? [] : live))
  controller.route("GET", "/v1/signal-groups", () => list("groups", groups))
  controller.route("GET", "/v1/events", () => list("events", events))
}

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  live = [rule("203.0.113.1"), rule("203.0.113.2")]
  events = [report("203.0.113.1"), report("203.0.113.2")]
  groups = []
  localStorage.clear()
  sessionStorage.clear()
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal("matchMedia", (media: string) => ({ media, matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }))
  answer()
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1, sources: {} }, revision: "1" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], total_playbooks: 0, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { mode: "enforced", pop: "iad1", timers: { min_ttl_seconds: 30, max_ttl_seconds: 1800 } }, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  history.replaceState(null, "", "/")
})

/** The dashboard as its layout builds it, at an address. */
function open(url: string, role: Operator["role"] | null = "admin") {
  history.replaceState(null, "", url)
  signIn(controller, "credentials", role && operatorResponse(role))

  return renderApp(
    <ThemeProvider attribute="class" defaultTheme="dark"><TimeZoneProvider><DashboardFrame><WebSocketProvider><Shell><MainPage /></Shell></WebSocketProvider></DashboardFrame></TimeZoneProvider></ThemeProvider>,
    { url },
  )
}


/** In steps, because React draws only at the end of each `act`. */
async function pass(milliseconds: number) {
  for (let left = milliseconds; left > 0; left -= 1000) await act(() => vi.advanceTimersByTimeAsync(Math.min(1000, left)))
}

/** The page was loaded an hour ago. */
function age() {
  const now = performance.now.bind(performance)
  vi.spyOn(performance, "now").mockImplementation(() => now() + 3_600_000)
}

const version = (name: string) => controller.route("GET", "/v1/health", () => json({ status: "ok", version: name, auth_mode: "credentials" }))

const title = () => screen.getByRole("heading", { level: 1 })
const settled = () => waitFor(() => expect(title()).toHaveTextContent(/attacks? (is |are )?reported|needs? you/i))
const exit = () => screen.getByRole("button", { name: "Leave wall mode" })

describe("the way in and out", () => {
  it("opens by its address, without the menu and without a question for full screen", async () => {
    const ask = vi.fn(async () => {})
    Object.assign(document.documentElement, { requestFullscreen: ask })
    open(WALL.href)
    await settled()
    expect(title()).toHaveTextContent("Attacks reported on 2 addresses.")
    expect(await screen.findByText("iad1")).toBeInTheDocument()
    expect(screen.queryByRole("navigation")).not.toBeInTheDocument()
    expect(ask).not.toHaveBeenCalled()
  })

  it("opens with the button on Live, in full screen, and leaves the remembered view alone", async () => {
    const ask = vi.fn(async () => { throw new TypeError("refused") })
    Object.assign(document.documentElement, { requestFullscreen: ask })
    const { router } = open("/?view=live")
    const stored = JSON.stringify(localStorage)
    fireEvent.click(await screen.findByRole("button", { name: "Wall mode" }))
    expect(ask).toHaveBeenCalledOnce()
    expect(router.push).toHaveBeenCalledWith("/?view=live&wall=1")
    expect(JSON.stringify(localStorage)).toBe(stored)
  })

  it("has no button on the overview", async () => {
    open("/?view=overview")
    await settled()
    expect(screen.queryByRole("button", { name: "Wall mode" })).not.toBeInTheDocument()
  })

  it("goes back only once when Escape also ends full screen", async () => {
    const { router } = open(WALL.href)
    await settled()
    fireEvent.keyDown(document.body, { key: "Escape" })
    fireEvent(document, new Event("fullscreenchange"))
    expect(router.replace.mock.calls).toEqual([["/?view=live"]])
  })

  it.each([
    ["Escape", () => fireEvent.keyDown(document.body, { key: "Escape" })],
    ["the button", () => fireEvent.click(exit())],
    ["the end of full screen", () => fireEvent(document, new Event("fullscreenchange"))],
  ])("goes back to Live with %s", async (_, leave) => {
    const { router } = open(WALL.href)
    await settled()
    leave()
    expect(router.replace.mock.calls).toEqual([["/?view=live"]])
  })

  it("shows the button while the pointer moves, and not when only the page moves under it", async () => {
    open(WALL.href)
    await settled()
    const move = (screenX: number) => fireEvent(window, new MouseEvent("pointermove", { screenX, screenY: 5 }))
    expect(exit()).toHaveClass("opacity-0", "focus-visible:opacity-100")
    move(10)
    move(10)
    expect(exit()).toHaveClass("opacity-0")
    move(11)
    expect(exit()).not.toHaveClass("opacity-0")
    await pass(3_100)
    expect(exit()).toHaveClass("opacity-0")
  })
})

describe("what it shows", () => {
  it("has nothing that changes anything, even for an admin", async () => {
    live = []
    groups = [group("203.0.113.1")]
    events = [report("203.0.113.1", "awaiting_corroboration"), report("203.0.113.2", "guardrail_rejected")]
    open(WALL.href, "admin")
    await settled()
    await waitFor(() => expect(screen.getByRole("region", { name: "Attacks" })).toHaveTextContent("Waiting for another detector"))
    const wall = document.querySelector("[data-wall]")
    expect(Array.from(wall?.querySelectorAll("a, button, input, select, textarea, [tabindex], [role=button], [role=slider]") ?? [])).toEqual([exit()])
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true })
    fireEvent.keyDown(document.body, { key: "j" })
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    expect(controller.requests.filter(({ method }) => method !== "GET")).toEqual([])
  })

  it("shows a waiting attack at the location without a rule, also when another location has one", async () => {
    live = [rule("203.0.113.1"), rule("203.0.113.2"), rule("198.51.100.40")]
    groups = [{ ...group("198.51.100.40"), primary_dimensions: { pops: ["iad1", "ams1"] } }]
    events = [
      report("203.0.113.1"), report("203.0.113.2"),
      { ...report("198.51.100.40", "awaiting_corroboration"), event_id: "event-ams", pop: "ams1" },
      { ...report("198.51.100.40", "mitigated"), event_id: "event-iad", ingested_at: at(-1) },
    ]
    open(WALL.href)
    await settled()
    await waitFor(() => expect(screen.getByRole("region", { name: "Attacks" })).toHaveTextContent("Waiting for another detector at ams1"))
  })

  it("shows the attacks without a rule first when there are too many, and counts the others", async () => {
    live = Array.from({ length: 30 }, (_, index) => rule(`203.0.113.${index + 1}`))
    events = [...live.map(({ victim_ip }) => report(victim_ip)), report("198.51.100.40", "awaiting_corroboration")]
    groups = [group("198.51.100.40")]
    open(WALL.href)
    await settled()
    const attacks = await screen.findByRole("region", { name: "Attacks" })
    await waitFor(() => expect(within(attacks).getAllByRole("listitem")[0]).toHaveTextContent(/198\.51\.100\.40.*No rule/))
    const shown = within(attacks).getAllByRole("listitem").length
    expect(attacks).toHaveTextContent(`And ${31 - shown} more`)
    const rules = screen.getByRole("region", { name: "Rules" })
    expect(rules).toHaveTextContent(`And ${30 - within(rules).getAllByRole("listitem").length} more`)
    // The speaker confirms them with its next answer.
    await pass(31_000)
    expect(within(rules).getAllByRole("listitem")[0]).toHaveTextContent(/min/)
  })

  it("counts the addresses that need somebody, and says below what they need", async () => {
    live = []
    groups = [group("203.0.113.1")]
    events = [report("203.0.113.1", "awaiting_corroboration"), report("203.0.113.2", "guardrail_rejected")]
    open(WALL.href)
    await waitFor(() => expect(title()).toHaveTextContent("2 addresses need you."))
    expect(screen.getByText("2 attacks have no rule.")).toBeInTheDocument()
  })

  it("says at least when the attacks that wait could not be read", async () => {
    live = []
    events = [report("203.0.113.1", "guardrail_rejected")]
    controller.route("GET", "/v1/signal-groups", () => failure(500))
    open(WALL.href)
    await waitFor(() => expect(title()).toHaveTextContent("At least 1 address needs you."))
    expect(screen.getByText("At least 1 attack has no rule.")).toBeInTheDocument()
  })

  it.each([["on", "mitigated", 1], ["from", "outgoing_only", 0]] as const)("says that needs are unknown beside an attack %s an address", async (where, outcome, rules) => {
    live = [rule("203.0.113.1")].slice(0, rules)
    events = [report("203.0.113.1", outcome)]
    controller.route("GET", "/v1/signal-groups", () => failure(500))
    open(WALL.href)
    await waitFor(() => expect(title()).toHaveTextContent(`Attacks reported ${where} at least 1 address.`))
    expect(screen.getByText("Whether an address needs you is unknown.")).toBeInTheDocument()
  })

  it("goes on with an incoming attack when the detector ends an outgoing one", async () => {
    live = [rule("203.0.113.1")]
    const said = (direction: string) => ({ raw_details: { _prefixd: { direction } } })
    events = [{ ...report("203.0.113.1", "no_active_mitigation"), event_id: "end", action: "unban", ...said("outgoing") }, { ...report("203.0.113.1"), ingested_at: at(-30), ...said("incoming") }]
    open(WALL.href)
    await settled()
    expect(title()).toHaveTextContent("An attack is reported on 1 address.")
  })

  it("says that all is quiet, and that this is current", async () => {
    live = []
    events = []
    open(WALL.href)
    expect(await screen.findByText("All quiet")).toBeInTheDocument()
    expect(screen.getByText(/^Updated .* ago$/)).toBeInTheDocument()
  })

  describe("with a detector that is silent until the attack ends", () => {
    const hours = (count: number, outcome: Event["outcome"], coverage: "none" | "unknown" = "none"): Event => ({
      ...report("203.0.113.9", outcome), source: "fastnetmon", ingested_at: at(-count * 3600),
      attack: { state: coverage === "none" ? "open" : "unknown", coverage, rules_refused: 0, rules_live: 0, rules: [], closes_at: at(3600) },
    })

    /** As the controller filters them. */
    const hold = (held: Event[], more: Partial<EventsResponse> = {}) => controller.route("GET", "/v1/events", ({ query }) => (query.has("attack")
      ? json({ events: held, count: held.length, next_cursor: null, has_more: false, ...more })
      : list("events", events)))

    beforeEach(() => {
      live = []
      events = []
    })

    it.each([
      ["was refused a rule", hours(2, "guardrail_rejected"), "A limit refused it"],
      ["lost its rule at the automatic stop", hours(6, "mitigated"), "Its rule has ended"],
      ["has no known answer", hours(0.4, "not_recorded", "unknown"), "The reason is not known"],
    ])("shows an open attack that %s", async (_, held, reason) => {
      hold([held])
      open(WALL.href)
      await settled()
      expect(title()).toHaveTextContent("1 address needs you.")
      expect(screen.getByRole("main")).toHaveTextContent("1 attack has no rule.")
      expect(screen.getByRole("region", { name: "Attacks" })).toHaveTextContent(`203.0.113.9`)
      expect(screen.getByRole("region", { name: "Attacks" })).toHaveTextContent(reason)
      expect(screen.queryByText("All quiet")).not.toBeInTheDocument()
    })

    it("shows one that is meant to have no rule, and needs nobody for it", async () => {
      hold([hours(2, "no_playbook")])
      open(WALL.href)
      await settled()
      expect(title()).toHaveTextContent("An attack is reported on 1 address. It has no rule.")
      expect(screen.getByRole("region", { name: "Attacks" })).toHaveTextContent("No playbook matches")
    })

    it.each([
      ["with its rule", () => { live = [{ ...rule("203.0.113.9"), policy_decision: { status: "unreadable" } }] }, []],
      ["without a rule", () => {}, [hours(2, "no_playbook")]],
    ] as const)("does not say in place of the chart that there is no attack, beside one %s", async (_, setUp, held) => {
      setUp()
      hold([...held])
      open(WALL.href)
      await settled()
      expect(title()).toHaveTextContent("An attack is reported on 1 address.")
      expect(screen.getByRole("main")).toHaveTextContent("No reports to draw")
      expect(screen.getByRole("main")).not.toHaveTextContent(/No attacks reported|sent no rate/)
    })

    it("says that a blackhole at transit providers can hide one", async () => {
      live = [{ ...rule("203.0.113.9"), action_type: "blackhole", vector: "unknown", policy_decision: null, protocol: null, dst_ports: [], upstreams: [{ name: "transit-a", selected: true }] }]
      open(WALL.href)
      await settled()
      expect(title()).toHaveTextContent("No attacks reported.")
      expect(screen.getByText("203.0.113.9 has a blackhole at transit providers. The attack can still go on.")).toBeInTheDocument()
      expect(screen.queryByText("All quiet")).not.toBeInTheDocument()
    })

    it("is quiet again when the controller has closed it", async () => {
      hold([hours(2, "guardrail_rejected")])
      open(WALL.href)
      await settled()
      hold([])
      await pass(12_000)
      expect(screen.getByText("All quiet")).toBeInTheDocument()
    })

    it.each<[string, () => void]>([
      ["never came", () => controller.route("GET", "/v1/events", ({ query }) => (query.has("attack") ? failure(500) : list("events", events)))],
      ["is not complete", () => hold([], { has_more: true })],
      ["comes from a standby controller", () => {
        hold([])
        controller.route("GET", "/v1/health/detail", () => json({ status: "standby", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials" }))
      }],
    ])("is not quiet when the list of open attacks %s", async (_, change) => {
      change()
      open(WALL.href)
      await screen.findByText(/could not all be read/)
      await pass(20_000)
      expect(screen.getByText(/could not all be read/)).toBeInTheDocument()
      expect(title()).toHaveTextContent("Whether attacks are reported is unknown.")
      expect(screen.queryByText("All quiet")).not.toBeInTheDocument()
    })

    it("is not quiet when the list of open attacks gets old", async () => {
      open(WALL.href)
      await screen.findByText("All quiet")
      controller.route("GET", "/v1/events", ({ query }) => (query.has("attack") ? deferred<Response>().promise : list("events", events)))
      await pass(25_000)
      expect(screen.queryByText("All quiet")).not.toBeInTheDocument()
      expect(title()).toHaveTextContent("Whether attacks are reported is unknown.")
    })

    it("does not take a rule of another location for the rule of this attack", async () => {
      live = [{ ...rule("203.0.113.9"), pop: "ams1" }]
      events = [report("203.0.113.9", "guardrail_rejected")]
      hold([])
      open(WALL.href)
      await settled()
      expect(title()).toHaveTextContent("1 address needs you.")
      expect(screen.getByRole("region", { name: "Attacks" })).toHaveTextContent("A limit refused it")
      expect(screen.getByRole("region", { name: "Rules" })).toHaveTextContent("Not checked")
    })
  })

  it.each([["rules", "/v1/mitigations"], ["reports", "/v1/events"], ["groups", "/v1/signal-groups"]])("does not say so when the %s never came", async (_, path) => {
    live = []
    events = []
    controller.route("GET", path, () => failure(500))
    open(WALL.href)
    await screen.findByText(/not loaded$|could not all be read/)
    await pass(20_000)
    expect(screen.getByText(/not loaded$|could not all be read/)).toBeInTheDocument()
    expect(screen.queryByText("All quiet")).not.toBeInTheDocument()
  })

  it("says that automation is paused beside the first warning, before what is less urgent", async () => {
    controller.route("GET", "/v1/health/detail", () => json({ status: "degraded", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials", reasons: [{ code: "database_unavailable", message: "" }], protection_warnings: ["No safelist entry."], automation: { state: "paused" } }))
    open(WALL.href)
    await waitFor(() => expect(screen.getByRole("region", { name: "Warnings" })).toHaveTextContent(/could not be read\..*Automation is paused\..*No safelist entry\./))
    // On a line of its own that is never cut off, whatever else there is.
    const line = within(screen.getByRole("region", { name: "Warnings" })).getByText("Automation is paused.").closest("p")
    expect(line).toHaveTextContent(/^Automation is paused\.$/)
    expect(line).not.toHaveClass("line-clamp-1")
  })

  it("shows both open controller and detector incidents on the wall", async () => {
    controller.route("GET", "/v1/health/detail", () => json({
      status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials",
      operations: {
        status: "degraded",
        incidents: [
          { incident_id: "c1", pop: "iad1", kind: "controller", causes: ["withdrawal_pending"], opened_at: "2026-12-21T02:00:00Z", updated_at: "2026-12-21T02:01:00Z", resolved_at: null },
          { incident_id: "d1", pop: "iad1", kind: "detector", causes: ["detector_silent"], opened_at: "2026-12-21T01:00:00Z", updated_at: "2026-12-21T01:05:00Z", resolved_at: null },
        ],
      },
    }))
    open(WALL.href)
    await waitFor(() => {
      const region = screen.getByRole("region", { name: "Warnings" })
      expect(region).toHaveTextContent(/Controller incident open since .+: pending withdrawals\./)
      expect(region).toHaveTextContent(/Detector incident open since/)
    })
  })

  it("says why an outgoing attack has no rule", async () => {
    live = []
    controller.route("GET", "/v1/events", () => list("events", [{ ...report("203.0.113.1"), outcome: "outgoing_only" }]))
    open(WALL.href)
    expect(await screen.findByRole("region", { name: "Attacks" })).toHaveTextContent("No rule. The address sends the attack")
  })

  it("announces a new attack without a rule once", async () => {
    open(WALL.href)
    await settled()
    await pass(35_000)
    const news = screen.getByRole("status", { name: "News" })
    expect(news).toBeEmptyDOMElement()
    const said: string[] = []
    const observer = new MutationObserver(() => { if (news.textContent) said.push(news.textContent) })
    observer.observe(news, { childList: true, characterData: true, subtree: true })
    groups = [group("198.51.100.40")]
    events.push(report("198.51.100.40", "awaiting_corroboration"))
    await pass(30_000)
    observer.disconnect()
    expect(said).toEqual([expect.stringContaining("198.51.100.40")])
  }, 30_000)

  it("is light when its address says so, and forgets it", async () => {
    open(`${WALL.href}&theme=light`)
    await waitFor(() => expect(document.documentElement).toHaveClass("light"))
    expect(localStorage.getItem("theme")).toBeNull()
  })
})

// Minutes pass here, one drawn second at a time.
describe("weeks alone", { timeout: 30_000 }, () => {
  it("says that the connection is lost, with the time of the last data, and recovers", async () => {
    open(WALL.href)
    await settled()

    for (const path of [...DATA, "/v1/health", "/v1/auth/me"]) controller.route("GET", path, () => { throw new TypeError("network") })
    await pass(25_000)
    const alert = screen.getByRole("heading", { name: "Connection lost" }).closest("[role=alert]")
    expect(alert).toHaveTextContent(/Last good data: \d\d:\d\d:\d\d/)
    expect(screen.queryByText(/^Updated/)).not.toBeInTheDocument()

    answer()
    signIn(controller, "credentials", operatorResponse("admin"))
    // The rules of this fake never try again by themselves: the wall reads everything each minute.
    await pass(61_000)
    expect(screen.queryByText("Connection lost")).not.toBeInTheDocument()
    expect(screen.getByText(/^Updated .* ago$/)).toBeInTheDocument()
  })

  it("says so when only the rules or only the reports are old", async () => {
    open(WALL.href)
    await settled()
    controller.route("GET", "/v1/events", () => failure(500))
    await pass(40_000)
    expect(screen.getByRole("heading", { name: "Reports out of date" })).toBeInTheDocument()
    answer()
    controller.route("GET", "/v1/mitigations", () => failure(500))
    await pass(40_000)
    expect(screen.getByRole("heading", { name: "Rules out of date" })).toBeInTheDocument()
    expect(screen.queryByText("All quiet")).not.toBeInTheDocument()
  })

  it("says that nobody is signed in instead of the sign-in page, and recovers", async () => {
    const { router } = open(WALL.href)
    await settled()

    for (const path of [...DATA, "/v1/auth/me"]) controller.route("GET", path, refused)
    await pass(12_000)
    expect(screen.getByRole("heading", { name: "Signed out" })).toBeInTheDocument()
    expect(screen.getByText(/Last good data/)).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Attacks" })).not.toBeInTheDocument()
    expect(router.push).not.toHaveBeenCalled()

    answer()
    signIn(controller, "credentials", operatorResponse("viewer"))
    await pass(36_000)
    await settled()
  })

  it("waits for a slow answer about the session instead of asking again", async () => {
    signIn(controller, "credentials", null)
    open(WALL.href, null)
    await screen.findByRole("heading", { name: "Signed out" })
    const answered = deferred<Response>()
    controller.route("GET", "/v1/auth/me", () => answered.promise)
    const asked = controller.calls("GET", "/v1/auth/me").length
    await pass(65_000)
    expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(asked + 1)
    answered.resolve(json(operatorResponse("viewer")))
    await pass(2_000)
    await settled()
  })

  it("comes back to the wall after the sign-in, once", async () => {
    signIn(controller, "credentials", null)
    const first = open(`${WALL.href}&theme=light`, null)
    const link = await screen.findByRole("link", { name: "Sign in" })
    expect(link).toHaveAttribute("href", "/login")
    fireEvent.click(link)
    first.unmount()

    const second = open("/")
    await waitFor(() => expect(second.router.replace).toHaveBeenCalledWith("/?view=live&wall=1&theme=light"))
    expect(sessionStorage.getItem(RETURN_KEY)).toBeNull()
    second.unmount()
    const third = open("/")
    await screen.findByRole("navigation", { name: "Main" })
    expect(third.router.replace).not.toHaveBeenCalled()
  })

  it("ignores a stored address that is not the wall", async () => {
    sessionStorage.setItem(RETURN_KEY, "view=overview")
    const { router } = open("/")
    await screen.findByRole("navigation", { name: "Main" })
    expect(router.replace).not.toHaveBeenCalled()
  })

  it("loads the page again after an upgrade, when the server has the page", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {})
    age()
    open(WALL.href)
    await settled()
    await pass(90_000)
    expect(reload).not.toHaveBeenCalled()

    version("next")
    await pass(90_000)
    // The dashboard itself does not answer yet.
    expect(reload).not.toHaveBeenCalled()
    controller.route("GET", "/", () => new Response("<!doctype html>"))
    await pass(70_000)
    expect(reload).toHaveBeenCalledOnce()
    await pass(180_000)
    expect(reload).toHaveBeenCalledOnce()
  })

  // Two servers behind one address can answer with different versions in turn, for good.
  it("waits with that until the page is an hour old", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {})
    controller.route("GET", "/", () => new Response("<!doctype html>"))
    open(WALL.href)
    await settled()
    version("next")
    await pass(180_000)
    expect(reload).not.toHaveBeenCalled()
    age()
    await pass(61_000)
    expect(reload).toHaveBeenCalledOnce()
  })

  it("tries again for a version whose page was not there the first time", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {})
    age()
    open(WALL.href)
    await settled()
    version("next")
    await pass(70_000)
    // One of several servers still has the old version for a while.
    version("test")
    await pass(10_000)
    controller.route("GET", "/", () => new Response("<!doctype html>"))
    version("next")
    await pass(70_000)
    expect(reload).toHaveBeenCalledOnce()
  })

  it("does not load a page that the server could not send completely", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {})
    controller.route("GET", "/", () => new Response(new ReadableStream({ start: (body) => body.error(new TypeError("cut off")) })))
    renderApp(<Stopped />, { withoutAuth: true })
    await pass(61_000)
    expect(controller.calls("GET", "/")).toHaveLength(1)
    expect(reload).not.toHaveBeenCalled()
  })

  it("does not load another page again after someone left the wall", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {})
    const answered = deferred<Response>()
    controller.route("GET", "/", () => answered.promise)
    age()
    const { unmount } = open(WALL.href)
    await settled()
    version("next")
    await pass(70_000)
    expect(controller.calls("GET", "/")).toHaveLength(1)
    unmount()
    answered.resolve(new Response("<!doctype html>"))
    await pass(1_000)
    expect(reload).not.toHaveBeenCalled()
  })

  it("asks again for the screen to stay on when the browser took it back", async () => {
    const locks: { released: boolean; release: () => Promise<void> }[] = []

    const request = vi.fn(async () => {
      const lock = { released: false, release: async () => { lock.released = true } }
      locks.push(lock)

      return lock
    })

    Object.defineProperty(navigator, "wakeLock", { configurable: true, value: { request } })
    const { unmount } = open(WALL.href)
    await settled()
    expect(request).toHaveBeenCalledOnce()
    locks[0].released = true
    fireEvent(document, new Event("visibilitychange"))
    await pass(10)
    expect(request).toHaveBeenCalledTimes(2)
    unmount()
    expect(locks[1].released).toBe(true)
    Reflect.deleteProperty(navigator, "wakeLock")
  })

  it("loads the page again after a fault in it", async () => {
    const reload = vi.spyOn(page, "reload").mockImplementation(() => {})
    controller.route("GET", "/", () => new Response("<!doctype html>"))
    renderApp(<Stopped />, { withoutAuth: true })
    expect(screen.getByRole("alert")).toHaveTextContent("This screen stopped")
    await pass(61_000)
    expect(reload).toHaveBeenCalledOnce()
  })
})

describe("the parts", () => {
  it("fits whole lines, with room for the count of the others", () => {
    const size = { size: 5, gap: 1, columns: 2 }
    expect(howManyFit(4, 11, size)).toBe(4)
    expect(howManyFit(5, 11, size)).toBe(2)
    expect(howManyFit(5, 13, size)).toBe(4)
    expect(howManyFit(9, 1, size)).toBe(2)
    expect(howManyFit(0, 11, size)).toBe(0)
  })

  it("puts nothing into the list twice, and nothing that is over", () => {
    expect(wallAttacks({ attacks: [], needs: [], ruleOf: () => null })).toEqual([])
  })

  it("gives the reason of an attack without a report", () => {
    const need: Omit<Parameters<typeof needReason>[0] & object, "problem"> = { id: "a", tone: "bad", address: "203.0.113.1", vector: "udp_flood", pop: "iad1", detail: null, rule: null, group: null }
    expect(needReason({ ...need, problem: "No rule. The rule failed." })).toBe("The rule failed")
    expect(needReason({ ...need, problem: "No rule yet. Waiting for a second detector." })).toBe("Waiting for a second detector")
    expect(needReason(null)).toBe("The reason is not known")
  })

  it("does not call data old that never came", () => {
    const rates: Parameters<typeof lostOf>[0]["rates"] = { status: "current", span: [0, 1] }
    expect(lostOf({ page: "live", rules: "current", rulesAt: 1, rates })).toBeNull()
    expect(lostOf({ page: "live", rules: "failed", rulesAt: null, rates })?.title).toBe("Rules not loaded")
    expect(lostOf({ page: "live", rules: "current", rulesAt: 1, rates: { ...rates, status: "failed" } })?.title).toBe("Reports not loaded")
  })
})
