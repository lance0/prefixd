import { choose } from "./support/native-select"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { MainPage } from "@/components/dashboard/overview/main-page"
import { Shell } from "@/components/dashboard/shell"
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { AlertDialog, AlertDialogContent, AlertDialogTitle } from "@/components/ui/alert-dialog"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { WebSocketProvider } from "@/components/websocket-provider"
import { SINGLE_KEY_SHORTCUTS_KEY } from "@/hooks/use-keyboard-shortcuts"
import { useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import type { OperatorRole } from "@/lib/auth"
import type { Mitigation } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString()

/** A rule that the speaker does not have, so it needs a person. */
const missing = (victim_ip: string): Mitigation => ({
  mitigation_id: victim_ip, scope_hash: victim_ip, status: "active", customer_id: null, service_id: null, pop: "iad1", victim_ip, vector: "udp_flood",
  action_type: "discard", rate_bps: null, dst_prefix: `${victim_ip}/32`, protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600),
  expires_at: at(900), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "e", last_event_id: "e", reason: "", acknowledged_at: null,
  acknowledged_by: null, origin_mode: "enforced",
})

let mitigations: Mitigation[]

beforeEach(() => {
  mitigations = []
  window.localStorage.clear()
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  Element.prototype.scrollIntoView ??= vi.fn()
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/health/detail", () => json({
    status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0,
    database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials",
  }))
  controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec", routes: [] }))
  controller.route("GET", "/v1/mitigations", () => json({ mitigations, count: mitigations.length, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/signal-groups", () => json({ groups: [], count: 0, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/events", () => json({ events: [], count: 0, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1, sources: {} }, revision: "1" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], total_playbooks: 0, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: at(0) }))
})

async function open(url: string, role: OperatorRole = "admin", page = <h1 tabIndex={-1}>Page</h1>) {
  controller.requests.length = 0
  signIn(controller, "credentials", operatorResponse(role))
  const app = renderApp(<TimeZoneProvider><WebSocketProvider><Shell>{page}</Shell></WebSocketProvider></TimeZoneProvider>, { url })
  await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
  await settle()

  return app
}

const menu = () => within(screen.getByRole("navigation", { name: "Main" }))
const names = (navigation: string) => within(screen.getByRole("navigation", { name: navigation })).getAllByRole("link").map((link) => link.textContent)

async function openPreferences() {
  fireEvent.click(await screen.findByRole("button", { name: "Operator menu for alice" }))
  fireEvent.click(await screen.findByRole("menuitem", { name: "Preferences" }))

  return screen.findByRole("dialog", { name: "Preferences" })
}

describe("menu", () => {
  it("has a way past itself, a name, a place and the page", async () => {
    await open("/events")
    expect(screen.getAllByRole("link")[0]).toHaveAttribute("href", "#main-content")
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content")
    expect(within(screen.getByRole("main")).getByRole("heading", { level: 1 })).toHaveTextContent("Page")
    expect(await screen.findByText("iad1")).toBeInTheDocument()
    expect(menu().getAllByRole("link").map((link) => link.getAttribute("href"))).toEqual(["/", "/mitigations", "/correlation/groups", "/events", "/config", "/correlation"])
    expect(menu().getByRole("link", { name: "History" })).toHaveAttribute("aria-current")
    expect(menu().getByRole("link", { name: "Settings" })).not.toHaveAttribute("aria-current")
    expect(within(screen.getByRole("navigation", { name: "History" })).getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page")
  })

  it("folds with a click on an empty part of it, and not with a link, the user menu or a drag", async () => {
    await open("/events")
    const sidebar = screen.getByRole("complementary", { name: "Menu" })
    const button = screen.getByRole("button", { name: "Menu labels" })

    const click = (element: Element, to = 0) => {
      fireEvent.pointerDown(element, { clientX: 0, clientY: 0 })
      fireEvent.click(element, { clientX: 0, clientY: to })
    }

    const before = button.getAttribute("aria-pressed")
    const after = String(before !== "true")

    click(within(sidebar).getByText("Rules"))
    click(within(sidebar).getByText("prefixd"))
    click(sidebar, 40)
    click(within(sidebar).getByRole("button"))
    fireEvent.click(await screen.findByRole("menu"))
    expect(button).toHaveAttribute("aria-pressed", before)
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("menu")).not.toBeInTheDocument())

    click(within(sidebar).getByRole("navigation"))
    expect(button).toHaveAttribute("aria-pressed", after)
    click(sidebar)
    expect(button).toHaveAttribute("aria-pressed", before)
  })

  it("says when the location is unknown", async () => {
    controller.route("GET", "/v1/health/detail", () => failure(503))
    await open("/")
    expect(screen.getByText("Location unknown")).toBeInTheDocument()
  })

  // Defense in depth: the controller enforces each role.
  it.each([
    ["viewer", ["Reports", "One address", "Outgoing attacks"], ["Detectors", "Customers", "Protected addresses", "Scrubbers", "Alerts", "System"]],
    ["operator", ["Reports", "Changes", "One address", "Outgoing attacks"], ["Detectors", "Customers", "Protected addresses", "Scrubbers", "Alerts", "System"]],
    ["admin", ["Reports", "Changes", "One address", "Outgoing attacks"], ["Detectors", "Customers", "Protected addresses", "Scrubbers", "Alerts", "Access", "System"]],
  ] as const)("shows a %s the expected pages", async (role, history, settings) => {
    const first = await open("/events", role)
    expect(names("History")).toEqual(history)
    first.unmount()
    await open("/scrubbers", role)
    expect(names("Settings")).toEqual(settings)
  })

  it("hides Access until the session settles", async () => {
    controller.route("GET", "/v1/health", () => deferred<Response>().promise)
    controller.route("GET", "/v1/auth/me", () => deferred<Response>().promise)
    renderApp(<TimeZoneProvider><WebSocketProvider><Shell>Page</Shell></WebSocketProvider></TimeZoneProvider>, { url: "/admin" })
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
    expect(screen.getByRole("link", { name: "System" })).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: "Access" })).not.toBeInTheDocument()
  })

  it("turns the pages of Settings into a select that asks before it drops unsaved changes", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false)

    function Draft() {
      useUnsavedChanges(true)

      return <h1>Draft</h1>
    }

    const { router } = await open("/correlation", "admin", <Draft />)
    const select = screen.getByRole("combobox", { name: "Settings" })
    expect(select).toHaveDisplayValue("Detectors")
    await choose(select, "Scrubbers")
    expect(confirm).toHaveBeenCalledOnce()
    expect(router.push).not.toHaveBeenCalled()
    confirm.mockReturnValue(true)
    await choose(select, "Scrubbers")
    expect(router.push).toHaveBeenCalledWith("/scrubbers")
  })
})

describe("what needs a person", () => {
  it("says the same number in the menu and in the title, when an address has two rules in trouble", async () => {
    const second = { ...missing("203.0.113.1"), mitigation_id: "second", vector: "syn_flood", dst_ports: [443] }
    mitigations = [missing("203.0.113.1"), second, missing("203.0.113.2")]
    await open("/mitigations", "admin", <MainPage />)
    expect(await menu().findByRole("link", { name: "Overview, 2 addresses need you" })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^2 addresses need you\.$/))
    expect(screen.getByText("3 rules are missing from the speaker.")).toBeInTheDocument()
  })

  it.each([
    [["203.0.113.1"], "Overview, 1 address needs you", "Overview1"],
    [["203.0.113.1", "203.0.113.2"], "Overview, 2 addresses need you", "Overview2"],
    [[], "Overview", "Overview"],
  ])("counts %j on another page", async (addresses, name, shown) => {
    mitigations = addresses.map(missing)
    await open("/events")
    const link = await menu().findByRole("link", { name })
    const visible = Array.from(link.querySelectorAll("span:not(:has(*)):not(.sr-only)"), (node) => node.textContent).join("")
    expect(visible).toBe(shown)
  })

  it("says at least in the menu and in the title when some attacks cannot be read", async () => {
    mitigations = [missing("203.0.113.1")]
    controller.route("GET", "/v1/signal-groups", () => failure(500))
    await open("/mitigations", "admin", <MainPage />)
    const link = await menu().findByRole("link", { name: "Overview, at least 1 address needs you" })
    expect(within(link).getByText("1+")).toBeVisible()
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(/^At least 1 address needs you\.$/))
  })

  it("counts nothing yet, in the menu and in the title, while the attacks are loading", async () => {
    mitigations = [missing("203.0.113.1")]
    controller.route("GET", "/v1/signal-groups", () => new Promise<Response>(() => {}))
    await open("/mitigations", "admin", <MainPage />)
    await screen.findAllByText("203.0.113.1", {}, { timeout: 4_000 })
    expect(menu().getByRole("link", { name: "Overview" })).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).not.toHaveTextContent(/needs? you/)
  })

  it("does not count on Overview itself, where the page says it", async () => {
    mitigations = [missing("203.0.113.1")]
    await open("/")
    expect(menu().getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page")
  })

  it("shows that a failed count is unknown, never nothing", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(503))
    await open("/events")
    const link = await menu().findByRole("link", { name: "Overview, count unknown" })
    expect(within(link).getByText("?")).toBeVisible()
  })

  it("does not announce an address again that was only out of sight while the speaker could not be read", async () => {
    vi.useFakeTimers()

    try {
      mitigations = [missing("203.0.113.1")]
      signIn(controller, "credentials", operatorResponse("viewer"))
      const app = renderApp(<TimeZoneProvider><WebSocketProvider><Shell>Page</Shell></WebSocketProvider></TimeZoneProvider>, { url: "/events" })
      const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
      await wait(5000)
      expect(menu().getByRole("link", { name: "Overview, 1 address needs you" })).toBeInTheDocument()
      controller.route("GET", "/v1/speaker/routes", () => failure(502))
      await act(async () => { await app.mutate()("speaker-routes").catch(() => {}) })
      await wait(1000)
      expect(menu().getByRole("link", { name: "Overview" })).toBeInTheDocument()
      controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec", routes: [] }))
      await act(async () => { await app.mutate()("speaker-routes") })
      await wait(20_000)
      expect(menu().getByRole("link", { name: "Overview, 1 address needs you" })).toBeInTheDocument()
      expect(screen.getByRole("status", { name: "News" })).toBeEmptyDOMElement()
    } finally {
      vi.useRealTimers()
    }
  })

  it("announces a new address while some attacks cannot be read, and not what was only unread", async () => {
    vi.useFakeTimers()

    try {
      const group = { group_id: "g", victim_ip: "198.51.100.40", vector: "udp_flood", created_at: at(-60), window_expires_at: at(900), derived_confidence: 0.8, source_count: 1, status: "open", corroboration_met: false, playbook_name: null, primary_dimensions: { pops: ["iad1"] } }
      controller.route("GET", "/v1/signal-groups", () => failure(500))
      mitigations = [missing("203.0.113.1")]
      signIn(controller, "credentials", operatorResponse("viewer"))
      const app = renderApp(<TimeZoneProvider><WebSocketProvider><Shell>Page</Shell></WebSocketProvider></TimeZoneProvider>, { url: "/events" })
      const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
      await wait(40_000)
      const news = screen.getByRole("status", { name: "News" })
      expect(menu().getByRole("link", { name: "Overview, at least 1 address needs you" })).toBeInTheDocument()
      expect(news).toBeEmptyDOMElement()
      mitigations = [missing("203.0.113.1"), missing("203.0.113.2")]
      await act(async () => { await app.mutate()("live-rules") })
      await wait(1)
      await act(async () => { await app.mutate()("speaker-routes") })
      await wait(1000)
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      const before = news.firstChild
      controller.route("GET", "/v1/signal-groups", () => json({ groups: [group], count: 1, next_cursor: null, has_more: false }))
      await act(async () => { await app.mutate()(() => true) })
      await wait(20_000)
      expect(menu().getByRole("link", { name: "Overview, 3 addresses need you" })).toBeInTheDocument()
      expect(news.firstChild).toBe(before)
    } finally {
      vi.useRealTimers()
    }
  })

  it("still announces an address that waits for its turn when the attacks can be read for the first time", async () => {
    vi.useFakeTimers()

    try {
      const group = { group_id: "g", victim_ip: "198.51.100.40", vector: "udp_flood", created_at: at(-60), window_expires_at: at(900), derived_confidence: 0.8, source_count: 1, status: "open", corroboration_met: false, playbook_name: null, primary_dimensions: { pops: ["iad1"] } }
      controller.route("GET", "/v1/signal-groups", () => failure(500))
      mitigations = [missing("203.0.113.1")]
      signIn(controller, "credentials", operatorResponse("viewer"))
      const app = renderApp(<TimeZoneProvider><WebSocketProvider><Shell>Page</Shell></WebSocketProvider></TimeZoneProvider>, { url: "/events" })
      const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

      const load = async (...addresses: string[]) => {
        mitigations = addresses.map((address) => missing(address))
        await act(async () => { await app.mutate()("live-rules") })
        await wait(1)
        await act(async () => { await app.mutate()("speaker-routes") })
        await wait(1000)
      }

      await wait(40_000)
      const news = screen.getByRole("status", { name: "News" })
      await load("203.0.113.1", "203.0.113.2")
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      await load("203.0.113.1", "203.0.113.2", "203.0.113.3")
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      controller.route("GET", "/v1/signal-groups", () => json({ groups: [group], count: 1, next_cursor: null, has_more: false }))
      await act(async () => { await app.mutate()(() => true) })
      await wait(1000)
      expect(menu().getByRole("link", { name: "Overview, 4 addresses need you" })).toBeInTheDocument()
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      await wait(10_000)
      expect(news).toHaveTextContent("New: 203.0.113.3 needs you.")
      const before = news.firstChild
      await wait(20_000)
      expect(news.firstChild).toBe(before)
    } finally {
      vi.useRealTimers()
    }
  })

  it("announces a new address once, at most every 10 seconds, and not what was there at the start", async () => {
    vi.useFakeTimers()

    try {
      mitigations = [missing("203.0.113.1")]
      signIn(controller, "credentials", operatorResponse("viewer"))
      const app = renderApp(<TimeZoneProvider><WebSocketProvider><Shell>Page</Shell></WebSocketProvider></TimeZoneProvider>, { url: "/" })
      const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

      const load = async (...addresses: string[]) => {
        mitigations = addresses.map((address) => missing(address))
        await act(async () => { await app.mutate()("live-rules") })
        // Only a speaker read that starts after the rule was seen says something about it.
        await wait(1)
        await act(async () => { await app.mutate()("speaker-routes") })
        await wait(1000)
      }

      // With a clock that stands still, the second speaker read is the first that counts.
      await wait(40_000)
      const news = screen.getByRole("status", { name: "News" })
      expect(news).toBeEmptyDOMElement()
      await load("203.0.113.1", "203.0.113.2")
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      await load("203.0.113.1", "203.0.113.2", "203.0.113.3")
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      await load("203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4")
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      await wait(10_000)
      expect(news).toHaveTextContent("New: 2 addresses need you.")
      await load("203.0.113.1")
      await load("203.0.113.1", "203.0.113.2")
      await wait(10_000)
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      // The same text again is a change again, or a screen reader says nothing.
      const before = news.firstChild
      await load("203.0.113.1")
      await load("203.0.113.1", "203.0.113.2")
      await wait(10_000)
      expect(news).toHaveTextContent("New: 203.0.113.2 needs you.")
      expect(news.firstChild).not.toBe(before)
    } finally {
      vi.useRealTimers()
    }
  })
})

describe("Add rule in the bar", () => {
  it.each([["/", "operator", true], ["/", "viewer", false], ["/events", "admin", true], ["/admin", "viewer", false]] as const)("on %s for a %s: %s", async (url, role, shown) => {
    await open(url, role)
    const button = screen.queryByRole("button", { name: "Add rule" })

    if (!shown) {
      expect(button).not.toBeInTheDocument()

      return
    }

    fireEvent.click(button!)
    expect(await screen.findByRole("dialog", { name: "Add rule" })).toBeInTheDocument()
  })
})

describe("the size of the menu", () => {
  it("keeps every name for a screen reader when only icons are left, and remembers it", async () => {
    const first = await open("/events")
    const labels = names("Main")
    const toggle = screen.getByRole("button", { name: "Menu labels" })
    // Without a choice a window of this width, 1024, shows them.
    expect(toggle).toHaveAttribute("aria-pressed", "true")
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute("aria-pressed", "false")
    expect(names("Main")).toEqual(labels)
    first.unmount()
    await open("/events")
    expect(screen.getByRole("button", { name: "Menu labels" })).toHaveAttribute("aria-pressed", "false")
  })

  it("opens as a drawer on a phone, and closes when a page is chosen", async () => {
    await open("/events")
    fireEvent.click(screen.getByRole("button", { name: "Open the menu" }))
    const drawer = await screen.findByRole("dialog", { name: "Menu" })
    fireEvent.click(within(drawer).getByRole("link", { name: "Playbooks" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })

  it("changes width without a transition, so labels are never shown clipped", async () => {
    await open("/events")
    const sidebar = screen.getByRole("complementary", { name: "Menu" })
    expect(sidebar.className).toContain("transition-[border-color]")
    expect(sidebar.className).not.toContain("transition-[width")
  })
})

describe("Overview or Live", () => {
  const current = () => within(screen.getByRole("navigation", { name: "View" })).getByRole("link", { current: "page" })

  it("opens what the address names, and remembers it for an address that names nothing", async () => {
    const plain = await open("/")
    expect(current()).toHaveTextContent("Overview")
    expect(screen.getByRole("link", { name: "Live" })).toHaveAttribute("href", "/?view=live")
    plain.unmount()
    const live = await open("/?view=live")
    expect(current()).toHaveTextContent("Live")
    live.unmount()
    const again = await open("/")
    expect(current()).toHaveTextContent("Live")
    again.unmount()
    // The address wins over what was remembered.
    await open("/?view=overview")
    expect(current()).toHaveTextContent("Overview")
  })

  it("is only on that page", async () => {
    await open("/events")
    expect(screen.queryByRole("navigation", { name: "View" })).not.toBeInTheDocument()
  })
})

describe("Add rule from any page", () => {
  it("loads what the form needs only once somebody opens it", async () => {
    await open("/events", "operator")
    expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(0)
    fireEvent.keyDown(window, { key: "n" })
    expect(await screen.findByRole("dialog", { name: "Add rule" })).toBeInTheDocument()
    await waitFor(() => expect(controller.calls("GET", "/v1/config/settings").length).toBeGreaterThan(0))
  })

  it("leaves n alone for a viewer", async () => {
    await open("/events", "viewer")
    expect(fireEvent.keyDown(window, { key: "n" })).toBe(true)
    await settle()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
  })
})

describe("single-key shortcuts", () => {
  it("remembers when they are turned off, then ignores single keys and hides their hints", async () => {
    const first = await open("/events")
    const prefs = await openPreferences()
    const toggle = within(prefs).getByRole("checkbox", { name: "Single-key shortcuts" })
    expect(toggle).toBeChecked()
    fireEvent.click(toggle)
    expect(toggle).not.toBeChecked()
    expect(localStorage.getItem(SINGLE_KEY_SHORTCUTS_KEY)).toBe("off")
    fireEvent.keyDown(prefs, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Preferences" })).not.toBeInTheDocument())

    const search = screen.getAllByRole("button", { name: "Search" }).find((button) => button.hasAttribute("aria-keyshortcuts"))!
    expect(search).toHaveAttribute("aria-keyshortcuts", "Meta+K Control+K")
    expect(search).not.toHaveTextContent("/")

    expect(fireEvent.keyDown(window, { key: "n" })).toBe(true)
    expect(fireEvent.keyDown(window, { key: "/" })).toBe(true)
    expect(fireEvent.keyDown(window, { key: "?" })).toBe(true)
    fireEvent.keyDown(window, { key: "g" })
    fireEvent.keyDown(window, { key: "m" })
    await settle()
    expect(first.router.push).not.toHaveBeenCalled()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()

    fireEvent.keyDown(window, { key: "k", ctrlKey: true })
    let dialog = await screen.findByRole("dialog", { name: "Search" })
    await within(dialog).findByRole("option", { name: /Rules/ })
    expect(within(dialog).queryByText("g m")).not.toBeInTheDocument()
    expect(within(dialog).queryByText("n")).not.toBeInTheDocument()
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())

    fireEvent.keyDown(window, { key: "k", metaKey: true })
    dialog = await screen.findByRole("dialog", { name: "Search" })
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())

    fireEvent.click(screen.getByRole("button", { name: "Operator menu for alice" }))
    fireEvent.click(await screen.findByRole("menuitem", { name: "Keyboard shortcuts" }))
    dialog = await screen.findByRole("dialog", { name: "Keyboard shortcuts" })
    expect(within(dialog).getByText(/Single-key shortcuts are off/)).toBeInTheDocument()
    expect(within(dialog).getByText("Enter")).toBeInTheDocument()
    expect(within(dialog).getByText("Esc")).toBeInTheDocument()
    expect(within(dialog).getByText("⌘K")).toBeInTheDocument()
    expect(within(dialog).queryByText("Scrubbers")).not.toBeInTheDocument()
    expect(within(dialog).queryByText("Add rule")).not.toBeInTheDocument()
    expect(within(dialog).queryByText("Withdraw the rule")).not.toBeInTheDocument()

    first.unmount()
    await open("/events")
    expect(within(await openPreferences()).getByRole("checkbox", { name: "Single-key shortcuts" })).not.toBeChecked()
  })
})

describe("shortcuts", () => {
  it.each([["o", "/"], ["m", "/mitigations"], ["e", "/events"], ["r", "/correlation"], ["a", "/audit-log"], ["i", "/inventory"], ["h", "/ip-history"], ["c", "/config"], ["s", "/scrubbers"], ["y", "/admin"]])("g %s opens %s", async (key, href) => {
    const { router } = await open("/events")
    fireEvent.keyDown(window, { key: "g" })
    fireEvent.keyDown(window, { key })
    expect(router.push).toHaveBeenCalledWith(href)
  })

  it.each([[{ key: "/" }, "Search"], [{ key: "k", ctrlKey: true }, "Search"], [{ key: "k", metaKey: true }, "Search"], [{ key: "?" }, "Keyboard shortcuts"]])("%j opens %s and gives the focus back", async (key, name) => {
    await open("/events")
    const opener = screen.getByRole("link", { name: "Reports" })
    act(() => opener.focus())
    fireEvent.keyDown(opener, key)
    const dialog = await screen.findByRole("dialog", { name })
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await waitFor(() => expect(opener).toHaveFocus())
  })

  it.each([
    ["dialog", <Dialog key="d" open><DialogContent><DialogTitle>Open</DialogTitle></DialogContent></Dialog>],
    ["alertdialog", <AlertDialog key="a" open><AlertDialogContent><AlertDialogTitle>Open</AlertDialogTitle></AlertDialogContent></AlertDialog>],
  ] as const)("do nothing under an open %s", async (role, layer) => {
    const { router } = await open("/events", "admin", layer)

    for (const key of [{ key: "n" }, { key: "/" }, { key: "?" }, { key: "k", ctrlKey: true }, { key: "g" }, { key: "m" }]) fireEvent.keyDown(window, key)
    await settle()
    expect(router.push).not.toHaveBeenCalled()
    expect(screen.getAllByRole(role)).toHaveLength(1)
    expect(screen.queryByRole(role === "dialog" ? "alertdialog" : "dialog")).not.toBeInTheDocument()
  })

  it.each([["viewer", false], ["operator", true]] as const)("lists the ones that a %s can use", async (role, writes) => {
    await open("/events", role)
    fireEvent.keyDown(window, { key: "?" })
    const dialog = within(await screen.findByRole("dialog", { name: "Keyboard shortcuts" }))
    expect(dialog.getByText("Scrubbers")).toBeInTheDocument()
    expect(dialog.queryByText("Add rule") !== null).toBe(writes)
    expect(dialog.queryByText("Changes") !== null).toBe(writes)
  })
})
