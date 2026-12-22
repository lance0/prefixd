import { choose } from "./support/native-select"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { Shell } from "@/components/dashboard/shell"
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { AlertDialog, AlertDialogContent, AlertDialogTitle } from "@/components/ui/alert-dialog"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { WebSocketProvider } from "@/components/websocket-provider"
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
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1, sources: {} }, revision: "1" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], total_playbooks: 0, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: at(0) }))
})

async function open(url: string, role: OperatorRole = "admin", page = <h1 tabIndex={-1}>Page</h1>) {
  signIn(controller, "credentials", operatorResponse(role))
  const app = renderApp(<TimeZoneProvider><WebSocketProvider><Shell>{page}</Shell></WebSocketProvider></TimeZoneProvider>, { url })
  await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
  await settle()

  return app
}

const menu = () => within(screen.getByRole("navigation", { name: "Main" }))
const names = (navigation: string) => within(screen.getByRole("navigation", { name: navigation })).getAllByRole("link").map((link) => link.textContent)

describe("menu", () => {
  it("has a way past itself, a name, a place and the page", async () => {
    await open("/events")
    expect(screen.getAllByRole("link")[0]).toHaveAttribute("href", "#main-content")
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content")
    expect(within(screen.getByRole("main")).getByRole("heading", { level: 1 })).toHaveTextContent("Page")
    expect(await screen.findByText("iad1")).toBeInTheDocument()
    expect(menu().getAllByRole("link").map((link) => link.getAttribute("href"))).toEqual(["/", "/mitigations", "/config"])
    expect(menu().getByRole("link", { name: "History" })).toHaveAttribute("aria-current")
    expect(menu().getByRole("link", { name: "Settings" })).not.toHaveAttribute("aria-current")
    expect(within(screen.getByRole("navigation", { name: "History" })).getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page")
  })

  it("says when the location is unknown", async () => {
    controller.route("GET", "/v1/health/detail", () => failure(503))
    await open("/")
    expect(screen.getByText("Location unknown")).toBeInTheDocument()
  })

  // Defense in depth: the controller enforces each role.
  it.each([
    ["viewer", ["Rules", "Reports", "Groups"], ["Playbooks", "Detectors", "Customers", "Protected addresses", "Scrubbers", "Alerts", "System"]],
    ["operator", ["Rules", "Reports", "Groups", "Changes"], ["Playbooks", "Detectors", "Customers", "Protected addresses", "Scrubbers", "Alerts", "System"]],
    ["admin", ["Rules", "Reports", "Groups", "Changes"], ["Playbooks", "Detectors", "Customers", "Protected addresses", "Scrubbers", "Alerts", "Access", "System"]],
  ] as const)("shows a %s the expected pages", async (role, history, settings) => {
    const first = await open("/events", role)
    expect(names("History")).toEqual(history)
    first.unmount()
    controller.requests.length = 0
    await open("/scrubbers", role)
    expect(names("Settings")).toEqual(settings)
  })

  it("hides Access until the session settles", async () => {
    controller.route("GET", "/v1/health", () => deferred<Response>().promise)
    controller.route("GET", "/v1/auth/me", () => deferred<Response>().promise)
    renderApp(<TimeZoneProvider><WebSocketProvider><Shell>Page</Shell></WebSocketProvider></TimeZoneProvider>, { url: "/config" })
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

    const { router } = await open("/config", "admin", <Draft />)
    const select = screen.getByRole("combobox", { name: "Settings" })
    expect(select).toHaveDisplayValue("Playbooks")
    await choose(select, "Scrubbers")
    expect(confirm).toHaveBeenCalledOnce()
    expect(router.push).not.toHaveBeenCalled()
    confirm.mockReturnValue(true)
    await choose(select, "Scrubbers")
    expect(router.push).toHaveBeenCalledWith("/scrubbers")
  })
})

describe("what needs a person", () => {
  it.each([
    [["203.0.113.1"], "Now, 1 needs you", "Now1"],
    [["203.0.113.1", "203.0.113.2"], "Now, 2 need you", "Now2"],
    [[], "Now", "Now"],
  ])("counts %j on another page", async (addresses, name, shown) => {
    mitigations = addresses.map(missing)
    await open("/events")
    const link = await menu().findByRole("link", { name })
    const visible = Array.from(link.childNodes, (node) => (node instanceof Element ? node.querySelector("[aria-hidden]")?.textContent : node.textContent)).join("")
    expect(visible).toBe(shown)
  })

  it("does not count on Now itself, where the page says it", async () => {
    mitigations = [missing("203.0.113.1")]
    await open("/")
    expect(menu().getByRole("link", { name: "Now" })).toHaveAttribute("aria-current", "page")
  })

  it("shows that a failed count is unknown, never nothing", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(503))
    await open("/events")
    const link = await menu().findByRole("link", { name: "Now, count unknown" })
    expect(within(link).getByText("?")).toBeVisible()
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
    } finally {
      vi.useRealTimers()
    }
  })
})

describe("Add rule on the phone's bar", () => {
  it.each([["/", "operator", true], ["/", "viewer", false], ["/events", "admin", false]] as const)("on %s for a %s: %s", async (url, role, shown) => {
    await open(url, role)
    const button = menu().queryByRole("button", { name: "Add rule", hidden: true })

    if (!shown) {
      expect(button).not.toBeInTheDocument()

      return
    }

    fireEvent.click(button!)
    expect(await screen.findByRole("dialog", { name: "Mitigate now" })).toBeInTheDocument()
  })
})

describe("Add rule from any page", () => {
  it("loads what the form needs only once somebody opens it", async () => {
    await open("/events", "operator")
    expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(0)
    fireEvent.keyDown(window, { key: "n" })
    expect(await screen.findByRole("dialog", { name: "Mitigate now" })).toBeInTheDocument()
    await waitFor(() => expect(controller.calls("GET", "/v1/config/settings").length).toBeGreaterThan(0))
  })

  it("leaves n alone for a viewer", async () => {
    await open("/events", "viewer")
    expect(fireEvent.keyDown(window, { key: "n" })).toBe(true)
    await settle()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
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
