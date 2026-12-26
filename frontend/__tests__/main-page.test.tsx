import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { NowProvider } from "@/components/dashboard/now-provider"
import { MainPage } from "@/components/dashboard/overview/main-page"
import { WebSocketProvider } from "@/components/websocket-provider"
import { SINGLE_KEY_SHORTCUTS_KEY } from "@/hooks/use-keyboard-shortcuts"
import type { Event, LocalFlowSpecRule, Mitigation, SignalGroup } from "@/lib/api"
import type { Operator } from "@/lib/auth"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString()

function rule(id: string, victim_ip: string, overrides: Partial<Mitigation> = {}): Mitigation {
  return {
    mitigation_id: id, scope_hash: id, status: "active", customer_id: "acme", service_id: null, pop: "iad1", victim_ip, vector: "udp_flood",
    action_type: "discard", rate_bps: null, dst_prefix: `${victim_ip}/32`, protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600),
    expires_at: at(900), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: id, last_event_id: id, reason: "", acknowledged_at: null,
    acknowledged_by: null, origin_mode: "enforced", ...overrides,
  }
}

const route = (victim_ip: string): LocalFlowSpecRule => ({ nlri: { dst_prefix: `${victim_ip}/32`, src_prefix: null, protocol: 17, dst_ports: [53] }, actions: [{ action_type: "discard" }] })

const group = (victim_ip: string): SignalGroup => ({
  group_id: `group-${victim_ip}`, victim_ip, vector: "udp_flood", created_at: at(-60), window_expires_at: at(240), derived_confidence: 0.8,
  source_count: 1, status: "open", corroboration_met: false, playbook_name: "udp_flood_large", primary_dimensions: { pops: ["iad1"] },
})

const report = (victim_ip: string, overrides: Partial<Event> = {}): Event => ({
  event_id: `event-${victim_ip}`, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at(-9), ingested_at: at(-9), victim_ip, vector: "udp_flood",
  action: "ban", protocol: 17, bps: 5e9, pps: 1, top_dst_ports_json: "[]", confidence: 0.8, outcome: "mitigated", ...overrides,
})

let live: Mitigation[]
let ended: Mitigation[]
let events: Event[]
let groups: SignalGroup[]
let held: string[]
let isWide: boolean

const list = <T,>(name: string, rows: T[], more = false) => json({ [name]: rows, count: rows.length, next_cursor: null, has_more: more })

beforeEach(() => {
  live = [rule("one", "203.0.113.1"), rule("two", "203.0.113.2")]
  ended = []
  events = [report("203.0.113.1"), report("203.0.113.2")]
  groups = []
  held = ["203.0.113.1", "203.0.113.2"]
  isWide = true
  localStorage.clear()
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal("matchMedia", (media: string) => ({ media, matches: media.includes("min-width: 1280") && isWide, addEventListener() {}, removeEventListener() {} }))
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials" }))
  controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec", routes: held.map(route) }))
  controller.route("GET", "/v1/mitigations", ({ query }) => list("mitigations", query.get("status")?.includes("active") ? live : query.get("status") ? ended : [...live, ...ended]))
  controller.route("GET", "/v1/signal-groups", () => list("groups", groups))
  controller.route("GET", "/v1/events", () => list("events", events))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1, sources: {} }, revision: "1" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [{ name: "udp_flood_large", match: { vector: "udp_flood" }, steps: [] }], total_playbooks: 1, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { mode: "enforced", pop: "iad1", timers: { min_ttl_seconds: 30, max_ttl_seconds: 1800 } }, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/audit", () => list("entries", []))

  for (const id of ["one", "two"]) controller.route("GET", `/v1/mitigations/${id}`, () => json(live.find(({ mitigation_id }) => mitigation_id === id)))
})

type View = "overview" | "live"

async function open(view: View = "overview", role: Operator["role"] = "operator") {
  signIn(controller, "credentials", operatorResponse(role))
  const app = renderApp(<WebSocketProvider><NowProvider><main id="main-content" tabIndex={-1}><MainPage /></main></NowProvider></WebSocketProvider>, { url: `/?view=${view}` })
  await screen.findByRole("heading", { level: 1 })
  await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).not.toHaveTextContent(/loading|checking/i))

  return app
}

const views: View[] = ["overview", "live"]
const press = (key: string) => fireEvent.keyDown(document.activeElement ?? document.body, { key })
const item = async (name: string) => (await screen.findAllByRole("button", { name }))[0]
const details = () => screen.findByRole("complementary", { name: "Details" })

describe.each(views)("the %s", (view) => {
  it("shows a rule in trouble, a rule that is not removed and an attack without a rule above everything else", async () => {
    held = ["203.0.113.2"]
    live = [rule("one", "203.0.113.1"), rule("two", "203.0.113.2", { withdrawal_pending: { requested_at: at(-600), operation_id: "op", actor: "alice", reason: "done" } })]
    groups = [group("198.51.100.40")]
    events.push(report("198.51.100.40", { outcome: "awaiting_corroboration" }))
    await open(view)

    const needs = await screen.findByRole("region", { name: "Needs you" })
    await waitFor(() => expect(within(needs).getAllByRole("listitem")).toHaveLength(3))
    expect(needs).toHaveTextContent(/203\.0\.113\.1.*Missing from the speaker/)
    expect(needs).toHaveTextContent(/203\.0\.113\.2.*Still in the speaker/)
    expect(needs).toHaveTextContent(/198\.51\.100\.40.*No rule yet\. Waiting for a second detector/)
    // The first item of the page, right after its title.
    expect(document.querySelector("[data-item]")).toBe(within(needs).getAllByRole("button")[0])
  })

  it("shows the location that still has no rule for a waiting attack", async () => {
    live = [rule("one", "203.0.113.1"), rule("two", "203.0.113.2"), rule("at-iad", "198.51.100.40", { pop: "iad1" })]
    held = [...held, "198.51.100.40"]
    groups = [{ ...group("198.51.100.40"), primary_dimensions: { pops: ["iad1", "ams1"] } }]
    events.push(
      report("198.51.100.40", { event_id: "event-ams", pop: "ams1", outcome: "awaiting_corroboration" }),
      report("198.51.100.40", { event_id: "event-iad", outcome: "mitigated", ingested_at: at(-1) }),
    )
    await open(view)

    const needs = await screen.findByRole("region", { name: "Needs you" })
    await waitFor(() => expect(needs).toHaveTextContent(/198\.51\.100\.40.*No rule yet\. Waiting for a second detector at ams1\./))
  })

  it("waits for the speaker before it draws a rule, but not for long", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      controller.route("GET", "/v1/speaker/routes", () => new Promise<Response>(() => {}))
      await open(view)
      await act(() => vi.advanceTimersByTimeAsync(500))
      expect(screen.queryAllByRole("button", { name: "203.0.113.1" })).toHaveLength(0)
      await act(() => vi.advanceTimersByTimeAsync(1500))
      expect((await screen.findAllByRole("button", { name: "203.0.113.1" })).length).toBeGreaterThan(0)
    } finally {
      vi.useRealTimers()
    }
  })

  it("says that attacks may be missing when the groups cannot be read", async () => {
    controller.route("GET", "/v1/signal-groups", () => failure(500))
    await open(view)
    expect(await screen.findByText("Attacks without a rule could not all be read.")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Attacks reported on at least 2 addresses.")
    // The menu has a "?" then.
    expect(screen.getByText("Whether an address needs you is unknown.")).toBeInTheDocument()
  })

  it("has no list of needs when nothing waits", async () => {
    await open(view)
    await item("203.0.113.1")
    expect(screen.queryByText("Whether an address needs you is unknown.")).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Attacks reported on 2 addresses."))
    expect(screen.queryByRole("region", { name: "Needs you" })).not.toBeInTheDocument()
  })

  it("stays on the last rule with J while the reports of that rule are listed", async () => {
    await open(view)
    await item("203.0.113.2")
    press("j")
    press("j")
    const panel = await details()
    fireEvent.click(within(panel).getByRole("button", { name: "Decision, history and full record" }))
    fireEvent.click(await within(panel).findByRole("button", { name: "Reports that kept this rule" }))
    const reports = within(panel).getByRole("region", { name: "Reports that kept this rule" })
    expect(await within(reports).findAllByRole("listitem")).toHaveLength(2)
    press("j")
    expect(within(await details()).getByRole("heading", { level: 2, name: "203.0.113.2" })).toBeInTheDocument()
    expect(within(reports).getAllByRole("listitem")).toHaveLength(2)
  })

  it("moves with J and K, opens the page with Enter and gives the focus back on Escape", async () => {
    const { router } = await open(view)
    await item("203.0.113.1")
    press("j")
    expect(within(await details()).getByRole("heading", { level: 2, name: "203.0.113.1" })).toBeInTheDocument()
    press("j")
    expect(within(await details()).getByRole("heading", { level: 2, name: "203.0.113.2" })).toBeInTheDocument()
    expect(document.activeElement).toBe(await item("203.0.113.2"))
    press("k")
    press("Enter")
    expect(router.push).toHaveBeenCalledWith("/mitigations/one")

    act(() => within(screen.getByRole("complementary", { name: "Details" })).getByRole("button", { name: "Close details" }).focus())
    press("Escape")
    expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument()
    expect(document.activeElement).toBe(await item("203.0.113.1"))
  })

  it("leaves panel single keys off when the preference is off, while Tab, Enter and Escape still work", async () => {
    localStorage.setItem(SINGLE_KEY_SHORTCUTS_KEY, "off")
    const { router } = await open(view)
    await item("203.0.113.1")
    press("j")
    press("k")
    expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument()
    fireEvent.click(await item("203.0.113.1"))
    const panel = await details()
    expect(within(panel).queryByText("W")).not.toBeInTheDocument()
    press("j")
    expect(within(panel).getByRole("heading", { level: 2, name: "203.0.113.1" })).toBeInTheDocument()
    press("k")
    expect(within(panel).getByRole("heading", { level: 2, name: "203.0.113.1" })).toBeInTheDocument()
    press("w")
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
    expect(fireEvent.keyDown(document.body, { key: "Tab" })).toBe(true)
    fireEvent.keyDown(document.body, { key: "Enter" })
    expect(router.push).toHaveBeenCalledWith("/mitigations/one")
    press("Escape")
    expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument()
  })

  it("does not take keys that are typed into a field or a dialog", async () => {
    await open(view)
    await item("203.0.113.1")
    const field = document.createElement("input")
    document.body.append(field)
    field.focus()
    press("j")
    field.remove()
    const dialog = document.createElement("div")
    document.body.append(dialog)
    dialog.setAttribute("role", "dialog")
    dialog.setAttribute("data-open", "")
    press("j")
    dialog.remove()
    expect(screen.queryByRole("complementary")).not.toBeInTheDocument()
  })

  it("asks before W withdraws, sends the reason, and returns the focus on Keep rule", async () => {
    controller.route("POST", "/v1/mitigations/one/withdraw", () => json({ ...live[0], status: "withdrawn", withdrawn_at: at(0) }))
    await open(view)
    await item("203.0.113.1")
    press("j")
    press("w")
    const dialog = await screen.findByRole("alertdialog", { name: "Withdraw the rule for 203.0.113.1?" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep rule" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(async () => expect(document.activeElement).toBe(await item("203.0.113.1")))
    expect(controller.calls("POST", "/v1/mitigations/one/withdraw")).toHaveLength(0)

    press("w")
    const again = await screen.findByRole("alertdialog")
    fireEvent.change(within(again).getByLabelText("Withdrawal reason"), { target: { value: "over" } })
    fireEvent.click(within(again).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/mitigations/one/withdraw").map(({ body }) => body)).toEqual(['{"reason":"over"}']))
  })

  it("lets a viewer read everything and change nothing", async () => {
    groups = [group("198.51.100.40")]
    events.push(report("198.51.100.40", { outcome: "awaiting_corroboration" }))
    await open(view, "viewer")
    fireEvent.click(await item("203.0.113.1"))
    const panel = await details()
    expect(within(panel).getByRole("button", { name: "Report" })).toBeInTheDocument()
    press("w")
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Withdraw|Extend|Add rule/ })).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/audit")).toHaveLength(0)
  })

  it.each(["operator", "admin"] as const)("gives an %s the actions in the panel", async (role) => {
    await open(view, role)
    fireEvent.click(await item("203.0.113.1"))
    const panel = await details()
    expect(within(panel).getByRole("button", { name: /^Withdraw/ })).toBeInTheDocument()
    expect(await within(panel).findByRole("button", { name: "Extend lifetime" })).toBeInTheDocument()
    fireEvent.click(within(panel).getByRole("button", { name: "Decision, history and full record" }))
    expect(await within(panel).findByRole("region", { name: "Why it was added" })).toBeInTheDocument()
  })

  it.each(["beside the page", "over the page"])("keeps the focus in details %s after a withdrawal", async (where) => {
    isWide = where === "beside the page"
    controller.route("POST", "/v1/mitigations/one/withdraw", () => {
      live = live.map((row) => (row.mitigation_id === "one" ? { ...row, status: "withdrawn", withdrawn_at: at(0) } : row))

      return json(live[0])
    })
    await open(view)
    fireEvent.click(await item("203.0.113.1"))
    const panel = isWide ? await details() : await screen.findByRole("dialog", { name: "203.0.113.1" })
    fireEvent.click(within(panel).getByRole("button", { name: /^Withdraw/ }))
    const dialog = await screen.findByRole("alertdialog")
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "over" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(screen.getByRole("button", { name: "Close details" })).toHaveFocus())
  })

  it("opens the details over the page on a narrow screen, where J still moves", async () => {
    isWide = false
    await open(view)
    fireEvent.click(await item("203.0.113.1"))
    const sheet = await screen.findByRole("dialog", { name: "203.0.113.1" })
    fireEvent.keyDown(sheet, { key: "j" })
    expect(await screen.findByRole("dialog", { name: "203.0.113.2" })).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Close details" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await waitFor(() => expect(document.activeElement).toBe(document.querySelector('[data-item="two"]')))
  })

  it("lists an attack whose rule could not be added, and opens its history with Enter", async () => {
    events.push(report("198.51.100.50", { outcome: "failed" }))
    const { router } = await open(view)
    const needs = await screen.findByRole("region", { name: "Needs you" })
    expect(needs).toHaveTextContent(/198\.51\.100\.50.*No rule\. The rule could not be added\./)
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 address needs you.")
    expect(screen.getByText("1 attack has no rule.")).toBeInTheDocument()
    press("j")
    expect(within(await details()).getByRole("link", { name: "Open the full page" })).toHaveAttribute("href", "/ip-history?ip=198.51.100.50")
    press("Enter")
    expect(router.push).toHaveBeenCalledWith("/ip-history?ip=198.51.100.50")
  })

  it("does not call the export of a held rule clean without a current read", async () => {
    await open(view)
    await item("203.0.113.1")
    press("j")
    const panel = await details()
    expect(panel).toHaveTextContent("The speaker holds this rule")
    expect(panel).toHaveTextContent("Export state could not be read.")
    expect(panel).not.toHaveTextContent("No export problem")
  })

  it.each([
    ["could not be read", () => failure(500), "The ended rules could not be loaded, so some can be missing."],
    ["have more pages", () => list("mitigations", [], true), "Only the 100 newest of the ended rules were checked."],
  ])("says so when the ended rules %s", async (_, answer, note) => {
    controller.route("GET", "/v1/mitigations", ({ query }) => (query.get("status")?.includes("active") ? list("mitigations", live) : answer()))
    await open(view)
    await item("203.0.113.1")

    if (view === "overview") {
      expect(screen.queryByText("None ended this hour")).not.toBeInTheDocument()
      const tab = screen.getByRole("tab", { name: /Ended this hour/ })
      expect(tab).not.toHaveTextContent(/hour 0$/)
      fireEvent.click(tab)
      await waitFor(() => expect(screen.queryByText("No active rules")).not.toBeInTheDocument())
      expect(screen.queryByText("No rule ended in the last hour")).not.toBeInTheDocument()
    } else {
      expect(await screen.findByText(note)).toBeInTheDocument()
    }
  })

  it("says that the ended rules are not known when they take too long to be read again", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await item("203.0.113.1")
      controller.route("GET", "/v1/mitigations", ({ query }) => (query.get("status")?.includes("active") ? list("mitigations", live) : deferred<Response>().promise))
      await act(() => vi.advanceTimersByTimeAsync(25_000))
      expect(screen.getByText(view === "overview" ? "Ended rules are unknown" : "The ended rules could not be loaded, so some can be missing.")).toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it("says when a part of the rates is missing", async () => {
    // The chart ends at the last full 10 seconds, so a report must be older than that to be on it.
    events = [report("203.0.113.1", { bps: null, ingested_at: at(-20) }), report("203.0.113.1", { event_id: "older", ingested_at: at(-600) })]
    await open(view)
    expect(await screen.findByText(/1 attack was reported without a rate for a time, so the chart is too low there\./)).toBeInTheDocument()
  })

  it("says that the chart is shorter when the older reports are not loaded", async () => {
    controller.route("GET", "/v1/events", () => list("events", [report("203.0.113.1"), report("203.0.113.1", { event_id: "older", ingested_at: at(-1200) })], true))
    await open(view)
    expect(await screen.findByText(/Older reports are not loaded, so this begins at \d\d:\d\d\./)).toBeInTheDocument()
  })

  it("does not call traffic without a rate zero", async () => {
    events = [report("203.0.113.1", { bps: null })]
    await open(view)
    expect(await screen.findByText(/1 attack is not drawn: the detectors sent no rate\./)).toBeInTheDocument()
    expect(screen.getByText("Reported traffic", { selector: "dt" }).nextElementSibling).toHaveTextContent("Unknown")
  })

  it("does not show numbers that could not be read", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(500))
    controller.route("GET", "/v1/events", () => failure(500))
    await open(view)
    expect(await screen.findByText("The reports could not be loaded")).toBeInTheDocument()
    expect(screen.getByText("Active rules", { selector: "dt" }).nextElementSibling).toHaveTextContent("Unknown")
    expect(screen.queryByText("No active rules")).not.toBeInTheDocument()
  })

  it("does not say that a rule has no reports when they could not be read", async () => {
    controller.route("GET", "/v1/events", () => failure(500))
    await open(view)
    fireEvent.click(await item("203.0.113.1"))
    expect(await details()).toHaveTextContent("The reports could not be loaded.")
    expect(screen.queryByText("No reports")).not.toBeInTheDocument()
  })

  it("does not call an attack one without a rule while the rules cannot be read", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(500))
    events.push(report("198.51.100.50", { outcome: "failed" }))
    await open(view)
    expect(await screen.findByText("Attacks without a rule could not all be read.")).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(/No rule\b|Its rule has ended/)

    if (view === "overview") {
      expect(screen.getByRole("tab", { name: /^Active/ })).toHaveTextContent(/^Active\s*$/)
    } else {
      expect(screen.getAllByText("Whether it has a rule is not known").length).toBeGreaterThan(0)
      fireEvent.click(await item("198.51.100.50"))
      expect(await details()).toHaveTextContent("Whether it has a rule is not known.")
    }
  })

  it("does not call old reports current, on the page or in the details", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      const { mutate } = await open(view)
      fireEvent.click(await item("203.0.113.1"))
      expect(await details()).not.toHaveTextContent("No new reports since")
      controller.route("GET", "/v1/events", () => failure(500))
      await act(() => vi.advanceTimersByTimeAsync(5_000))
      await act(() => vi.advanceTimersByTimeAsync(20_000))
      await act(async () => { await mutate()("live-rules") })
      await waitFor(() => expect(screen.getByRole("complementary", { name: "Details" })).toHaveTextContent(/No new reports since \d\d:\d\d\./))
      await waitFor(() => expect(screen.getByText(/^Reported traffic/, { selector: "dt" }).parentElement).toHaveTextContent(/out of date/i))
    } finally {
      vi.useRealTimers()
    }
  })

  it("has the same attacks below the title and in the number, also a waiting one whose detectors are silent and an outgoing one", async () => {
    events.push(report("203.0.113.3", { outcome: "safelisted" }), report("203.0.113.30", { outcome: "outgoing_only" }), report("203.0.113.1", { event_id: "syn", vector: "syn_flood", outcome: "safelisted" }))
    groups = [group("203.0.113.7")]
    await open(view)
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 address needs you."))
    expect(screen.getByText("3 attacks have no rule, and 1 of them waits for you.")).toBeInTheDocument()
    expect(screen.getByText("Attacks", { selector: "dt" }).nextElementSibling).toHaveTextContent(view === "overview" ? /^52 with a rule, 3 without$/ : /^5$/)
  })

  it("counts at least the attacks that are loaded when the reports do not reach back far enough", async () => {
    controller.route("GET", "/v1/events", ({ query }) => list("events", [report("203.0.113.1"), report("203.0.113.2", { ingested_at: at(-400) })], !query.has("outcome")))
    await open(view)
    await item("203.0.113.1")
    await waitFor(() => expect(screen.getByText("Attacks", { selector: "dt" }).nextElementSibling).toHaveTextContent(/^2\+/))
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Attacks reported on at least 2 addresses.")
    fireEvent.click(await item("203.0.113.1"))
    const panel = await details()
    expect(await within(panel).findByText(/Older reports are not loaded, so this begins at/)).toBeInTheDocument()
    expect(panel).not.toHaveTextContent("in the last hour")
  })

  it("gives the name of a detector a line of its own where large text leaves no room beside it", async () => {
    await open(view)
    fireEvent.click(await item("203.0.113.1"))
    const latest = await within(await details()).findByRole("region", { name: "Latest reports" })
    expect(latest).toHaveClass("@container")
    const [row] = within(latest).getAllByRole("listitem")
    expect(row).toHaveClass("@max-3xs:flex-wrap")
    expect(within(row).getByRole("link")).toHaveClass("@max-3xs:basis-4/5", "@max-3xs:whitespace-normal")
  })

  it("reads the rules again after a withdrawal, also while an older answer is on its way", async () => {
    controller.route("POST", "/v1/mitigations/one/withdraw", () => json({ ...live[0], status: "withdrawn", withdrawn_at: at(0) }))
    const { mutate } = await open(view)
    await item("203.0.113.1")
    press("j")
    press("w")
    const dialog = await screen.findByRole("alertdialog")
    const slow = deferred<Response>()
    let isWithdrawn = false
    controller.route("GET", "/v1/mitigations", ({ query }) => (!query.get("status")?.includes("active") ? list("mitigations", []) : isWithdrawn ? list("mitigations", [live[1]]) : slow.promise))
    act(() => { void mutate()("live-rules") })
    isWithdrawn = true
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "over" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(document.querySelector('[data-item="one"]')).not.toBeInTheDocument())
  })

  it("keeps the details of a rule that ended meanwhile", async () => {
    const { mutate } = await open(view)
    fireEvent.click(await item("203.0.113.1"))
    await details()
    live = [{ ...live[0], status: "expired", expires_at: at(-1) }, live[1]]
    const [gone] = live
    controller.route("GET", "/v1/mitigations", ({ query }) => list("mitigations", query.get("status")?.includes("active") ? [live[1]] : []))
    await act(async () => { await mutate()(() => true) })
    await waitFor(() => expect(screen.getByRole("complementary", { name: "Details" })).toHaveTextContent("This rule has ended"))
    expect(screen.getByRole("complementary", { name: "Details" })).toHaveTextContent(gone.victim_ip)
  })
})

it("does not call routers connected from an old answer", async () => {
  const health = { status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials", automation: { state: "active" }, speaker: { capabilities: { peer_observer: true } }, router_sessions: { status: "observed", configured: 2, established: 2 } }
  controller.route("GET", "/v1/health/detail", () => json(health))
  const { mutate } = await open()
  expect(await screen.findByText("Automation is on")).toBeInTheDocument()
  controller.route("GET", "/v1/health/detail", () => failure(500))
  await act(() => mutate()("health-detail"))
  await waitFor(() => expect(screen.queryByText("Automation is on")).not.toBeInTheDocument())
  expect(screen.getByText("Routers connected", { selector: "dt" }).nextElementSibling).toHaveTextContent("Unknown")
})

describe("the rules table", () => {
  it("names a rule that matches only a source, and a dry run", async () => {
    live = [rule("one", "any", { dst_prefix: "", src_prefix: "198.51.100.0/24" }), rule("two", "203.0.113.2", { origin_mode: "dry-run" })]
    await open()
    expect(await item("198.51.100.0/24 → any")).toBeInTheDocument()
    expect((await item("203.0.113.2")).closest("tr")).toHaveTextContent("Dry run")
  })

  it("sorts up, down and back to what needs a person first", async () => {
    live = [rule("one", "203.0.113.20"), rule("two", "203.0.113.3")]
    held = ["203.0.113.3"]
    await open()
    const order = () => [...document.querySelectorAll<HTMLElement>("tbody [data-item]")].map(({ dataset }) => dataset.item)
    await waitFor(() => expect(order()).toEqual(["one", "two"]))
    const header = screen.getByRole("columnheader", { name: "Address" })
    const click = () => fireEvent.click(within(header).getByRole("button"))
    click()
    expect(order()).toEqual(["two", "one"])
    expect(header).toHaveAttribute("aria-sort", "ascending")
    click()
    expect(order()).toEqual(["one", "two"])
    click()
    expect(header).not.toHaveAttribute("aria-sort")
  })

  it("draws at most 50 rules and says how many there are", async () => {
    live = Array.from({ length: 60 }, (_, index) => rule(`rule-${index}`, `203.0.113.${index}`))
    await open()
    expect(await screen.findByText(/The first 50 of 60\./)).toBeInTheDocument()
    expect(document.querySelectorAll("tbody tr")).toHaveLength(50)
  })
})

it("does not say that no rule ended before the ended rules are read", async () => {
  controller.route("GET", "/v1/mitigations", ({ query }) => (query.get("status")?.includes("active") ? list("mitigations", live) : new Promise<Response>(() => {})))
  await open("overview")
  // The page waits a little for the answer before it shows itself without it.
  fireEvent.click(await screen.findByRole("tab", { name: /^Ended this hour/ }, { timeout: 4_000 }))
  await waitFor(() => expect(document.querySelector("[data-item]")).not.toBeInTheDocument())
  expect(document.body).not.toHaveTextContent("No rule ended in the last hour")
})

it("does not say from an old list that an attack has no rule now", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })

  try {
    events.push(report("198.51.100.50", { outcome: "failed" }))
    await open("overview")
    expect(await screen.findByText(/^No rule\. /)).toBeInTheDocument()
    controller.route("GET", "/v1/mitigations", () => failure(500))
    await act(() => vi.advanceTimersByTimeAsync(25_000))
    expect(await screen.findByText(/^No rule when last read\. /)).toBeInTheDocument()
    expect(screen.queryByText(/^No rule\. /)).not.toBeInTheDocument()
  } finally {
    vi.useRealTimers()
  }
})

it("the Live view goes on with the rules when no reports arrive", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })

  try {
    const { mutate } = await open("live")
    await item("203.0.113.1")
    controller.route("GET", "/v1/events", () => failure(500))
    await act(() => vi.advanceTimersByTimeAsync(20 * 60_000))
    live = [rule("one", "203.0.113.1", { created_at: at(-60), updated_at: at(-60), expires_at: at(840) })]
    await act(async () => { await mutate()("live-rules") })
    const rules = await screen.findByRole("region", { name: "Rules" })
    await waitFor(() => expect(within(rules).getAllByRole("listitem")).toHaveLength(1))
    const left = (element: HTMLElement) => Number.parseFloat(element.style.left)
    // It was added a minute ago, so its bar begins before now.
    await waitFor(() => expect(left(within(rules).getByTitle(/^Drop, /))).toBeLessThan(left(within(rules).getByText("Now"))))
  } finally {
    vi.useRealTimers()
  }
})

it("the Live view shows at most eight attacks as cards and names the rest", async () => {
  events = Array.from({ length: 40 }, (_, index) => report(`203.0.113.${index}`))
  await open("live")
  const attacks = await screen.findByRole("region", { name: "Attacks" })
  await waitFor(() => expect(within(attacks).getAllByRole("listitem")).toHaveLength(8))
  expect(attacks).toHaveTextContent("And 32 smaller or later.")
})

it("the Live view gives a long address no more than the width of its place, and has it in full", async () => {
  const long = "2001:db8:1234:5678:9abc:def0:1234:128"
  live = [rule("long", long)]
  events = [report(long)]
  await open("live")
  await screen.findByRole("region", { name: "Attacks" })

  for (const part of ["Reported traffic", "Attacks", "Rules"]) {
    const [label] = await within(screen.getByRole("region", { name: part })).findAllByTitle(long)
    // A truncated text goes to the next line in a narrow place.
    expect(label).toHaveClass("min-w-0", "truncate")
    expect(label).toHaveTextContent(long)
  }
})

describe.each(views)("a blackhole at transit providers, on the %s", (view) => {
  const sent = (id: string, address: string, more: Partial<Mitigation> = {}) => rule(id, address, { vector: "unknown", action_type: "blackhole", protocol: null, dst_ports: [], triggering_event_id: undefined, last_event_id: undefined, upstreams: [{ name: "transit-a", selected: true }], ...more })
  const lead = () => screen.getByRole("heading", { level: 1 }).parentElement

  it.each<[string, Mitigation[], string]>([
    ["one address", [sent("one", "203.0.113.1")], "203.0.113.1 has a blackhole at transit providers. The attack can still go on."],
    ["several", [sent("one", "203.0.113.1"), sent("two", "203.0.113.2")], "2 addresses have a blackhole at transit providers. The attacks can still go on."],
  ])("is never quiet about %s, also without a report", async (_, rules, words) => {
    live = rules
    events = []
    await open(view)
    await waitFor(() => expect(lead()).toHaveTextContent(/^No attacks reported\..* active\./))
    expect(lead()).toHaveTextContent(words)
    expect(screen.queryByRole("region", { name: "Needs you" })).not.toBeInTheDocument()
  })

  it("says nothing of a local one, or of one that was not sent", async () => {
    live = [sent("one", "203.0.113.1", { upstreams: undefined }), sent("two", "203.0.113.2", { origin_mode: "dry-run" })]
    events = []
    await open(view)
    await waitFor(() => expect(lead()).toHaveTextContent(/^No attacks reported\./))
    expect(lead()).not.toHaveTextContent("offline")
  })
})

describe.each(views)("an address that sends an attack, on the %s", (view) => {
  const title = () => screen.getByRole("heading", { level: 1 })

  it("is not called attacked", async () => {
    live = []
    events = [report("203.0.113.1", { outcome: "outgoing_only", bps: 2e6 })]
    await open(view)
    await waitFor(() => expect(title()).toHaveTextContent("An attack is reported from 1 address."))
    expect(title()).not.toHaveTextContent(/reported on|no rule/)
    expect(document.body).not.toHaveTextContent(/1 without/)
  })

  it("is named beside the attacked ones", async () => {
    live = [rule("two", "203.0.113.2")]
    events = [report("203.0.113.1", { outcome: "outgoing_only" }), report("203.0.113.2")]
    await open(view)
    await waitFor(() => expect(title()).toHaveTextContent("An attack is reported on 1 address. An attack is reported from 1 address."))
  })

  it("is still attacked when only its outgoing attack ends", async () => {
    live = [rule("one", "203.0.113.1")]
    const said = (direction: string) => ({ raw_details: { _prefixd: { direction } } })
    events = [report("203.0.113.1", { event_id: "end", action: "unban", outcome: "no_active_mitigation", ...said("outgoing") }), report("203.0.113.1", { ingested_at: at(-30), ...said("incoming") })]
    await open(view)
    await waitFor(() => expect(title()).toHaveTextContent("An attack is reported on 1 address."))
    await waitFor(() => expect(screen.getByText("Attacks", { selector: "dt" }).nextElementSibling).toHaveTextContent(/^1/))
  })
})

describe.each(views)("a rule added by hand, which names no kind of attack, on the %s", (view) => {
  const byHand = () => rule("one", "203.0.113.1", { vector: "unknown", action_type: "blackhole", protocol: null, dst_ports: [], triggering_event_id: undefined, last_event_id: undefined })
  const linked = { outcome_mitigation_ids: ["one"], ingested_at: at(-60) }

  it.each<[string, Partial<Event>, Partial<Mitigation>]>([
    ["covers", { outcome: "covered" }, { upstreams: [{ name: "transit-a", selected: true }] }],
    ["was extended for", { outcome: "extended" }, { last_event_id: "event-203.0.113.1" }],
  ])("is the rule of the attack that it %s", async (_, change, more) => {
    live = [{ ...byHand(), ...more }]
    // Another kind of attack on the same address, and a detector that is refused while the rule is there.
    events = [
      report("203.0.113.1", { event_id: "refused", source: "other", outcome: "paused", ingested_at: at(-50) }),
      report("203.0.113.1", { ...linked, ...change }), report("203.0.113.1", { ...linked, ...change, event_id: "syn", vector: "syn_flood", bps: 1e9 }),
    ]
    await open(view)
    const count = await screen.findByText("Attacks", { selector: "dt" })
    await waitFor(() => expect(count.nextElementSibling).toHaveTextContent(view === "overview" ? /^2All have a rule$/ : /^2$/))
    expect(document.body).not.toHaveTextContent(/Its rule has ended|has no rule|No rule|without|Unknown attack/)
    if (view === "overview") expect(within(screen.getByRole("region", { name: "Rules" })).getAllByText("Added by hand").length).toBeGreaterThan(0)

    if (view === "live") {
      const cards = within(screen.getByRole("region", { name: "Attacks" })).getAllByRole("listitem")
      expect(cards).toHaveLength(2)

      for (const card of cards) expect(card).toHaveTextContent(/15 min$/)

      // Where it was sent, as far as anybody knows.
      if (more.upstreams) for (const card of cards) expect(card).toHaveTextContent("Blackhole, transit-a: unknown")
    }

    fireEvent.click(await item("203.0.113.1"))
    const panel = await details()
    expect(panel).toHaveTextContent("Drop everything")
    expect(panel).toHaveTextContent("Reported byedge-sflow, other")
    // A ban extends a local blackhole, but not one at transit providers.
    if (more.upstreams) expect(panel).not.toHaveTextContent("if reports stop")
    else expect(panel).toHaveTextContent(/At \S+( [AP]M)? if reports stop/)
    // The rates of the largest of its attacks.
    expect(panel).toHaveTextContent(/5(\.0)? ?Gbps/)
  })

  it.each<[string, Partial<Event>, Partial<Mitigation>, RegExp]>([
    ["covered", { outcome: "covered" }, {}, /^1.*1 without/],
    // The attack that it was extended for counts as long as the rule is there, as with every rule of a detector.
    ["was extended for", { outcome: "extended" }, { last_event_id: "event-203.0.113.1" }, /^2.*1 without/],
  ])("is not the rule of a new attack of the kind that it %s before", async (_, change, more, number) => {
    live = [{ ...byHand(), ...more }]
    events = [
      report("203.0.113.1", { event_id: "again", outcome: "paused", ingested_at: at(-40) }),
      report("203.0.113.1", { event_id: "over", action: "unban", outcome: "rule_kept", ingested_at: at(-50) }),
      report("203.0.113.1", { ...linked, ...change }),
    ]
    await open(view)
    const needs = await screen.findByRole("region", { name: "Needs you" })
    await waitFor(() => expect(needs).toHaveTextContent(/203\.0\.113\.1.*No rule\./))

    if (view === "overview") expect(screen.getByText("Attacks", { selector: "dt" }).nextElementSibling).toHaveTextContent(number)
    else expect(within(screen.getByRole("region", { name: "Attacks" })).getByRole("listitem")).toHaveTextContent(/No rule/)

    // The rule still shows the reports that it was there for.
    fireEvent.click(within(await screen.findByRole("region", { name: "Rules" })).getByRole("button", { name: "203.0.113.1" }))
    const panel = await details()
    expect(panel).toHaveTextContent("Drop everything")
    expect(panel).toHaveTextContent("Reported byedge-sflow")
    // A refused report does not extend it.
    expect(panel).not.toHaveTextContent("if reports stop")
  })

  it("is not the rule of an attack that it does not cover", async () => {
    live = [byHand()]
    events = [report("203.0.113.1", { ...linked, outcome: "covered", outcome_mitigation_ids: ["gone"] })]
    await open(view)
    await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("An attack is reported on 1 address. It has no rule."))
  })
})

it.each(views.flatMap((view) => ([
  ["names its kind of attack", { vector: "udp_flood" }],
  ["was made for an unknown attack", { vector: "unknown", policy_decision: { status: "unreadable" } }],
  ["was made for an unknown attack by an older controller", { vector: "unknown", reason: "unknown attack detected by edge-sflow (playbook: any)" }],
] as [string, Partial<Mitigation>][]).map(([name, change]) => [view, name, change] as const)))("on the %s, a detector's rule that %s still counts for it when only another attack is reported", async (view, _, change) => {
  live = [rule("one", "203.0.113.1", change)]
  events = [
    report("203.0.113.1", { event_id: "syn", vector: "syn_flood", outcome: "extended", outcome_mitigation_ids: ["one"], ingested_at: at(-60) }),
    report("203.0.113.1", { event_id: "one", vector: change.vector, outcome_mitigation_ids: ["one"], ingested_at: at(-1200) }),
  ]
  await open(view)
  const count = await screen.findByText("Attacks", { selector: "dt" })
  await waitFor(() => expect(count.nextElementSibling).toHaveTextContent(view === "overview" ? /^2All have a rule$/ : /^2$/))
})

describe.each(views)("a report that is newer than the rules, on the %s", (view) => {
  const title = () => screen.getByRole("heading", { level: 1 })

  it("does not say that its rule has ended or that it has none", async () => {
    live = []
    events = [report("203.0.113.1", { ingested_at: at(-1) })]
    await open(view)
    await waitFor(() => expect(title()).toHaveTextContent("An attack is reported on 1 address. Its rule is not known yet."))
    expect(document.body).not.toHaveTextContent(/Its rule has ended|has no rule|1 without/)

    if (view === "live") {
      fireEvent.click(await item("203.0.113.1"))
      expect(await details()).toHaveTextContent("Its rule is not known yet.The report is newer")
      expect(screen.getByText("Its rule is not known yet")).toBeInTheDocument()
    }
  })

  it("says that the rule has ended once the rules were read after it", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      live = []
      events = [report("203.0.113.1", { ingested_at: at(-1) })]
      await open(view)
      await waitFor(() => expect(title()).toHaveTextContent("Its rule is not known yet."))
      await act(() => vi.advanceTimersByTimeAsync(11_000))
      await waitFor(() => expect(title()).toHaveTextContent("An attack is reported on 1 address. It has no rule."))

      if (view === "live") expect(await screen.findByText("Its rule has ended")).toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })
})
