import { act, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { NowProvider } from "@/components/dashboard/now-provider"
import { MainPage } from "@/components/dashboard/overview/main-page"
import { WebSocketProvider } from "@/components/websocket-provider"
import type { ConfigCustomer, Event, HealthResponse, Mitigation } from "@/lib/api"
import type { Operator } from "@/lib/auth"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString()

const customer: ConfigCustomer = { customer_id: "cust_acme", name: "Acme", prefixes: ["203.0.113.0/24"], services: [] }
const rule = (id: string, victim_ip: string): Mitigation => ({
  mitigation_id: id, scope_hash: id, status: "active", customer_id: "cust_acme", service_id: null, pop: "iad1", victim_ip, vector: "udp_flood",
  action_type: "discard", rate_bps: null, dst_prefix: `${victim_ip}/32`, protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600),
  expires_at: at(900), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: id, last_event_id: id, reason: "", acknowledged_at: null,
  acknowledged_by: null, origin_mode: "enforced",
})
const report = (victim_ip: string): Event => ({
  event_id: `event-${victim_ip}`, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at(-9), ingested_at: at(-9), victim_ip, vector: "udp_flood",
  action: "ban", protocol: 17, bps: 5e9, pps: 1, top_dst_ports_json: "[]", confidence: 0.8, outcome: "mitigated",
})

let health: HealthResponse
let customers: ConfigCustomer[]
let live: Mitigation[]
let events: Event[]
let stored: Event[]

const list = <T,>(name: string, rows: T[]) => json({ [name]: rows, count: rows.length, next_cursor: null, has_more: false })

beforeEach(() => {
  health = {
    status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 0,
    database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials", bgp_session_up: false,
  }
  customers = [customer]
  live = []
  events = []
  stored = []
  localStorage.clear()
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal("matchMedia", (media: string) => ({ media, matches: false, addEventListener() {}, removeEventListener() {} }))
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/health/detail", () => json(health))
  controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec", routes: [] }))
  controller.route("GET", "/v1/mitigations", ({ query }) => list("mitigations", query.get("status")?.includes("active") ? live : []))
  controller.route("GET", "/v1/signal-groups", () => list("groups", []))
  controller.route("GET", "/v1/events", ({ query }) => list("events", query.toString() === "limit=1" ? stored : events))
  controller.route("GET", "/v1/config/inventory", () => json({ customers, total_customers: customers.length, total_services: 0, total_assets: 0, loaded_at: at(0) }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 1, confidence_threshold: 0.5, default_weight: 1, sources: {} }, revision: "1" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], total_playbooks: 0, loaded_at: at(0), revision: "p" }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { mode: "enforced", pop: "iad1" }, loaded_at: at(0) }))
  controller.route("GET", "/v1/audit", () => list("entries", []))
})

async function open(view: "overview" | "live" = "overview", role: Operator["role"] = "operator") {
  signIn(controller, "credentials", operatorResponse(role))
  renderApp(<WebSocketProvider><NowProvider><main id="main-content" tabIndex={-1}><MainPage /></main></NowProvider></WebSocketProvider>, { url: `/?view=${view}` })
  await screen.findByRole("heading", { level: 1 })
  await waitFor(() => expect(screen.getByRole("heading", { level: 1 })).not.toHaveTextContent(/loading|checking/i))
}

const setup = () => screen.findByRole("region", { name: "Set up prefixd" })
const ready = () => screen.findByRole("region", { name: "Ready for the next attack" })

describe.each(["overview", "live"] as const)("the setup card on the %s", (view) => {
  it("shows the detector row when the speaker and customers are done", async () => {
    await open(view)
    const card = await setup()

    expect(within(card).getByText("Send a report from a detector")).toBeInTheDocument()
    expect(within(card).getByText("No report is stored yet.")).toBeInTheDocument()
    expect(within(card).getByRole("link", { name: /Detector guides/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/README.md#start-by-task")
    expect(within(card).getAllByRole("listitem")).toHaveLength(1)
  })

  it("shows the router row when the speaker reports no peers", async () => {
    health = { ...health, router_sessions: { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} } }
    await open(view)
    const card = await setup()

    expect(within(card).getByText("Connect a router")).toBeInTheDocument()
    expect(within(card).getByText("No router is set up yet, so no rule leaves the speaker.")).toBeInTheDocument()
    expect(within(card).getByRole("link", { name: /Router configuration/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#router-configuration")
    expect(within(card).getAllByRole("listitem")).toHaveLength(2)
  })

  it("does not show the router row when the speaker did not report no peers", async () => {
    health = { ...health, router_sessions: { status: "observed", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} } }
    await open(view)
    const card = await setup()

    expect(within(card).queryByText("Connect a router")).not.toBeInTheDocument()
  })

  it("shows no router set up and its guide in the ready list after a report", async () => {
    health = { ...health, router_sessions: { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} } }
    stored = [report("203.0.113.1")]
    await open(view)
    const card = await ready()
    const row = within(card).getByText("Routers").parentElement!

    expect(row).toHaveTextContent("No router set up")
    expect(within(row).getByRole("link", { name: /Router configuration/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#router-configuration")
    expect(row.querySelector('[data-tone="muted"]')).not.toBeNull()
    expect(row.querySelector('[data-tone="bad"]')).toBeNull()
  })

  it("shows the speaker row when it is the only setup gap", async () => {
    health = { ...health, gobgp: { status: "error" } }
    await open(view)
    const card = await setup()

    expect(within(card).getByText("Connect the speaker")).toBeInTheDocument()
    expect(within(card).getByText("The controller cannot reach its speaker.")).toBeInTheDocument()
    expect(within(card).getByRole("link", { name: /Speaker backends/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/reference/speaker-backends.md")
    expect(within(card).queryByText("Add your customers")).not.toBeInTheDocument()
    expect(within(card).getAllByRole("listitem")).toHaveLength(2)
  })

  it("shows the customers row when it is the only setup gap", async () => {
    customers = []
    await open(view)
    const card = await setup()

    expect(within(card).getByText("Add your customers")).toBeInTheDocument()
    expect(within(card).getByText("No customer addresses are loaded.")).toBeInTheDocument()
    expect(within(card).getByRole("link", { name: "Customers" })).toHaveAttribute("href", "/inventory")
    expect(within(card).queryByText("Connect the speaker")).not.toBeInTheDocument()
    expect(within(card).getAllByRole("listitem")).toHaveLength(2)
  })

  it("shows both gaps in order", async () => {
    health = { ...health, gobgp: { status: "error" } }
    customers = []
    await open(view)
    const items = within(await setup()).getAllByRole("listitem")

    expect(items.map((item) => item.querySelector("p")?.textContent)).toEqual([
      "Connect the speaker", "Add your customers", "Send a report from a detector",
    ])
  })

  it("ends the card once one report is stored, even when the last hour has no reports", async () => {
    stored = [report("203.0.113.1")]
    await open(view)
    await ready()
    expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
  })

  it("stops polling for reports after one is stored", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      stored = [report("203.0.113.1")]
      await open(view)
      await ready()
      const asked = () => controller.calls("GET", "/v1/events").filter((request) => request.query.toString() === "limit=1").length
      // The timer that started before the first answer still asks once.
      await act(() => vi.advanceTimersByTimeAsync(6_000))
      const count = asked()
      expect(count).toBeGreaterThan(0)
      await act(() => vi.advanceTimersByTimeAsync(60_000))
      expect(asked()).toBe(count)
    } finally {
      vi.useRealTimers()
    }
  })

  it("shows the dry-run line with its guide", async () => {
    health = { ...health, mode: "dry-run" }
    await open(view)
    const card = await setup()

    expect(within(card).getByText(/Dry run: rules are not sent yet/)).toBeInTheDocument()
    expect(within(card).getByRole("link", { name: /Dry-run rollout/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/cookbook/dry-run-rollout.md")
  })

  it("falls back to the ready list when reports fail before any answer", async () => {
    controller.route("GET", "/v1/events", ({ query }) => query.toString() === "limit=1" ? failure(500) : list("events", events))
    await open(view)
    await ready()
    expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
  })

  it("falls back when reports fail after an answer", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/events", ({ query }) => query.toString() === "limit=1" ? failure(500) : list("events", events))
      await act(() => vi.advanceTimersByTimeAsync(6_000))
      await ready()
      expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it("falls back when reports go stale", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/events", ({ query }) => query.toString() === "limit=1" ? deferred<Response>().promise : list("events", events))
      await act(() => vi.advanceTimersByTimeAsync(20_000))
      await ready()
      expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it("never shows an old answer after a return to the tab", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const visibility = vi.spyOn(document, "visibilityState", "get")

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/events", ({ query }) => query.toString() === "limit=1" ? deferred<Response>().promise : list("events", events))
      visibility.mockReturnValue("hidden")
      document.dispatchEvent(new Event("visibilitychange"))
      await act(() => vi.advanceTimersByTimeAsync(20_000))
      visibility.mockReturnValue("visible")
      await act(async () => { document.dispatchEvent(new Event("visibilitychange")) })
      await act(() => vi.advanceTimersByTimeAsync(1_000))
      expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
    } finally {
      visibility.mockRestore()
      vi.useRealTimers()
    }
  })

  it("falls back when inventory fails before any answer", async () => {
    controller.route("GET", "/v1/config/inventory", () => failure(500))
    await open(view)
    await ready()
    expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
  })

  it("falls back when inventory fails after an answer", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/config/inventory", () => failure(500))
      await act(() => vi.advanceTimersByTimeAsync(6_000))
      await ready()
      expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it("falls back when inventory goes stale", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/config/inventory", () => deferred<Response>().promise)
      await act(() => vi.advanceTimersByTimeAsync(20_000))
      await ready()
      expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it("falls back when health fails after an answer", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/health/detail", () => failure(500))
      await act(() => vi.advanceTimersByTimeAsync(6_000))
      await waitFor(() => expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument())
      expect(screen.queryByText("Connect the speaker")).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it("falls back when health goes stale", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      await open(view)
      await setup()
      controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)
      await act(() => vi.advanceTimersByTimeAsync(20_000))
      await waitFor(() => expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument())
      expect(screen.queryByText("Connect the speaker")).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })
})

it("does not call the router count not observed when there are no peers", async () => {
  health = { ...health, router_sessions: { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [], admin_state: {} } }
  await open("overview")
  const value = screen.getByText("Routers connected", { selector: "dt" }).nextElementSibling

  expect(value).toHaveTextContent("None")
  expect(value).not.toHaveTextContent("Not observed")
})

it("does not show the card while an active rule exists", async () => {
  live = [rule("one", "203.0.113.1")]
  events = [report("203.0.113.1")]
  stored = [report("203.0.113.1")]
  await open()
  expect(await screen.findByRole("button", { name: "203.0.113.1" })).toBeInTheDocument()
  expect(screen.queryByRole("region", { name: "Set up prefixd" })).not.toBeInTheDocument()
})

it("shows a viewer only links, not action buttons", async () => {
  customers = []
  await open("overview", "viewer")
  const card = await setup()

  expect(within(card).queryAllByRole("button")).toHaveLength(0)
  expect(within(card).getByRole("link", { name: /Detector guides/ })).toBeInTheDocument()
  expect(within(card).getByRole("link", { name: "Customers" })).toBeInTheDocument()
})
