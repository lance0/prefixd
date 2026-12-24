import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { act, fireEvent, render, screen, within } from "@testing-library/react"
import { ControllerStrip } from "@/components/dashboard/controller-strip"
import { LivePanel } from "@/components/dashboard/live-panel"
import { WebSocketProvider } from "@/components/websocket-provider"
import { useHealth } from "@/hooks/use-api"
import { dataFreshness, STALE_AFTER_MS, type ApiReceipt } from "@/lib/freshness"
import { appWrapper, deferred, failure, json, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

describe("dataFreshness", () => {
  const fresh: ApiReceipt = { lastSuccessAt: 10_000, failing: false }

  it("is live only with a connected feed and a recent response", () => {
    expect(dataFreshness("connected", fresh, 12_000, 0)).toEqual({ state: "live", ageMs: 2_000 })
    expect(dataFreshness("polling", fresh, 12_000, 0)).toEqual({ state: "polling", ageMs: 2_000 })
    expect(dataFreshness("disconnected", fresh, 12_000, 0).state).toBe("polling")
  })

  it("keeps a recent response fresh through one failed poll", () => {
    expect(dataFreshness("connected", { ...fresh, failing: true }, 12_000, 0).state).toBe("live")
  })

  it("turns stale after 15 seconds without a response, whatever the feed says", () => {
    const at = 10_000 + STALE_AFTER_MS

    expect(dataFreshness("connected", fresh, at, 0).state).toBe("live")
    expect(dataFreshness("connected", fresh, at + 1, 0)).toEqual({ state: "stale", ageMs: STALE_AFTER_MS + 1 })
    expect(dataFreshness("connected", { ...fresh, failing: true }, at + 1, 0).state).toBe("offline")
  })

  it("never shows a page that has received nothing as fresh", () => {
    const none: ApiReceipt = { lastSuccessAt: null, failing: false }

    expect(dataFreshness("connected", none, 5_000, 0)).toEqual({ state: "connecting", ageMs: null })
    expect(dataFreshness("connected", { ...none, failing: true }, 5_000, 0).state).toBe("offline")
    // A request that hangs at page load still turns stale.
    expect(dataFreshness("connected", none, STALE_AFTER_MS + 1, 0)).toEqual({ state: "stale", ageMs: null })
  })
})

/** Polls /v1/health like any dashboard page, under the controls that say how current it is. */
function Page() {
  useHealth()

  return <WebSocketProvider><LivePanel /><ControllerStrip /></WebSocketProvider>
}

/** The connection, as the browser reports it to the open socket. */
class FakeSocket {
  static OPEN = 1
  static last: FakeSocket | undefined
  readyState = 0
  onopen?: () => void
  onclose?: () => void
  constructor() { FakeSocket.last = this }
  close() {}
}

const indicator = () => screen.getByRole("button", { name: /^(Connected|Connecting|Polling|Stale|No answer)$/ })
const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const HEALTH = { status: "healthy", mode: "enforced", version: "test", pop: "iad1", bgp_sessions: {}, gobgp: { status: "connected" }, database: "connected", auth_mode: "credentials" }

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date", "performance"] })
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal("WebSocket", FakeSocket)
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/health", () => json(HEALTH))
  controller.route("GET", "/v1/health/detail", () => json(HEALTH))
})

afterEach(() => vi.useRealTimers())

/** Both health reads get the same answer. */
function answer(respond: () => Response | Promise<Response>) {
  controller.route("GET", "/v1/health", respond)
  controller.route("GET", "/v1/health/detail", respond)
}

async function renderPage(feed: "connected" | "down") {
  const app = appWrapper({ withoutAuth: true })
  const view = render(<Page />, { wrapper: app.wrapper })
  await advance(0)
  const socket = FakeSocket.last
  act(() => {
    if (!socket) throw new Error("no socket")
    socket.readyState = feed === "connected" ? 1 : 3

    if (feed === "connected") socket.onopen?.()
    else socket.onclose?.()
  })
  await advance(0)

  return view
}

async function facts() {
  fireEvent.click(indicator())
  await advance(0)
  const panel = within(screen.getByRole("dialog", { name: "Connection to the controller" }))
  const values = panel.getAllByRole("definition").map((value) => value.textContent)

  return { panel, values: Object.fromEntries(panel.getAllByRole("term").map((name, index) => [name.textContent, values[index]])) }
}

describe("connection panel", () => {
  it("shows Connected while the feed is connected and polls succeed", async () => {
    await renderPage("connected")
    expect(indicator()).toHaveTextContent("Connected")
    const { panel, values } = await facts()
    expect(values.Updated).toMatch(/^0s ago, \d\d:\d\d:\d\d UTC$/)
    expect(panel.getByText(/^Data is current; last successful API response 0s ago\./)).toBeInTheDocument()
    expect(panel.getByText("A connected router is not proof that it applies a rule.")).toBeInTheDocument()
    expect(panel.getByRole("link", { name: "System details" })).toHaveAttribute("href", "/admin")
    await advance(30_000)
    expect(indicator()).toHaveTextContent("Connected")
  })

  it("shows Polling with the receipt age when the feed is down", async () => {
    await renderPage("down")
    await advance(3_000)
    expect(indicator()).toHaveTextContent("Polling")
    const { panel, values } = await facts()
    expect(values.Updated).toMatch(/^3s ago/)
    expect(panel.getByText(/Realtime feed unavailable/)).toBeInTheDocument()
  })

  it("shows No answer, not Connected, within 15 seconds of the API failing under a connected feed", async () => {
    await renderPage("connected")
    expect(indicator()).toHaveTextContent("Connected")
    answer(() => failure(502))
    await advance(STALE_AFTER_MS + 1_000)
    expect(indicator()).toHaveTextContent(/^No answer$/)
    const { panel, values } = await facts()
    expect(values.Updated).toMatch(/^16s ago/)
    expect(panel.getByText(/API requests are failing; data on screen is out of date: last successful API response 16s ago/)).toBeInTheDocument()
    // Recovery is immediate once a request succeeds again. The test SWR config does
    // not retry errors, so a focus revalidation stands in for the next poll.
    answer(() => json(HEALTH))
    act(() => { window.dispatchEvent(new Event("focus")) })
    await advance(0)
    expect(indicator()).toHaveTextContent("Connected")
  })

  it("shows Stale when requests hang without any response", async () => {
    await renderPage("connected")
    answer(() => deferred<Response>().promise)
    await advance(STALE_AFTER_MS + 1_000)
    expect(indicator()).toHaveTextContent("Stale")
    expect((await facts()).values.Updated).toMatch(/^16s ago/)
  })

  it("shows the disconnected feed as stale, not polling, once polls stop answering", async () => {
    await renderPage("down")
    expect(indicator()).toHaveTextContent("Polling")
    answer(() => deferred<Response>().promise)
    await advance(STALE_AFTER_MS + 1_000)
    expect(indicator()).toHaveTextContent("Stale")
    expect(indicator()).not.toHaveTextContent("Polling")
  })

  it("keeps the spoken word in step with the shown one", async () => {
    await renderPage("connected")
    // The strip has no warning yet, so this is the only live region.
    expect(screen.getByRole("status")).toHaveTextContent(/^Connected$/)
    answer(() => failure(502))
    await advance(STALE_AFTER_MS + 1_000)
    expect(screen.getAllByRole("status")[0]).toHaveTextContent(/^No answer\./)
  })

  it.each([
    ["not_confirmed", "Not confirmed yet"],
    ["detector_waiting", "Waiting for a detector"],
  ])("shows what the controller reports, with the incident check %s", async (reason, check) => {
    answer(() => json({
      ...HEALTH,
      speaker: { backend: "rustbgpd", capabilities: {}, daemon: { status: "observed", ready: true, observed_at: "2026-12-21T02:00:00Z" } },
      router_sessions: { status: "observed", configured: 3, disabled: 1, established: 1 },
      automation: { state: "paused" },
      operations: { status: "unknown", reason, incident: null },
    }))
    await renderPage("connected")
    expect((await facts()).values).toMatchObject({
      Speaker: "rustbgpd, last read 02:00:00 UTC", Routers: "1 of 2 connected, 1 disabled", Database: "Connected",
      Automation: "Paused", "Incident check": check,
    })
  })

  it.each([
    ["the controller does not report them", () => json({ ...HEALTH, router_sessions: { status: "error" }, operations: { status: "unknown", reason: "read_failed", incident: null } }), "Not connected"],
    ["health could not be read", () => failure(503), "Unknown"],
  ])("says Unknown, never OK, when %s", async (_, respond, database) => {
    controller.route("GET", "/v1/health/detail", async () => {
      const response = respond()

      return response.ok ? json({ ...await response.json(), database: "error" }) : response
    })
    await renderPage("connected")
    const { values } = await facts()
    expect(values).toMatchObject({ Database: database, Speaker: "Unknown", Routers: "Unknown", Automation: "Unknown", "Incident check": "Unknown" })
  })
})

describe("stale page", () => {
  it("stays empty while data is fresh and names the age once it is stale", async () => {
    await renderPage("connected")
    expect(screen.queryByLabelText("Controller warning")).not.toBeInTheDocument()
    answer(() => failure(502))
    await advance(STALE_AFTER_MS + 1_000)
    const notice = screen.getByLabelText("Controller warning")
    expect(notice).toHaveTextContent(/^The controller has not answered for 16 seconds\. This page shows what was true at \d\d:\d\d:\d\d UTC\.$/)
  })
})
