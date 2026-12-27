import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { act, cleanup, fireEvent, renderHook, screen, waitFor, within } from "@testing-library/react"
import type { ReactNode } from "react"
import useSWR, { SWRConfig, type Key } from "swr"
import { WebSocketProvider, useWebSocketContext } from "@/components/websocket-provider"
import { TimeZoneProvider, useTimeZone } from "@/components/time-zone-provider"
import { LivePanel } from "@/components/dashboard/live-panel"
import { RequireAuth } from "@/components/require-auth"
import { useEvents, useHealth, useMitigations, useSignalGroups, useStats } from "@/hooks/use-api"
import type { OperationsIncidentEvent, WsMessage } from "@/hooks/use-websocket-types"
import { getAllMitigations, getDiversions, getHealthDetail, getMitigations, getScrubbers, getStats, type Mitigation, type NotificationPreferences, type ScrubberState } from "@/lib/api"
import { appWrapper, deferred, json, renderApp, settle, useFakeController } from "./support/fake-controller"
import { diversion } from "./support/diverted-indicator"

const controller = useFakeController()

class FakeWebSocket {
  static OPEN = 1
  static instances: FakeWebSocket[] = []
  readyState = 0
  onopen: (() => void) | null = null
  onmessage: ((event: MessageEvent<string>) => void) | null = null
  onclose: (() => void) | null = null
  onerror: (() => void) | null = null

  constructor(readonly url: string) {
    FakeWebSocket.instances.push(this)
  }

  open() {
    this.readyState = FakeWebSocket.OPEN
    this.onopen?.()
  }

  receive(frame: WsMessage) {
    this.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }))
  }

  close() {
    this.readyState = 3
    this.onclose?.()
  }
}

const mitigation: Mitigation = {
  mitigation_id: "1edfe148-cd2b-4d39-a190-fce21092549e",
  status: "active",
  customer_id: null,
  service_id: null,
  pop: "iad1",
  victim_ip: "203.0.113.10",
  vector: "udp_flood",
  action_type: "police",
  rate_bps: 8000000,
  dst_prefix: "203.0.113.10/32",
  protocol: 17,
  dst_ports: [53],
  created_at: "2026-10-18T00:00:00Z",
  updated_at: "2026-10-18T00:00:00Z",
  expires_at: "2026-10-18T00:05:00Z",
  withdrawn_at: null,
  triggering_event_id: "event-1",
  last_event_id: "event-1",
  reason: "test",
  acknowledged_at: null,
  acknowledged_by: null,
  scope_hash: "test-scope",
}

const scrubberState: ScrubberState = { armed: true, ready: true, observed_at: null, latch_reason: null }
const scrubberFrame: WsMessage = { type: "scrubber_updated", profile: "scrubber-a", state: scrubberState }
const diversionFrame: WsMessage = { type: "diversion_updated", diversion: diversion() }

const testIncident = (overrides: Partial<OperationsIncidentEvent> = {}): OperationsIncidentEvent => ({
  incident_id: "2c1f6a0e-5d1b-4a8e-9f3c-7b6d5e4c3a21",
  pop: "test",
  kind: "controller",
  status: "open",
  causes: ["speaker_observation"],
  opened_at: "2026-12-21T02:00:00Z",
  updated_at: "2026-12-21T02:00:00Z",
  resolved_at: null,
  ...overrides,
})

/** Cache keys shaped like the dashboard hooks' keys; the provider's own preferences key is fetched from the API. */
const cacheKeys: Key[] = [
  "mitigations",
  ["mitigations", { status: "active" }],
  "events",
  ["events", { source: "detector" }],
  "stats",
  "live-rules",
  ["signal-groups", { status: "open" }],
  "scrubber-profiles",
  "scrubber-diversions",
  "health-detail",
  "notification-preferences",
  "settings",
]

/** The provider's own hook fetches "notification-preferences"; probing it too would replace its fetcher. */
const probedKeys = cacheKeys.filter((key) => key !== "notification-preferences")

let preferences: NotificationPreferences
const fetches = new Map<string, number>()
/** What the read of the live rules answers; a test can replace it to fail, cut or date the answer. */
let liveRules: object
let liveRulesReader: (() => object | Promise<object>) | null = null

function CacheProbe({ swrKey }: { swrKey: Key }) {
  const name = JSON.stringify(swrKey)

  useSWR(swrKey, async () => {
    fetches.set(name, (fetches.get(name) ?? 0) + 1)
    const startedAt = performance.now()

    if (swrKey === "live-rules") {
      const answer = await (liveRulesReader ?? (() => liveRules))()

      return { requestedAt: startedAt, receivedAt: performance.now(), ...answer }
    }

    return name
  })

  return null
}

/** Keys refetched since the frame was sent. The provider owns "notification-preferences", so its refetch goes to the API. */
function invalidatedKeys(preferenceReads: number) {
  return cacheKeys.filter((key) => key === "notification-preferences"
    ? controller.calls("GET", "/v1/preferences").length > preferenceReads
    : (fetches.get(JSON.stringify(key)) ?? 0) > 0)
}

async function mountProvider(rules: object = { mitigations: [] }, options: { quiet?: boolean } = {}) {
  liveRules = rules
  liveRulesReader = null
  const app = appWrapper({ withoutAuth: true })

  const hook = renderHook(() => useWebSocketContext(), {
    wrapper: ({ children }: { children: ReactNode }) => (
      <app.wrapper>
        <WebSocketProvider quiet={options.quiet}>
          {probedKeys.map((key) => <CacheProbe key={JSON.stringify(key)} swrKey={key} />)}
          {children}
        </WebSocketProvider>
      </app.wrapper>
    ),
  })

  const socket = FakeWebSocket.instances[0]

  if (!socket) throw new Error("provider did not open a WebSocket")
  act(() => socket.open())
  await waitFor(() => expect(controller.calls("GET", "/v1/preferences")).toHaveLength(1))
  await waitFor(() => expect(fetches.size).toBe(probedKeys.length))
  await settle()
  // The first connection follows no gap, so it repeats none of the panels' own reads.
  expect([...fetches.values()].every((count) => count === 1)).toBe(true)
  fetches.clear()

  return { ...hook, socket, preferenceReads: controller.calls("GET", "/v1/preferences").length, mutate: app.handles.mutate() }
}

/** Sockets still connecting or open. */
const openSockets = () => FakeWebSocket.instances.filter((socket) => socket.readyState <= FakeWebSocket.OPEN)

function toasts() {
  return [...document.querySelectorAll<HTMLElement>("[data-slot='toast']")]
}

const rule = (id: string) => ({ ...mitigation, mitigation_id: id })

/** Closes the feed, runs the test's gap changes, advances to the reconnect and opens it. */
async function reconnectWith(socket: FakeWebSocket, update: () => void = () => {}) {
  act(() => socket.close())
  update()
  await act(async () => { await vi.advanceTimersByTimeAsync(3000) })
  const next = FakeWebSocket.instances.at(-1)

  if (!next) throw new Error("no reconnect socket")
  act(() => next.open())
  await settle()

  return next
}

/** The page's own complete read of active rules, as the Overview asks for it. */
async function readActiveRules() {
  const startedAt = performance.now()
  const rows = await getAllMitigations({ status: ["active", "escalated", "withdrawing"] })

  return { mitigations: rows, askedAt: 0, receivedAt: performance.now(), requestedAt: startedAt }
}

describe("WebSocketProvider server frames", () => {
  beforeEach(() => {
    FakeWebSocket.instances = []
    fetches.clear()
    liveRules = { mitigations: [] }
    liveRulesReader = null
    preferences = { muted_events: [], quiet_hours_start: null, quiet_hours_end: null }
    controller.route("GET", "/v1/preferences", () => json(preferences))
    controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: "credentials" }))
    vi.stubGlobal("WebSocket", FakeWebSocket)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it("keeps HTTP data polling when the origin cannot establish a feed", async () => {
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [], count: 0 }))
    controller.route("GET", "/v1/events", () => json({ events: [], count: 0 }))
    controller.route("GET", "/v1/stats", () => json({ active_mitigations: 0 }))
    controller.route("GET", "/v1/health", () => json({ status: "ok" }))
    controller.route("GET", "/v1/signal-groups", () => json({ groups: [], count: 0, has_more: false }))
    vi.useFakeTimers()
    const app = appWrapper({ withoutAuth: true })

    const { result } = renderHook(() => {
      const connection = useWebSocketContext()
      useMitigations()
      useEvents()
      useStats()
      useHealth()
      useSignalGroups()

      return connection
    }, {
      wrapper: ({ children }: { children: ReactNode }) => (
        <app.wrapper><WebSocketProvider>{children}<LivePanel /></WebSocketProvider></app.wrapper>
      ),
    })

    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    const socket = FakeWebSocket.instances[0]
    act(() => socket.onerror?.())
    expect(result.current.connectionState).toBe("polling")
    const word = screen.getByRole("button", { name: "Polling" })
    expect(word).toBeVisible()
    expect(screen.getByRole("status")).toHaveTextContent(/Next.js alone needs a WebSocket upgrade proxy/)
    fireEvent.click(word)
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.getByRole("dialog", { name: "Connection to the controller" })).toHaveTextContent(/Next.js alone needs a WebSocket upgrade proxy/)
    await act(async () => { await vi.advanceTimersByTimeAsync(5000) })

    for (const path of ["mitigations", "events", "stats", "health", "signal-groups"]) {
      expect(controller.calls("GET", `/v1/${path}`)).toHaveLength(2)
    }

    expect(toasts()).toEqual([])
  })

  it("times out a stalled handshake, then recovers through the same-origin feed", async () => {
    vi.useFakeTimers()
    // The provider polls health like the rest of the shell: answer the first read, then hold the next.
    const health = deferred<Response>()
    let reads = 0
    controller.route("GET", "/v1/health", () => reads++ === 0 ? json({ status: "ok" }) : health.promise)
    controller.route("GET", "/v1/health/detail", () => health.promise)
    const app = appWrapper({ withoutAuth: true })

    const { result } = renderHook(() => useWebSocketContext(), {
      wrapper: ({ children }: { children: ReactNode }) => (
        <app.wrapper><WebSocketProvider>{children}<LivePanel /></WebSocketProvider></app.wrapper>
      ),
    })

    const socket = FakeWebSocket.instances[0]
    expect(socket.url).toBe(`ws://${window.location.host}/v1/ws/feed`)
    act(() => result.current.connect())
    expect(FakeWebSocket.instances).toHaveLength(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(result.current.connectionState).toBe("polling")
    expect(socket.readyState).toBe(3)
    await act(async () => { await vi.advanceTimersByTimeAsync(6000) })
    expect(FakeWebSocket.instances).toHaveLength(2)
    act(() => FakeWebSocket.instances[1].open())
    expect(result.current.isConnected).toBe(true)
    // Live also needs a recent API response; the last one here is 16 seconds old.
    expect(screen.getByRole("button", { name: "Stale" })).toBeVisible()
    await act(async () => {
      health.resolve(json({ status: "ok" }))
      await vi.advanceTimersByTimeAsync(0)
    })
    fireEvent.click(screen.getByRole("button", { name: "Connected" }))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.getByRole("dialog", { name: "Connection to the controller" })).toHaveTextContent(/The page also asks every 5 seconds/)
  })

  it.each(["none", "mtls"])("does not request session preferences in %s mode", async (mode) => {
    controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: mode }))
    const app = appWrapper({ withoutAuth: true })
    renderHook(() => useWebSocketContext(), {
      wrapper: ({ children }: { children: ReactNode }) => <app.wrapper><WebSocketProvider>{children}</WebSocketProvider></app.wrapper>,
    })
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(1))
    await settle()
    expect(controller.calls("GET", "/v1/preferences")).toHaveLength(0)
  })

  it("keeps reconnecting through a long outage, 30 seconds apart at most, then refreshes once without toasts", async () => {
    const { result, socket, preferenceReads } = await mountProvider()
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(1)
    act(() => socket.close())
    const waits: number[] = []

    for (let attempt = 0; attempt < 40; attempt++) {
      const before = FakeWebSocket.instances.length
      let waited = 0

      while (FakeWebSocket.instances.length === before && waited < 120) {
        await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
        waited++
      }

      waits.push(waited)
      expect(openSockets()).toHaveLength(1)
      act(() => FakeWebSocket.instances.at(-1)?.onerror?.())
    }

    expect(waits.slice(0, 11)).toEqual([6, 9, 12, 15, 18, 21, 24, 27, 30, 30, 30])
    expect(new Set(waits.slice(9))).toEqual(new Set([30]))
    expect(result.current.connectionState).toBe("polling")

    await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
    fetches.clear()
    act(() => FakeWebSocket.instances.at(-1)?.open())
    await act(async () => { await vi.advanceTimersByTimeAsync(100) })
    expect(result.current.connectionState).toBe("connected")
    expect(invalidatedKeys(preferenceReads)).toEqual(cacheKeys.slice(0, 10))
    expect([...fetches.values()].every((count) => count === 1)).toBe(true)
    expect(toasts()).toEqual([])
  })

  it("does not refresh when StrictMode remounts before the feed opens", async () => {
    controller.route("GET", "/v1/auth/me", () => json({ operator_id: "a", username: "alice", role: "admin" }))
    renderApp(<WebSocketProvider><CacheProbe swrKey="stats" /></WebSocketProvider>, { reactStrictMode: true })
    await waitFor(() => expect(fetches.get('"stats"')).toBeGreaterThan(0))
    await settle()
    expect(openSockets()).toHaveLength(1)
    fetches.clear()
    act(() => openSockets()[0].open())
    await settle()
    expect(fetches.size).toBe(0)
  })

  it("keeps backing off when a feed opens and drops at once", async () => {
    const { socket } = await mountProvider()
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    act(() => socket.close())

    for (let attempt = 0; attempt < 12; attempt++) {
      await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
      act(() => FakeWebSocket.instances.at(-1)?.open())
      act(() => FakeWebSocket.instances.at(-1)?.close())
    }

    const attempts = FakeWebSocket.instances.length
    await act(async () => { await vi.advanceTimersByTimeAsync(26_000) })
    expect(FakeWebSocket.instances).toHaveLength(attempts)
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000) })
    expect(FakeWebSocket.instances).toHaveLength(attempts + 1)

    // A feed that stayed up starts over from the shortest delay.
    act(() => FakeWebSocket.instances.at(-1)?.open())
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000) })
    act(() => FakeWebSocket.instances.at(-1)?.close())
    await act(async () => { await vi.advanceTimersByTimeAsync(3_000) })
    expect(FakeWebSocket.instances).toHaveLength(attempts + 2)
  })

  it("stays disconnected after an explicit disconnect until connect is called", async () => {
    const { result, socket } = await mountProvider()
    vi.useFakeTimers()
    act(() => result.current.disconnect())
    expect(socket.readyState).toBe(3)
    await act(async () => { await vi.advanceTimersByTimeAsync(600_000) })
    act(() => { document.dispatchEvent(new Event("visibilitychange")) })
    await act(async () => { await vi.advanceTimersByTimeAsync(600_000) })
    expect(FakeWebSocket.instances).toHaveLength(1)
    expect(result.current.connectionState).toBe("polling")

    act(() => result.current.connect())
    expect(FakeWebSocket.instances).toHaveLength(2)
    act(() => FakeWebSocket.instances[1].open())
    expect(result.current.connectionState).toBe("connected")
  })

  it("cancels a pending reconnect on disconnect", async () => {
    const { result, socket } = await mountProvider()
    vi.useFakeTimers()
    act(() => socket.close())
    act(() => result.current.disconnect())
    await act(async () => { await vi.advanceTimersByTimeAsync(600_000) })
    expect(FakeWebSocket.instances).toHaveLength(1)
  })

  it("opens no sockets while hidden and one when shown", async () => {
    const { socket } = await mountProvider()
    vi.useFakeTimers()
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true)
    act(() => socket.close())
    await act(async () => { await vi.advanceTimersByTimeAsync(600_000) })
    expect(FakeWebSocket.instances).toHaveLength(1)

    hidden.mockReturnValue(false)
    act(() => { document.dispatchEvent(new Event("visibilitychange")) })
    act(() => { document.dispatchEvent(new Event("visibilitychange")) })
    expect(FakeWebSocket.instances).toHaveLength(2)
    expect(openSockets()).toHaveLength(1)
  })

  it("stops when the session ends, although a refused upgrade looks like an outage", async () => {
    // One panel polls an authenticated route.
    function Poll() {
      useStats()

      return null
    }

    vi.useFakeTimers()
    controller.route("GET", "/v1/auth/me", () => json({ operator_id: "a", username: "alice", role: "admin" }))
    controller.route("GET", "/v1/stats", () => json({ active_mitigations: 0 }))
    const { router } = renderApp(<RequireAuth><WebSocketProvider><Poll /></WebSocketProvider></RequireAuth>)
    await act(async () => { await vi.advanceTimersByTimeAsync(100) })
    expect(FakeWebSocket.instances).toHaveLength(1)
    act(() => FakeWebSocket.instances[0].open())

    const ended = () => json({ code: "session_ended", error: "session ended" }, 401)
    controller.route("GET", "/v1/auth/me", ended)
    controller.route("GET", "/v1/stats", ended)
    act(() => FakeWebSocket.instances[0].close())

    // Every upgrade is now refused; the browser reports only an error.
    for (let second = 0; second < 30; second++) {
      await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
      act(() => FakeWebSocket.instances.at(-1)?.onerror?.())
    }

    expect(router.push).toHaveBeenCalledWith("/login")
    const attempts = FakeWebSocket.instances.length
    expect(attempts).toBeLessThanOrEqual(3)
    await act(async () => { await vi.advanceTimersByTimeAsync(600_000) })
    expect(FakeWebSocket.instances).toHaveLength(attempts)
  })

  it("ignores retired sockets and cancels retry work when unmounted", async () => {
    const { result, socket, unmount } = await mountProvider()
    vi.useFakeTimers()
    const oldClose = socket.onclose
    act(() => socket.close())
    await act(async () => { await vi.advanceTimersByTimeAsync(6000) })
    const current = FakeWebSocket.instances[1]
    act(() => current.open())
    act(() => oldClose?.())
    expect(result.current.connectionState).toBe("connected")
    act(() => current.close())
    unmount()
    await act(async () => { await vi.advanceTimersByTimeAsync(60000) })
    expect(FakeWebSocket.instances).toHaveLength(2)
  })

  it.each<[WsMessage, string | null]>([
    [{ type: "mitigation_created", mitigation }, "Rule added: 203.0.113.10UDP flood, Limit 8 Mbps"],
    // Each further report of an attack extends its rule, so that is no news.
    [{ type: "mitigation_updated", mitigation }, null],
    [{ type: "mitigation_expired", mitigation_id: mitigation.mitigation_id }, "Rule expired"],
    [{ type: "mitigation_withdrawn", mitigation_id: mitigation.mitigation_id }, "Rule withdrawn"],
  ])("refreshes mitigation caches for %j", async (frame, text) => {
    const { socket, result, preferenceReads } = await mountProvider()
    act(() => socket.receive(frame))
    await settle()

    expect(result.current.lastMessage).toEqual(frame)
    expect(invalidatedKeys(preferenceReads)).toEqual([cacheKeys[0], cacheKeys[1], "stats", "live-rules"])
    expect(toasts().map((item) => [item.getAttribute("data-type"), item.textContent?.replaceAll("\u00a0", " ")])).toEqual(text ? [["info", text]] : [])
  })

  it("has one line for the news about all rules, with the address of a rule that ended", async () => {
    const { socket } = await mountProvider({ mitigations: [mitigation] })
    act(() => socket.receive({ type: "mitigation_created", mitigation: { ...mitigation, victim_ip: "203.0.113.11" } }))
    act(() => socket.receive({ type: "mitigation_withdrawn", mitigation_id: mitigation.mitigation_id }))
    await settle()
    expect(toasts().map((item) => item.textContent)).toEqual(["Rule withdrawn: 203.0.113.10"])
  })

  it("does not take an answer from before a change for the news of it", async () => {
    const { socket } = await mountProvider()
    const slow = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => (controller.calls("GET", "/v1/mitigations").length > 1 ? json({ mitigations: [mitigation], count: 1, next_cursor: null, has_more: false }) : slow.promise))
    const before = getMitigations()
    act(() => socket.receive({ type: "mitigation_created", mitigation }))
    await expect(getMitigations()).resolves.toMatchObject({ count: 1 })
    slow.resolve(json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
    await expect(before).resolves.toMatchObject({ count: 0 })
  })

  it("shows no toast for a rule while the page itself shows the rules", async () => {
    const { socket, result } = await mountProvider()
    const page = document.createElement("div")
    document.body.append(page)
    page.dataset.showsRules = ""
    act(() => socket.receive({ type: "mitigation_created", mitigation }))
    await settle()
    page.remove()
    expect(result.current.lastMessage).toMatchObject({ type: "mitigation_created" })
    expect(toasts()).toEqual([])
  })

  it("refreshes paginated mitigation reads through the shared cache on mutations and resync", async () => {
    controller.route("GET", "/v1/mitigations", () => json({
      mitigations: controller.calls("GET", "/v1/mitigations").length > 1 ? [mitigation] : [],
      count: 0, next_cursor: null, has_more: false,
    }))
    const app = appWrapper({ withoutAuth: true })

    const { result } = renderHook(() => useMitigations({ limit: 20 }), {
      wrapper: ({ children }: { children: ReactNode }) => (
        <app.wrapper><SWRConfig value={{ dedupingInterval: 2000 }}><WebSocketProvider>{children}</WebSocketProvider></SWRConfig></app.wrapper>
      ),
    })

    await waitFor(() => expect(result.current.data?.mitigations).toHaveLength(0))
    const socket = FakeWebSocket.instances[0]
    act(() => socket.open())
    act(() => socket.receive({ type: "mitigation_created", mitigation }))
    await waitFor(() => expect(result.current.data?.mitigations).toHaveLength(1))
    expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2)
    act(() => socket.receive({ type: "resync_required" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(3))
  })

  it("keeps a shown pending withdrawal after a mitigation_updated refresh", async () => {
    const pendingWithdrawal = {
      requested_at: "2026-10-18T00:01:00Z",
      operation_id: "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
      actor: "alice",
      reason: "false positive",
    }

    const pendingMitigation = { ...mitigation, withdrawal_pending: pendingWithdrawal }
    controller.route("GET", "/v1/mitigations", () => json({
      mitigations: [pendingMitigation],
      count: 1,
      next_cursor: null,
      has_more: false,
    }))
    const app = appWrapper({ withoutAuth: true })

    const { result } = renderHook(() => useMitigations({ limit: 20 }), {
      wrapper: ({ children }: { children: ReactNode }) => (
        <app.wrapper><SWRConfig value={{ dedupingInterval: 2000 }}><WebSocketProvider>{children}</WebSocketProvider></SWRConfig></app.wrapper>
      ),
    })

    await waitFor(() => expect(result.current.data?.mitigations).toHaveLength(1))
    const socket = FakeWebSocket.instances[0]
    act(() => socket.open())
    act(() => socket.receive({ type: "mitigation_updated", mitigation }))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2))
    expect(result.current.data?.mitigations[0].withdrawal_pending).toEqual(pendingWithdrawal)
  })

  it("applies a changed display zone to the next frame without reconnecting", async () => {
    preferences = { muted_events: [], quiet_hours_start: 22, quiet_hours_end: 2 }
    const app = appWrapper({ withoutAuth: true })
    const { result } = renderHook(useTimeZone, {
      wrapper: ({ children }) => <app.wrapper><TimeZoneProvider><WebSocketProvider>{children}</WebSocketProvider></TimeZoneProvider></app.wrapper>,
    })
    const socket = FakeWebSocket.instances[0]
    act(() => socket.open())
    await waitFor(() => expect(controller.calls("GET", "/v1/preferences")).toHaveLength(1))
    await settle()
    vi.useFakeTimers({ now: Date.parse("2026-01-02T03:30:00Z") })
    try {
      act(() => result.current.setTimeZone("America/New_York"))
      act(() => socket.receive({ type: "mitigation_expired", mitigation_id: mitigation.mitigation_id }))
      expect(toasts()).toHaveLength(0)
      act(() => result.current.setTimeZone("UTC"))
      act(() => socket.receive({ type: "mitigation_expired", mitigation_id: mitigation.mitigation_id }))
      expect(toasts()[0]).toHaveTextContent("Rule expired")
      expect(openSockets()).toEqual([socket])
    } finally {
      localStorage.clear()
    }
  })

  it("ignores a frame type from a newer controller without an error", async () => {
    const { socket, preferenceReads } = await mountProvider()
    const errors = vi.spyOn(console, "error").mockImplementation(() => {})
    try {
      act(() => socket.onmessage?.(new MessageEvent("message", { data: JSON.stringify({ type: "future_frame", detail: 1 }) })))
      await settle()
      expect(errors).not.toHaveBeenCalled()
      expect(invalidatedKeys(preferenceReads)).toEqual([])
      expect(toasts()).toEqual([])
    } finally {
      errors.mockRestore()
    }
  })

  it("refreshes live caches after a payload-free resync frame", async () => {
    const { socket, preferenceReads } = await mountProvider()
    act(() => socket.receive({ type: "resync_required" }))
    await settle()

    expect(invalidatedKeys(preferenceReads)).toEqual(cacheKeys.slice(0, 10))
    const toast = await screen.findByText("Some live updates were missed, so all is read again")
    expect(toast.closest("[data-slot='toast']")).toHaveAttribute("data-type", "info")
  })

  it("toasts an incident open and resolve, and stays silent when a cause clears", async () => {
    const { socket, preferenceReads } = await mountProvider()

    const incident = testIncident({ causes: ["reconciliation_failing", "speaker_observation"] })

    const healthReads = () => fetches.get(JSON.stringify("health-detail")) ?? 0

    act(() => socket.receive({ type: "operations_incident", incident }))
    await settle()
    expect(invalidatedKeys(preferenceReads)).toEqual(["health-detail"])
    const opened = await screen.findByText("Controller incident open")
    expect(opened.closest("[data-slot='toast']")).toHaveAttribute("data-type", "warning")

    fetches.clear()
    act(() => socket.receive({ type: "operations_incident", incident: { ...incident, causes: ["speaker_observation"] } }))
    await waitFor(() => expect(healthReads()).toBeGreaterThan(0))
    expect(toasts()).toHaveLength(1)

    // Opening a detector incident raises its own toast without replacing the controller toast.
    const detector = testIncident({ incident_id: "det-1", kind: "detector", causes: ["detector_silent"] })
    act(() => socket.receive({ type: "operations_incident", incident: detector }))
    await screen.findByText("Detector incident open")
    expect(toasts()).toHaveLength(2)

    fetches.clear()
    act(() => socket.receive({ type: "operations_incident", incident: { ...incident, status: "resolved", causes: ["speaker_observation"], resolved_at: "2026-12-21T02:10:00Z" } }))
    await waitFor(() => expect(healthReads()).toBeGreaterThan(0))
    const resolved = await screen.findByText("Controller incident resolved")
    expect(resolved.closest("[data-slot='toast']")).toHaveAttribute("data-type", "success")
    // Resolving controller replaces only the controller toast and leaves the detector toast intact.
    expect(screen.queryByText("Controller incident open")).not.toBeInTheDocument()
    expect(screen.getByText("Detector incident open")).toBeInTheDocument()
    expect(toasts()).toHaveLength(2)
  })

  it("refreshes health without raising a second toast on router session detail updates or unknown causes", async () => {
    const { socket } = await mountProvider()
    const healthReads = () => fetches.get(JSON.stringify("health-detail")) ?? 0

    const opened = testIncident({
      incident_id: "router-1",
      causes: ["router_session_down"],
      detail: "Router sessions at test: 1 down (192.0.2.1 (edge-1))",
    })
    act(() => socket.receive({ type: "operations_incident", incident: opened }))
    await screen.findByText("Controller incident open")
    expect(screen.getByText("test: router session down")).toBeInTheDocument()
    expect(toasts()).toHaveLength(1)

    fetches.clear()
    act(() => socket.receive({
      type: "operations_incident",
      incident: {
        ...opened,
        detail: "Router sessions at test: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)",
      },
    }))
    await waitFor(() => expect(healthReads()).toBeGreaterThan(0))
    expect(toasts()).toHaveLength(1)

    // Unknown future cause from a newer controller on the wire must not crash the handler.
    act(() => {
      socket.onmessage?.(new MessageEvent("message", {
        data: JSON.stringify({
          type: "operations_incident",
          incident: { ...opened, incident_id: "future-1", causes: ["future_cause"] },
        }),
      }))
    })
    await screen.findByText("test: future_cause")
  })

  it.each<[string, WsMessage]>([
    ["diversion_updated", diversionFrame],
    ["scrubber_updated", scrubberFrame],
  ])("refreshes scrubber resources for %s without changing ordinary mitigation state", async (_type, frame) => {
    const { socket, preferenceReads } = await mountProvider()

    act(() => socket.receive(frame))
    await settle()
    expect(invalidatedKeys(preferenceReads)).toEqual(["scrubber-profiles", "scrubber-diversions"])
    expect(toasts()).toEqual([])
  })

  it.each([
    [{ type: "mitigation_created", mitigation }, "mitigation.created"],
    [{ type: "mitigation_expired", mitigation_id: mitigation.mitigation_id }, "mitigation.expired"],
    [{ type: "resync_required" }, "config.reloaded"],
  ] as const)("keeps refresh active when notifications are muted: %j", async (frame, mutedEvent) => {
    preferences = { ...preferences, muted_events: [mutedEvent] }
    const { socket, preferenceReads } = await mountProvider()
    act(() => socket.receive(frame))
    await settle()

    expect(invalidatedKeys(preferenceReads).length).toBeGreaterThan(0)
    expect(toasts()).toEqual([])
  })
})

describe("WebSocketProvider reconnect summary", () => {
  beforeEach(() => {
    FakeWebSocket.instances = []
    fetches.clear()
    liveRules = { mitigations: [] }
    liveRulesReader = null
    preferences = { muted_events: [], quiet_hours_start: null, quiet_hours_end: null }
    controller.route("GET", "/v1/preferences", () => json(preferences))
    controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: "credentials" }))
    vi.stubGlobal("WebSocket", FakeWebSocket)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it("sums up added and ended rules once after a reconnect, with a link to Rules", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a"), rule("b")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRules = { mitigations: [rule("b"), rule("c"), rule("d"), rule("e")] } })

    const shown = toasts()
    expect(shown).toHaveLength(1)
    expect(shown[0]).toHaveTextContent("While the connection was lost: 3 rules added, 1 ended.")
    expect(within(shown[0]).getByRole("link", { name: "Rules" })).toHaveAttribute("href", "/mitigations")
    expect(screen.getAllByText("While the connection was lost: 3 rules added, 1 ended.")).toHaveLength(1)
    expect(screen.queryAllByRole("alert")).toHaveLength(0)
    // One read for the reconnect, not one more from the summary.
    expect(fetches.get('"live-rules"')).toBe(1)
  })

  it("takes the before snapshot at the drop, not at the reconnect", async () => {
    const { socket, mutate } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    act(() => socket.close())
    // Polling goes on during the gap and updates the cache before the reconnect.
    liveRules = { mitigations: [rule("a"), rule("b")] }
    await act(async () => { await mutate("live-rules") })
    await settle()
    expect(toasts()).toEqual([])
    liveRules = { mitigations: [rule("a"), rule("b"), rule("c")] }
    await act(async () => { await vi.advanceTimersByTimeAsync(3000) })
    act(() => FakeWebSocket.instances.at(-1)?.open())
    await settle()

    expect(toasts()[0]).toHaveTextContent("While the connection was lost: 2 rules added.")
  })

  it("gives no numbers when the last answer before the gap is old", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")], receivedAt: -60_000 })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRules = { mitigations: [rule("a"), rule("b")] } })

    expect(toasts()[0]).toHaveTextContent("Rules may have changed while the connection was lost.")
    expect(toasts()[0]).not.toHaveTextContent("added")
  })

  it("does not count a failed answer as an empty rule list", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a"), rule("b")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRulesReader = () => { throw new Error("controller unavailable") } })

    expect(toasts()).toHaveLength(1)
    expect(toasts()[0]).toHaveTextContent("Rules may have changed while the connection was lost.")
    expect(toasts()[0]).not.toHaveTextContent("ended")
  })

  it("follows every page of the answer after a reconnect", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    controller.route("GET", "/v1/mitigations", ({ query }) => query.get("cursor") === "next"
      ? json({ mitigations: [rule("b"), rule("c")], count: 2, next_cursor: null, has_more: false })
      : json({ mitigations: [rule("a"), rule("b")], count: 2, next_cursor: "next", has_more: true }))
    liveRulesReader = readActiveRules

    await reconnectWith(socket)
    expect(toasts()[0]).toHaveTextContent("While the connection was lost: 2 rules added.")
    expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2)
  })

  it("gives no numbers for a cut rule list", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [rule("a"), rule("b")], count: 2, next_cursor: null, has_more: true }))
    liveRulesReader = readActiveRules

    await reconnectWith(socket)
    expect(toasts()[0]).toHaveTextContent("Rules may have changed while the connection was lost.")
    expect(toasts()[0]).not.toHaveTextContent("added")
  })

  it("ignores an answer that was requested before the reconnect", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    const staleAt = performance.now() - 60_000

    await reconnectWith(socket, () => {
      liveRulesReader = () => ({ mitigations: [rule("b")], askedAt: 0, receivedAt: staleAt, requestedAt: staleAt })
    })

    expect(toasts()[0]).toHaveTextContent("Rules may have changed while the connection was lost.")
    expect(toasts()[0]).not.toHaveTextContent("added")
  })

  it("shows nothing on the first connection after loading", async () => {
    liveRules = { mitigations: [rule("a")] }
    const app = appWrapper({ withoutAuth: true })
    const hook = renderHook(() => useWebSocketContext(), {
      wrapper: ({ children }: { children: ReactNode }) => (
        <app.wrapper>
          <WebSocketProvider>
            {probedKeys.map((key) => <CacheProbe key={JSON.stringify(key)} swrKey={key} />)}
            {children}
          </WebSocketProvider>
        </app.wrapper>
      ),
    })
    await waitFor(() => expect(fetches.size).toBe(probedKeys.length))
    await waitFor(() => expect(controller.calls("GET", "/v1/preferences")).toHaveLength(1))
    await settle()
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    const first = FakeWebSocket.instances[0]
    act(() => first.onerror?.())
    liveRules = { mitigations: [] }
    await act(async () => { await vi.advanceTimersByTimeAsync(3000) })
    act(() => FakeWebSocket.instances.at(-1)?.open())
    await settle()

    expect(hook.result.current.connectionState).toBe("connected")
    expect(toasts()).toEqual([])
  })

  it("shows nothing for a short flap without rule changes", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket)
    expect(toasts()).toEqual([])
  })

  it("coalesces several gaps in a row into one message", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    const held = deferred<object>()
    let reads = 0
    liveRulesReader = async () => {
      reads++

      return reads === 1 ? held.promise : { mitigations: [rule("a"), rule("b"), rule("c")] }
    }

    act(() => socket.close())
    await act(async () => { await vi.advanceTimersByTimeAsync(3000) })
    const second = FakeWebSocket.instances.at(-1)!
    act(() => second.open())
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    // The feed drops again before its first answer arrives.
    act(() => second.close())
    await act(async () => { await vi.advanceTimersByTimeAsync(6000) })
    held.resolve({ mitigations: [rule("a"), rule("b")] })
    await settle()
    expect(toasts()).toEqual([])
    const third = FakeWebSocket.instances.at(-1)!
    act(() => third.open())
    await settle()

    expect(toasts()).toHaveLength(1)
    expect(toasts()[0]).toHaveTextContent("While the connection was lost: 2 rules added.")
  })

  it("treats resync_required as a gap and compares against the cache before its refresh", async () => {
    preferences = { ...preferences, muted_events: ["config.reloaded"] }
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    liveRules = { mitigations: [rule("b")] }
    act(() => socket.receive({ type: "resync_required" }))
    await settle()

    expect(toasts()).toHaveLength(1)
    expect(toasts()[0]).toHaveTextContent("While the connection was lost: 1 rule added, 1 ended.")
  })

  it.each([
    [["mitigation.created"], "While the connection was lost: 1 rule ended."],
    [["mitigation.withdrawn", "mitigation.expired"], "While the connection was lost: 1 rule added."],
    [["mitigation.created", "mitigation.withdrawn", "mitigation.expired"], null],
  ] as const)("applies muted rule types to each part of the summary: %j", async (muted, expected) => {
    preferences = { ...preferences, muted_events: [...muted] }
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRules = { mitigations: [rule("b")] } })
    if (!expected) {
      expect(toasts()).toEqual([])

      return
    }
    expect(toasts()).toHaveLength(1)
    expect(toasts()[0]).toHaveTextContent(expected)
  })

  it("lets critical added rules through quiet hours and keeps ended rules silent there", async () => {
    preferences = { ...preferences, quiet_hours_start: 22, quiet_hours_end: 2 }
    const { socket } = await mountProvider({ mitigations: [rule("a"), rule("b")] })
    vi.useFakeTimers({ now: Date.parse("2026-01-02T23:30:00Z") })
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRules = { mitigations: [rule("b"), rule("c"), rule("d")] } })
    expect(toasts()[0]).toHaveTextContent("While the connection was lost: 2 rules added.")
    expect(toasts()[0]).not.toHaveTextContent("ended")
  })

  it("stays silent during quiet hours when only ended rules changed", async () => {
    preferences = { ...preferences, quiet_hours_start: 22, quiet_hours_end: 2 }
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers({ now: Date.parse("2026-01-02T23:30:00Z") })
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRules = { mitigations: [] } })
    expect(toasts()).toEqual([])
  })

  it("stays silent where a page shows the rules", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)
    const page = document.createElement("div")
    document.body.append(page)
    page.dataset.showsRules = ""
    await reconnectWith(socket, () => { liveRules = { mitigations: [rule("b")] } })
    page.remove()
    expect(toasts()).toEqual([])
  })

  it("stays silent on the wall", async () => {
    const { socket } = await mountProvider({ mitigations: [rule("a")] }, { quiet: true })
    vi.useFakeTimers()
    vi.spyOn(Math, "random").mockReturnValue(0)

    await reconnectWith(socket, () => { liveRules = { mitigations: [rule("b")] } })
    expect(toasts()).toEqual([])
  })
})

function RuleListReadout() {
  const live = useSWR<{ mitigations: { victim_ip: string }[] }>("live-rules", async () => {
    const startedAt = performance.now()
    const rows = await getAllMitigations({ status: ["active", "escalated", "withdrawing"] })

    return { mitigations: rows, askedAt: 0, requestedAt: startedAt, receivedAt: performance.now() }
  }, { refreshInterval: 0, revalidateOnFocus: false })
  const list = useSWR<{ mitigations: { victim_ip: string }[] }>(
    ["mitigations", JSON.stringify({ limit: 20 })],
    async () => getMitigations({ limit: 20 }),
    { refreshInterval: 0, revalidateOnFocus: false }
  )
  const stats = useSWR("stats", getStats, { refreshInterval: 0, revalidateOnFocus: false })

  return (
    <div>
      <output data-testid="live-rules">{live.data?.mitigations.map((row) => row.victim_ip).join(",")}</output>
      <output data-testid="mitigation-list">{list.data?.mitigations.map((row) => row.victim_ip).join(",")}</output>
      <output data-testid="stats">{stats.data?.total_active ?? "loading"}</output>
    </div>
  )
}

async function mountRuleReadout() {
  const app = appWrapper({ withoutAuth: true })

  const hook = renderHook(() => useWebSocketContext(), {
    wrapper: ({ children }: { children: ReactNode }) => (
      <app.wrapper>
        <WebSocketProvider>
          <RuleListReadout />
          {children}
        </WebSocketProvider>
      </app.wrapper>
    ),
  })
  const socket = FakeWebSocket.instances[0]

  if (!socket) throw new Error("provider did not open a WebSocket")
  act(() => socket.open())
  await waitFor(() => expect(controller.calls("GET", "/v1/preferences")).toHaveLength(1))
  await waitFor(() => expect(screen.getByTestId("live-rules").textContent).toBe("198.51.100.1"))
  await waitFor(() => expect(screen.getByTestId("mitigation-list").textContent).toBe("198.51.100.1"))
  await waitFor(() => expect(screen.getByTestId("stats").textContent).toBe("1"))
  await settle()

  return { socket, result: hook.result, unmount: hook.unmount }
}

function EventReadout() {
  useSWR("scrubber-profiles", getScrubbers, { refreshInterval: 0 })
  useSWR("scrubber-diversions", getDiversions, { refreshInterval: 0 })
  useSWR("health-detail", getHealthDetail, { refreshInterval: 0 })
  useSWR("stats", getStats, { refreshInterval: 0 })

  return null
}

async function mountEventReadout() {
  const app = appWrapper({ withoutAuth: true })

  renderHook(() => useWebSocketContext(), {
    wrapper: ({ children }: { children: ReactNode }) => (
      <app.wrapper>
        <WebSocketProvider quiet>
          <EventReadout />
          {children}
        </WebSocketProvider>
      </app.wrapper>
    ),
  })
  const socket = FakeWebSocket.instances[0]

  if (!socket) throw new Error("provider did not open a WebSocket")
  act(() => socket.open())
  await waitFor(() => expect(controller.calls("GET", "/v1/preferences")).toHaveLength(1))
  await waitFor(() => expect(controller.calls("GET", "/v1/scrubbers")).toHaveLength(1))
  await waitFor(() => expect(controller.calls("GET", "/v1/diversions")).toHaveLength(1))
  await waitFor(() => expect(controller.calls("GET", "/v1/health/detail")).toHaveLength(1))
  await settle()

  return socket
}

describe("WebSocketProvider coalesces live refreshes", () => {
  beforeEach(() => {
    FakeWebSocket.instances = []
    preferences = { muted_events: [], quiet_hours_start: null, quiet_hours_end: null }
    controller.route("GET", "/v1/preferences", () => json(preferences))
    controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: "credentials" }))
    vi.stubGlobal("WebSocket", FakeWebSocket)
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it("refreshes 1,000 rule messages in 10 seconds once at a time and after the last one", async () => {
    let rows = [{ ...mitigation, victim_ip: "198.51.100.1" }]
    let delayed = false
    const starts = { live: [] as number[], list: [] as number[], stats: [] as number[] }

    controller.route("GET", "/v1/mitigations", ({ query }) => {
      const kind = query.get("status") ? "live" : "list"

      if (delayed) starts[kind].push(performance.now())
      const body = json({ mitigations: rows, count: rows.length, next_cursor: null, has_more: false })

      if (!delayed) return body

      const response = Promise.withResolvers<Response>()
      setTimeout(() => response.resolve(body), 300)

      return response.promise
    })
    controller.route("GET", "/v1/stats", () => {
      if (delayed) starts.stats.push(performance.now())
      const body = json({ total_active: rows.length, total_mitigations: rows.length, total_events: 0, pops: [] })

      if (!delayed) return body
      const response = Promise.withResolvers<Response>()
      setTimeout(() => response.resolve(body), 300)

      return response.promise
    })

    const { socket } = await mountRuleReadout()
    vi.useFakeTimers()
    delayed = true
    let lastMessageAt = 0
    let changedDuringStream = false

    for (let step = 0; step < 100; step++) {
      act(() => {
        for (let index = 0; index < 10; index++) {
          const n = step * 10 + index
          const row = { ...mitigation, mitigation_id: `rule-${n}`, victim_ip: `2001:db8::${n.toString(16)}` }

          rows = [row]
          socket.receive({ type: "mitigation_created", mitigation: row })
        }
      })
      lastMessageAt = performance.now()
      await act(async () => { await vi.advanceTimersByTimeAsync(100) })
      if (step % 5 === 4 && screen.getByTestId("live-rules").textContent !== "198.51.100.1") changedDuringStream = true
    }

    expect(changedDuringStream).toBe(true)
    await act(async () => { await vi.advanceTimersByTimeAsync(2000) })
    const last = "2001:db8::3e7"

    expect(screen.getByTestId("live-rules").textContent).toBe(last)
    expect(screen.getByTestId("mitigation-list").textContent).toBe(last)
    for (const list of [starts.live, starts.list, starts.stats]) {
      expect(list.length).toBeGreaterThan(0)
      expect(list.length).toBeLessThanOrEqual(15)
      expect(Math.max(...list)).toBeGreaterThan(lastMessageAt)
    }
  })

  it("reads once for a single rule message and nothing after it", async () => {
    let rows = [{ ...mitigation, victim_ip: "198.51.100.1" }]
    let armed = false
    const reads = { live: 0, list: 0, stats: 0 }

    controller.route("GET", "/v1/mitigations", ({ query }) => {
      if (armed) reads[query.get("status") ? "live" : "list"]++
      return json({ mitigations: rows, count: rows.length, next_cursor: null, has_more: false })
    })
    controller.route("GET", "/v1/stats", () => {
      if (armed) reads.stats++
      return json({ total_active: rows.length, total_mitigations: rows.length, total_events: 0, pops: [] })
    })

    const { socket } = await mountRuleReadout()
    vi.useFakeTimers()
    armed = true
    rows = [{ ...mitigation, victim_ip: "203.0.113.44" }]
    act(() => socket.receive({ type: "mitigation_created", mitigation: rows[0] }))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads).toEqual({ live: 1, list: 1, stats: 1 })
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000) })
    expect(reads).toEqual({ live: 1, list: 1, stats: 1 })
  })

  it("starts another read after 5 seconds when the first hangs, and drops its late answer", async () => {
    const held = deferred<Response>()
    let rows = [{ ...mitigation, victim_ip: "198.51.100.1" }]
    let armed = false
    let liveCalls = 0
    let secondStartedAt = 0

    controller.route("GET", "/v1/mitigations", ({ query }) => {
      const body = json({ mitigations: rows, count: rows.length, next_cursor: null, has_more: false })

      if (armed && query.get("status")) {
        liveCalls++
        if (liveCalls === 1) return held.promise
        secondStartedAt = performance.now()
      }
      return body
    })
    controller.route("GET", "/v1/stats", () => json({ total_active: rows.length, total_mitigations: rows.length, total_events: 0, pops: [] }))

    const { socket } = await mountRuleReadout()
    vi.useFakeTimers()
    armed = true
    rows = [{ ...mitigation, victim_ip: "198.51.100.2" }]
    act(() => socket.receive({ type: "mitigation_created", mitigation: rows[0] }))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(liveCalls).toBe(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
    rows = [{ ...mitigation, victim_ip: "198.51.100.3" }]
    act(() => socket.receive({ type: "mitigation_created", mitigation: rows[0] }))
    await act(async () => { await vi.advanceTimersByTimeAsync(3999) })
    expect(liveCalls).toBe(1)
    await act(async () => { await vi.advanceTimersByTimeAsync(1) })
    expect(liveCalls).toBe(2)
    expect(secondStartedAt).toBeGreaterThanOrEqual(5000)
    await settle()
    expect(screen.getByTestId("live-rules").textContent).toBe("198.51.100.3")
    held.resolve(json({ mitigations: [{ ...mitigation, victim_ip: "198.51.100.2" }], count: 1, next_cursor: null, has_more: false }))
    await act(async () => { await vi.advanceTimersByTimeAsync(100) })
    expect(screen.getByTestId("live-rules").textContent).toBe("198.51.100.3")
  })

  it("coalesces scrubber and health-detail refreshes while a read runs", async () => {
    let delayed = false
    const starts = { scrubber: [] as number[], diversion: [] as number[], health: [] as number[] }
    const delayedJson = (body: Response) => {
      if (!delayed) return body
      const response = Promise.withResolvers<Response>()
      setTimeout(() => response.resolve(body), 300)

      return response.promise
    }

    controller.route("GET", "/v1/scrubbers", () => {
      if (delayed) starts.scrubber.push(performance.now())
      return delayedJson(json({ profiles: {}, configuration: [], enabled: false }))
    })
    controller.route("GET", "/v1/diversions", () => {
      if (delayed) starts.diversion.push(performance.now())
      return delayedJson(json([]))
    })
    controller.route("GET", "/v1/health/detail", () => {
      if (delayed) starts.health.push(performance.now())
      return delayedJson(json({ status: "ok" }))
    })

    const socket = await mountEventReadout()
    vi.useFakeTimers()
    delayed = true
    const incident = testIncident()

    act(() => {
      for (let i = 0; i < 100; i++) {
        socket.receive(scrubberFrame)
        socket.receive(diversionFrame)
        socket.receive({ type: "operations_incident", incident })
      }
    })
    await act(async () => { await vi.advanceTimersByTimeAsync(3000) })
    for (const list of [starts.scrubber, starts.diversion, starts.health]) {
      expect(list).toEqual([0, 800])
    }
  })

  it("reads every feed again after 5 seconds instead of waiting for the read that hangs", async () => {
    let armed = false
    const calls = { stats: 0, scrubber: 0, diversion: 0, health: 0 }
    const hangFirst = (feed: keyof typeof calls, body: Response) => {
      if (!armed) return body
      calls[feed]++

      return calls[feed] === 1 ? new Promise<Response>(() => {}) : body
    }

    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", "/v1/stats", () => hangFirst("stats", json({ total_active: 1, total_mitigations: 1, total_events: 0, pops: [] })))
    controller.route("GET", "/v1/scrubbers", () => hangFirst("scrubber", json({ profiles: {}, configuration: [], enabled: false })))
    controller.route("GET", "/v1/diversions", () => hangFirst("diversion", json([])))
    controller.route("GET", "/v1/health/detail", () => hangFirst("health", json({ status: "ok" })))

    const socket = await mountEventReadout()
    vi.useFakeTimers()
    armed = true
    const incident = testIncident()
    const news = () => act(() => {
      socket.receive({ type: "mitigation_created", mitigation })
      socket.receive(scrubberFrame)
      socket.receive({ type: "operations_incident", incident })
    })

    news()
    await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
    news()
    await act(async () => { await vi.advanceTimersByTimeAsync(3999) })
    expect(calls).toEqual({ stats: 1, scrubber: 1, diversion: 1, health: 1 })
    await act(async () => { await vi.advanceTimersByTimeAsync(1) })
    expect(calls).toEqual({ stats: 2, scrubber: 2, diversion: 2, health: 2 })
  })

  it("waits for the tab to become visible before starting a queued refresh", async () => {
    const reads = { live: 0, list: 0, stats: 0 }
    let armed = false
    const rule = { ...mitigation, victim_ip: "198.51.100.1" }
    controller.route("GET", "/v1/mitigations", ({ query }) => {
      if (armed) reads[query.get("status") ? "live" : "list"]++

      return json({ mitigations: [rule], count: 1, next_cursor: null, has_more: false })
    })
    controller.route("GET", "/v1/stats", () => {
      if (armed) reads.stats++

      return json({ total_active: 1, total_mitigations: 1, total_events: 0, pops: [] })
    })

    const { socket } = await mountRuleReadout()
    vi.useFakeTimers()
    armed = true
    const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true)
    act(() => socket.receive({ type: "mitigation_created", mitigation: rule }))
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(reads).toEqual({ live: 0, list: 0, stats: 0 })
    hidden.mockReturnValue(false)
    act(() => { document.dispatchEvent(new Event("visibilitychange")) })
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads).toEqual({ live: 1, list: 1, stats: 1 })
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(reads).toEqual({ live: 1, list: 1, stats: 1 })
  })

  it.each(["disconnect", "hidden", "unmount"] as const)("leaves no refresh timer behind after %s", async (action) => {
    const reads = { live: 0 }
    const rule = { ...mitigation, victim_ip: "198.51.100.1" }
    controller.route("GET", "/v1/mitigations", ({ query }) => {
      if (query.get("status")) reads.live++

      return json({ mitigations: [rule], count: 1, next_cursor: null, has_more: false })
    })
    controller.route("GET", "/v1/stats", () => json({ total_active: 1, total_mitigations: 1, total_events: 0, pops: [] }))

    const { socket, result, unmount } = await mountRuleReadout()
    vi.useFakeTimers()
    reads.live = 0
    act(() => socket.receive({ type: "mitigation_created", mitigation: rule }))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(reads.live).toBe(1)
    act(() => socket.receive({ type: "mitigation_updated", mitigation: rule }))
    expect(reads.live).toBe(1)

    if (action === "disconnect") {
      act(() => result.current.disconnect())
    } else if (action === "unmount") {
      unmount()
    } else {
      const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true)
      act(() => { document.dispatchEvent(new Event("visibilitychange")) })
      await act(async () => { await vi.advanceTimersByTimeAsync(2000) })
      expect(reads.live).toBe(1)
      hidden.mockReturnValue(false)
      act(() => { document.dispatchEvent(new Event("visibilitychange")) })

      return
    }
    await act(async () => { await vi.advanceTimersByTimeAsync(2000) })
    expect(reads.live).toBe(1)
  })
})
