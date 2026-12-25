import { act, renderHook, waitFor } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import type { Event } from "@/lib/api"
import { MINUTE, rateNow } from "@/lib/attack-rates"
import { appWrapper, failure, json, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString()

const report = (id: string, ago: number, overrides: Partial<Event> = {}): Event => ({
  event_id: id, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at(-ago), ingested_at: at(-ago), victim_ip: "203.0.113.1", vector: "udp_flood",
  action: "ban", protocol: 17, bps: 5e9, pps: 1, top_dst_ports_json: "[]", confidence: 0.8, outcome: "mitigated", ...overrides,
})

const answer = (events: Event[], next_cursor: string | null = null) => json({ events, count: events.length, next_cursor, has_more: next_cursor !== null })
const reads = () => controller.calls("GET", "/v1/events").filter(({ query }) => !query.has("attack")).map(({ query }) => ({ cursor: query.get("cursor"), start: query.get("start") !== null }))

function show(windowMs = HOUR) {
  const app = appWrapper({ withoutAuth: true })

  return { ...renderHook(() => useAttackRates(windowMs), { wrapper: app.wrapper }), refresh: () => act(async () => { await app.handles.mutate()(() => true) }) }
}

afterEach(() => { vi.useRealTimers() })

describe("loading the reports", () => {
  it("reads page after page once, then only what is new, and drops no report between the two", async () => {
    controller.route("GET", "/v1/events", ({ query }) => (query.get("cursor") ? answer([report("c", 4000)]) : answer([report("a", 30), report("b", 60)], "next")))
    const { result, refresh } = show()
    await waitFor(() => expect(result.current.status).toBe("current"))
    expect(reads()).toEqual([{ cursor: null, start: false }, { cursor: "next", start: false }])
    expect(result.current).toMatchObject({ shortened: false })

    // The report that was read again got its outcome in the meantime.
    controller.route("GET", "/v1/events", () => answer([report("new", 12, { bps: 9e9 }), report("a", 30, { outcome: "extended" })]))
    await refresh()
    expect(reads().at(-1)).toEqual({ cursor: null, start: true })
    expect(result.current.page?.events.map(({ event_id, outcome }) => [event_id, outcome])).toEqual([["new", "mitigated"], ["a", "extended"], ["b", "mitigated"], ["c", "mitigated"]])
    expect(rateNow(result.current.attacks[0])).toBe(9e9)
  })

  it("measures the age of an answer with the clock of the controller", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    // The clock of this browser is an hour ahead.
    controller.route("GET", "/v1/events", () => new Response(JSON.stringify({ events: [], count: 0, next_cursor: null, has_more: false }), { headers: { date: new Date(Date.now() - HOUR).toUTCString() } }))
    const { result } = show()
    await waitFor(() => expect(result.current.status).toBe("current"))
    controller.route("GET", "/v1/events", () => failure(503))
    await act(() => vi.advanceTimersByTimeAsync(20_000))
    expect(result.current.status).toBe("stale")
  })

  it("keeps enough for a chart that ends at the last tick", async () => {
    // Nine seconds after a tick; the report at 3725 seconds is before the hour of this answer, but not before that of the tick.
    vi.useFakeTimers({ shouldAdvanceTime: true, now: Date.parse("2026-12-22T12:00:09Z") })
    controller.route("GET", "/v1/events", () => answer([report("a", 30), report("b", 3725), report("c", 3790)], "more"))
    const { result } = show()
    await waitFor(() => expect(result.current).toMatchObject({ status: "current", shortened: false }))
  })

  it("gives up after three pages and says how far back the reports go", async () => {
    let page = 0
    controller.route("GET", "/v1/events", ({ query }) => (query.has("attack") ? answer([]) : answer([report(`event-${page}`, 60 + page++ * 300)], `page-${page}`)))
    const { result } = show()
    await waitFor(() => expect(result.current.status).toBe("current"))
    expect(reads()).toHaveLength(3)
    expect(result.current.shortened).toBe(true)
    expect(result.current.span[1] - result.current.span[0]).toBeLessThan(12 * MINUTE)
  })

  it("begins again behind a gap, instead of joining reports that have others missing between them", async () => {
    controller.route("GET", "/v1/events", () => answer([report("old", 1500), report("before", 4000)]))
    const { result, refresh } = show()
    await waitFor(() => expect(result.current).toMatchObject({ status: "current", shortened: false }))
    let page = 0
    controller.route("GET", "/v1/events", ({ query }) => (query.has("attack") ? answer([]) : answer([report(`event-${page}`, 10 + page++ * 60)], `page-${page}`)))
    await refresh()
    expect(result.current.page?.events.map(({ event_id }) => event_id)).toEqual(["event-0", "event-1", "event-2"])
    expect(result.current.shortened).toBe(true)
  })

  it("does not take a failed read for no attacks", async () => {
    controller.route("GET", "/v1/events", () => failure(500))
    const { result } = show()
    await waitFor(() => expect(result.current.status).toBe("failed"))
    expect(result.current.page).toBeUndefined()
  })

  it("stops at the last answer when the controller is silent", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    controller.route("GET", "/v1/events", () => answer([report("a", 30), report("b", 4000)]))
    const { result } = show()
    await waitFor(() => expect(result.current.status).toBe("current"))
    controller.route("GET", "/v1/events", () => failure(500))
    await act(() => vi.advanceTimersByTimeAsync(5 * MINUTE))
    expect(result.current.status).toBe("stale")
    expect(Date.now() - result.current.span[1]).toBeGreaterThan(4 * MINUTE)
    expect(rateNow(result.current.attacks[0])).toBe(5e9)
  })
})
