import { act, cleanup, render } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import useSWR, { SWRConfig, useSWRConfig, type ScopedMutator } from "swr"
import { SWRProvider } from "@/components/swr-provider"
import { getHealth } from "@/lib/api"

function Probe({ name }: { name: string }) {
  useSWR(name, getHealth, { revalidateOnFocus: false })

  return null
}

function response(status: number, body: { code?: string; error: string }) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } })
}

describe("SWR provider error retry", () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    cleanup()
    vi.clearAllTimers()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  async function settle(ms = 0) {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
  }

  it("does not retry or log a coded 401 credential failure", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => response(401, {
      code: "authentication_required", error: "authentication required",
    }))

    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})
    vi.stubGlobal("fetch", fetchMock)

    render(<SWRProvider><Probe name="auth-coded" /></SWRProvider>)
    await settle()
    expect(fetchMock).toHaveBeenCalledTimes(1)

    await settle(60_000)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(errorLog).not.toHaveBeenCalled()
  })

  it.each([
    ["missing code", 401, { error: "authentication required" }],
    ["wrong code", 401, { code: "forbidden", error: "authentication required" }],
  ])("retries and logs a 401 with %s", async (_label, status, body) => {
    const fetchMock = vi.fn<typeof fetch>(async () => response(status, body))
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})
    vi.stubGlobal("fetch", fetchMock)

    render(<SWRProvider><Probe name={`auth-${_label}`} /></SWRProvider>)
    await settle()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(errorLog).toHaveBeenCalled()

    await settle(10_000)
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it("retries a coded 500 error with backoff", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => response(500, { code: "internal_error", error: "failed" }))
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})
    vi.stubGlobal("fetch", fetchMock)

    render(<SWRProvider><Probe name="server-error" /></SWRProvider>)
    await settle()
    expect(fetchMock).toHaveBeenCalledTimes(1)

    await settle(10_000)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(errorLog).toHaveBeenCalled()
  })
})

describe("SWR provider during an outage", () => {
  const second = 1_000
  const minute = 60 * second
  let calls: number[]
  let answer: () => Response | Promise<Response>
  let visibility: DocumentVisibilityState
  let mutate: ScopedMutator

  const down = () => response(503, { code: "storage_unavailable", error: "down" })
  const up = () => new Response(JSON.stringify({ status: "ok", version: "test" }), { status: 200 })

  beforeEach(() => {
    vi.useFakeTimers()
    vi.spyOn(console, "error").mockImplementation(() => {})
    // The longest jittered delay, so gaps between requests are exact.
    vi.spyOn(Math, "random").mockReturnValue(1)
    visibility = "visible"
    vi.spyOn(document, "visibilityState", "get").mockImplementation(() => visibility)
    calls = []
    answer = down
    vi.stubGlobal("fetch", async () => {
      calls.push(Date.now())

      return answer()
    })
  })

  afterEach(() => {
    cleanup()
    vi.clearAllTimers()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  function Panel({ refreshInterval = 5 * second, revalidateOnFocus = true }: { refreshInterval?: number; revalidateOnFocus?: boolean }) {
    const { data, error } = useSWR("panel", getHealth, { refreshInterval, revalidateOnFocus })
    mutate = useSWRConfig().mutate

    return <p>{error ? "failed" : data ? "loaded" : "no data"}</p>
  }

  /** The app's provider over a private cache, whose focus listeners use the fake clock. */
  function app(children: React.ReactNode, cache = new Map()) {
    return <SWRConfig value={{ provider: () => cache }}><SWRProvider>{children}</SWRProvider></SWRConfig>
  }

  async function advance(ms = 0) {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
  }

  async function show(state: DocumentVisibilityState) {
    visibility = state
    document.dispatchEvent(new Event("visibilitychange"))
    await advance()
  }

  const gaps = () => calls.slice(1).map((time, i) => (time - calls[i]) / second)

  it.each([5 * second, 0])("recovers on its own after a long outage with refreshInterval %i", async (refreshInterval) => {
    const view = render(app(<Panel refreshInterval={refreshInterval} />))
    await advance(10 * minute)
    expect(view.getByText("failed")).toBeInTheDocument()

    answer = up
    await advance(30 * second)
    expect(view.getByText("loaded")).toBeInTheDocument()

    // Recovery ends the retries: only the panel's own polling is left.
    calls = []
    await advance(minute)
    expect(calls).toHaveLength(refreshInterval === 0 ? 0 : 12)
  })

  it("backs off to 30 seconds and spreads retries over half of each delay", async () => {
    const view = render(app(<Panel />))
    await advance(170 * second)
    expect(gaps()).toEqual([10, 20, 30, 30, 30, 30])
    view.unmount()

    vi.mocked(Math.random).mockReturnValue(0)
    calls = []
    render(app(<Panel />))
    await advance(50 * second)
    expect(gaps()).toEqual([5, 10, 15, 15])
  })

  it.each([
    [400, "validation_failed"],
    [401, "session_ended"],
    [403, "forbidden"],
    [403, "session_required"],
    [404, "not_found"],
    [404, "route_not_found"],
  ])("does not repeat a permanent %i %s", async (status, code) => {
    answer = () => response(status, { code, error: "refused" })
    render(app(<Panel />))
    await advance(5 * minute)
    expect(calls).toHaveLength(1)
  })

  it.each([
    [403, undefined],
    [404, undefined],
    // A documented code on the wrong status is not the controller's answer.
    [404, "forbidden"],
    [408, "request_body_timeout"],
    [429, "rate_limited"],
    [503, "standby"],
  ])("keeps retrying a %i with code %s", async (status, code) => {
    answer = () => response(status, code === undefined ? { error: "refused" } : { code, error: "refused" })
    render(app(<Panel />))
    await advance(5 * minute)
    expect(calls.length).toBeGreaterThan(8)
  })

  it("keeps one retry per key across components, explicit refreshes and focus", async () => {
    render(app(<><Panel /><Panel /></>))
    await advance(second)

    for (let i = 0; i < 5; i++) {
      await act(async () => { void mutate("panel") })
      window.dispatchEvent(new Event("focus"))
      await advance(3 * second)
    }

    // Let the delay return to its cap, then count one retry each 30 seconds.
    await advance(2 * minute)
    calls = []
    await advance(5 * minute)
    expect(calls).toHaveLength(10)
  })

  it("stops when the last component unmounts and starts one sequence on return", async () => {
    const view = render(app(<Panel />))
    await advance(second)
    const cache = new Map()
    view.rerender(app(null, cache))
    calls = []
    await advance(5 * minute)
    expect(calls).toHaveLength(0)

    view.rerender(app(<Panel />, cache))
    await advance(170 * second)
    expect(gaps()).toEqual([10, 20, 30, 30, 30, 30])
  })

  it("does not multiply retries when a panel leaves and returns before its retry", async () => {
    const view = render(app(<Panel />))

    for (let i = 0; i < 5; i++) {
      await advance(second)
      view.rerender(app(null))
      await advance(second)
      view.rerender(app(<Panel />))
    }

    await advance(2 * minute)
    calls = []
    await advance(5 * minute)
    expect(calls).toHaveLength(10)
  })

  it.each([0, 2 * second])("reads a failed key once when shown, and keeps backing off, when the read fails after %i ms", async (delay) => {
    render(app(<><Panel /><Panel /></>))
    await advance(second)
    await show("hidden")
    // The 10-second retry comes due while hidden.
    await advance(30 * second)
    calls = []

    if (delay > 0) answer = () => new Promise((resolve) => { setTimeout(() => resolve(down()), delay) })

    // A browser reports both events when its tab is shown.
    await show("visible")
    await advance(1)
    window.dispatchEvent(new Event("focus"))
    await advance(second)
    expect(calls).toHaveLength(1)

    await advance(55 * second)
    expect(gaps()).toEqual([20 + delay / second, 30 + delay / second])
  })

  it.each(["hidden before the first read ends", "hidden with a panel's data on screen"])("recovers whichever component subscribed first: %s", async (when) => {
    // Like the toast settings: the first subscriber opts out of polling and focus refreshes.
    let answerRead = (_response: Response) => {}

    if (when === "hidden with a panel's data on screen") answer = up
    else answer = () => new Promise((resolve) => { answerRead = resolve })
    const view = render(app(<><Panel refreshInterval={0} revalidateOnFocus={false} /><Panel refreshInterval={0} /></>))
    await advance(6 * second)
    await show("hidden")

    if (answer === up) {
      answer = down
      await act(async () => { void mutate("panel") })
    }

    answerRead(down())
    await advance(10 * minute)
    expect(view.getAllByText("failed")).toHaveLength(2)

    calls = []
    answer = up
    await show("visible")
    expect(calls).toHaveLength(1)
    expect(view.getAllByText("loaded")).toHaveLength(2)
  })

  it("drops the pending retry when a permanent answer arrives while hidden", async () => {
    render(app(<Panel refreshInterval={0} revalidateOnFocus={false} />))
    await advance(second)
    await show("hidden")
    answer = () => response(403, { code: "forbidden", error: "refused" })
    await act(async () => { void mutate("panel") })
    expect(calls).toHaveLength(2)
    await show("visible")
    await advance(5 * minute)
    expect(calls).toHaveLength(2)
  })

  it.each(["panel", "provider"])("leaves no timer when a read fails after the last %s has unmounted", async (gone) => {
    let fail = () => {}

    answer = () => new Promise((resolve) => { fail = () => resolve(down()) })
    const cache = new Map()
    const view = render(app(<Panel refreshInterval={0} />, cache))
    await advance(5 * second)

    if (gone === "panel") view.rerender(app(null, cache))
    else view.unmount()
    const timers = vi.getTimerCount()
    fail()
    await advance()
    expect(console.error).toHaveBeenCalled()
    expect(vi.getTimerCount()).toBeLessThanOrEqual(timers)
    await advance(5 * minute)
    expect(calls).toHaveLength(1)
  })

  it("drops its timers with the provider", async () => {
    const view = render(app(<Panel />))
    await advance(second)
    view.unmount()
    calls = []
    await advance(5 * minute)
    expect(calls).toHaveLength(0)
  })

  it.each([true, false])("sends nothing while hidden and refreshes once shown, with revalidateOnFocus %s", async (revalidateOnFocus) => {
    const view = render(app(<Panel revalidateOnFocus={revalidateOnFocus} />))
    await advance(second)
    await show("hidden")
    calls = []
    await advance(10 * minute)
    expect(calls).toHaveLength(0)

    answer = up
    await show("visible")
    expect(calls).toHaveLength(1)
    expect(view.getByText("loaded")).toBeInTheDocument()
  })

  it("recovers from a failure that arrived during a brief hide", async () => {
    answer = up
    const view = render(app(<Panel refreshInterval={0} />))
    await advance(6 * second)
    let fail = () => {}

    answer = () => new Promise((resolve) => { fail = () => resolve(down()) })

    // This focus refresh is still in flight when the tab is hidden and shown again.
    await show("visible")
    await show("hidden")
    fail()
    await advance(second)
    answer = up
    await show("visible")
    calls = []
    await advance(30 * second)
    expect(calls).toHaveLength(0)
    expect(view.getByText("loaded")).toBeInTheDocument()
  })
})
