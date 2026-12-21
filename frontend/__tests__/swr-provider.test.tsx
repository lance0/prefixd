import { act, cleanup, render } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import useSWR from "swr"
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
