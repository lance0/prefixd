import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { serverErrors } from "@/lib/api"

beforeEach(() => {
  vi.resetModules()
  vi.useFakeTimers()
})

afterEach(() => {
  vi.clearAllTimers()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe("GET request cache", () => {
  it("shares a pending success and refetches immediately after settlement", async () => {
    let respond!: (response: Response) => void

    const fetchMock = vi.fn().mockImplementationOnce(() => new Promise<Response>((resolve) => {
      respond = resolve
    }))

    vi.stubGlobal("fetch", fetchMock)
    const { getHealth } = await import("@/lib/api")

    const first = getHealth()
    const second = getHealth()
    expect(fetchMock).toHaveBeenCalledTimes(1)

    respond(new Response(JSON.stringify({ status: "first" })))
    await expect(Promise.all([first, second])).resolves.toEqual([
      { status: "first" }, { status: "first" },
    ])

    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ status: "fresh" })))
    await expect(getHealth()).resolves.toEqual({ status: "fresh" })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it("reads validation errors from details.errors and keeps the error message fallback", () => {
    expect(serverErrors('API error 400: {"code":"validation_failed","error":"invalid config","details":{"errors":["field a","field b"]}}'))
      .toEqual(["field a", "field b"])
    expect(serverErrors('API error 400: {"code":"not_found","error":"missing"}')).toEqual(["missing"])
    expect(serverErrors("API error 400: plain text")).toEqual(["API error 400: plain text"])
  })

  it.each([401, 403, 500, 503, "offline"] as const)("returns handled %s failures to every caller and permits retry", async (failure) => {
    const fetchMock = vi.fn()

    if (failure === "offline") {
      fetchMock.mockRejectedValueOnce(new TypeError("network offline"))
    } else {
      fetchMock.mockResolvedValueOnce(new Response("denied", { status: failure }))
    }

    vi.stubGlobal("fetch", fetchMock)
    const { getHealth } = await import("@/lib/api")

    const results = await Promise.allSettled([getHealth(), getHealth()])
    expect(fetchMock).toHaveBeenCalledTimes(1)

    for (const result of results) {
      expect(result.status).toBe("rejected")

      if (result.status === "rejected") {
        expect(result.reason.message).toContain(failure === "offline" ? "network offline" : `API error ${failure}`)
      }
    }

    // Vitest must also see no unhandled rejection from the cache cleanup.
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify({ status: "ok" })))
    await expect(getHealth()).resolves.toEqual({ status: "ok" })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it("invalidates mitigation reads and keeps a newer cached promise when the older request settles", async () => {
    const oldResponse = Promise.withResolvers<Response>()
    const freshResponse = Promise.withResolvers<Response>()

    const fetchMock = vi.fn()
      .mockImplementationOnce(() => oldResponse.promise)
      .mockImplementationOnce(() => freshResponse.promise)

    vi.stubGlobal("fetch", fetchMock)
    const { getMitigation, invalidateMitigationRequestCache } = await import("@/lib/api")
    const id = "00000000-0000-4000-8000-000000000001"
    const older = getMitigation(id)
    expect(fetchMock).toHaveBeenCalledTimes(1)

    invalidateMitigationRequestCache()
    const fresh = getMitigation(id)
    const shared = getMitigation(id)
    expect(fetchMock).toHaveBeenCalledTimes(2)

    oldResponse.resolve(new Response(JSON.stringify({ mitigation_id: id, status: "active" })))
    await older
    const stillShared = getMitigation(id)
    expect(fetchMock).toHaveBeenCalledTimes(2)

    freshResponse.resolve(new Response(JSON.stringify({ mitigation_id: id, status: "withdrawn" })))
    await expect(Promise.all([fresh, shared, stillShared])).resolves.toEqual([
      { mitigation_id: id, status: "withdrawn" },
      { mitigation_id: id, status: "withdrawn" },
      { mitigation_id: id, status: "withdrawn" },
    ])
  })
})
