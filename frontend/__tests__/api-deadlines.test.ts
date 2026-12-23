import { act } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { bulkWithdrawMitigations, bulkWithdrawalTimeoutMs, testAlerting, withdrawMitigation } from "@/lib/api"
import { deferred, timeoutWithTestClock, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

describe("API request deadlines", () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.clearAllTimers()
    vi.useRealTimers()
  })

  it("caps a 100-target bulk withdrawal at 290 seconds below the proxy headers timeout", async () => {
    const timeout = timeoutWithTestClock()

    try {
      const pending = deferred<Response>()
      controller.route("POST", "/v1/mitigations/withdraw", () => pending.promise)
      expect(bulkWithdrawalTimeoutMs(100)).toBe(290_000)
      let settled = false

      const outcome = bulkWithdrawMitigations(
        Array.from({ length: 100 }, (_, index) => `id-${index}`),
        "incident resolved",
      )

      void outcome.then(() => {
        settled = true
      })
      await act(async () => {})
      expect(controller.calls("POST", "/v1/mitigations/withdraw")).toHaveLength(1)

      await act(() => vi.advanceTimersByTimeAsync(289_000))
      expect(settled).toBe(false)

      await act(() => vi.advanceTimersByTimeAsync(1_000))
      const result = await outcome
      expect(settled).toBe(true)
      expect(result).toMatchObject({ outcome: "unknown", error: expect.stringContaining("outcome is unknown") })
    } finally {
      timeout.mockRestore()
    }
  })

  it("treats an empty 200 on a single withdrawal as unknown, not success", async () => {
    controller.route("POST", "/v1/mitigations/single/withdraw", () => new Response("", { status: 200 }))
    await expect(withdrawMitigation("single", "resolved")).resolves.toMatchObject({
      outcome: "unknown",
      error: expect.stringContaining("outcome is unknown"),
    })
  })

  it("gives the alert destination test 70 seconds", async () => {
    const timeout = timeoutWithTestClock()

    try {
      const pending = deferred<Response>()
      controller.route("POST", "/v1/config/alerting/test", () => pending.promise)
      let settled = false

      const outcome = testAlerting().then(
        () => "done",
        (error: unknown) => error,
      )

      void outcome.then(() => {
        settled = true
      })
      await act(async () => {})

      await act(() => vi.advanceTimersByTimeAsync(70_000 - 1))
      expect(settled).toBe(false)

      await act(() => vi.advanceTimersByTimeAsync(1))
      const result = await outcome
      expect(settled).toBe(true)

      if (!(result instanceof Error)) throw new Error("expected a timeout error")

      expect(result.message).toContain("outcome is unknown")
    } finally {
      timeout.mockRestore()
    }
  })
})
