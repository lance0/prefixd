import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { fetchSpeakerRoutesSnapshot } from "@/hooks/use-api"
import { getStats } from "@/lib/api"
import { controllerNow, recordAnswerTime, recordControllerTime } from "@/lib/controller-clock"
import { json, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const NOW = Date.parse("2026-12-01T12:00:00Z")
const at = (seconds: number) => new Date(NOW + seconds * 1000).toISOString()
const header = (seconds: number) => new Date(NOW + seconds * 1000).toUTCString()
const HOUR = 3_600_000

/** Milliseconds from the controller's time at the start of the test. */
const shown = () => controllerNow() - NOW

describe("the page's clock", () => {
  beforeEach(() => vi.useFakeTimers({ now: NOW + HOUR, toFake: ["Date", "performance"] }))
  afterEach(() => vi.useRealTimers())

  it("is the browser's until an answer carries a time", () => {
    expect(shown()).toBe(HOUR)
    recordAnswerTime(null)
    recordAnswerTime("not a date")
    expect(shown()).toBe(HOUR)
  })

  it.each([HOUR, -HOUR])("follows the controller when the browser is %i ms off, and ignores later browser changes", (off) => {
    vi.setSystemTime(NOW + off)
    recordAnswerTime(header(0))
    expect(shown()).toBe(0)
    vi.advanceTimersByTime(5_000)
    vi.setSystemTime(NOW - 9 * HOUR)
    expect(shown()).toBe(5_000)
  })

  it("does not go back for a delayed answer, but follows a clock that was set back", () => {
    recordAnswerTime(header(10))
    recordAnswerTime(header(7))
    expect(shown()).toBe(10_000)
    recordAnswerTime(header(-60))
    expect(shown()).toBe(-60_000)
  })

  it("jumps forward with the first answer after the computer slept", () => {
    recordAnswerTime(header(0))
    recordAnswerTime(header(600))
    expect(shown()).toBe(600_000)
  })

  it("prefers the controller's own time to the clock of a proxy, also for later answers", () => {
    recordAnswerTime(header(300))
    recordControllerTime(at(0), performance.now())
    expect(shown()).toBe(0)
    vi.advanceTimersByTime(20_000)
    recordAnswerTime(header(320))
    expect(shown()).toBe(20_000)
  })

  it("leaves room for the time a speaker read took", () => {
    recordAnswerTime(header(3))
    const requestedAt = performance.now()
    vi.advanceTimersByTime(3_000)
    recordAnswerTime(header(6))
    recordControllerTime(at(3), requestedAt)
    expect(shown()).toBe(6_000)
  })

  it("learns the time from any successful answer and from the speaker read", async () => {
    controller.route("GET", "/v1/stats", () => new Response("{}", { headers: { Date: header(42) } }))
    await getStats()
    expect(shown()).toBe(42_000)

    controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(90), observation_scope: "adapter_local_flow_spec", routes: [] }))
    await fetchSpeakerRoutesSnapshot()
    expect(shown()).toBe(90_000)
  })
})
