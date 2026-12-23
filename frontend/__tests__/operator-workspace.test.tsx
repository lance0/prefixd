import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { formatControllerUptime, formatTimeRemaining } from "@/lib/format"

const now = Date.parse("2026-10-18T12:00:00Z")

beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(now) })

afterEach(() => { vi.useRealTimers() })

describe("operator evidence formatting", () => {
  it.each([
    [-1, "Expiry due"], [0, "Expiry due"], [1, "<1m"], [59_999, "<1m"],
    [60_000, "1m"], [3_599_999, "59m"], [3_600_000, "1h 0m"],
    [86_400_000, "1d 0h"],
  ])("shows the expiry boundary at %sms without implying withdrawal", (remaining, label) => {
    expect(formatTimeRemaining(new Date(now + remaining).toISOString(), now)).toBe(label)
  })

  it("keeps an invalid deadline explicit", () => {
    expect(formatTimeRemaining("not-a-date", now)).toBe("Unavailable")
  })

  it.each([[0, "0s"], [59, "59s"], [60, "1m"], [3600, "1h 0m"], [86400, "1d 0h"], [-1, "unavailable"], [Number.NaN, "unavailable"]])("formats controller uptime %s", (value, label) => {
    expect(formatControllerUptime(value)).toBe(label)
  })
})
