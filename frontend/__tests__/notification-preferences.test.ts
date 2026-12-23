// @vitest-environment node

import { afterEach, describe, expect, it, vi } from "vitest"
import { operationsToastRaised, shouldShowOperationsToast, shouldShowToast } from "@/components/websocket-provider"
import type { NotificationPreferences } from "@/lib/api"

describe("shouldShowToast", () => {
  it("shows all toasts when prefs is undefined", () => {
    expect(shouldShowToast("mitigation_created", undefined)).toBe(true)
    expect(shouldShowToast("mitigation_expired", undefined)).toBe(true)
    expect(shouldShowToast("resync_required", undefined)).toBe(true)
  })

  it("shows all toasts when prefs has no mutes and no quiet hours", () => {
    const prefs: NotificationPreferences = {
      muted_events: [],
      quiet_hours_start: null,
      quiet_hours_end: null,
    }

    expect(shouldShowToast("mitigation_created", prefs)).toBe(true)
    expect(shouldShowToast("mitigation_expired", prefs)).toBe(true)
  })

  it("suppresses muted event types", () => {
    const prefs: NotificationPreferences = {
      muted_events: ["mitigation.expired", "config.reloaded"],
      quiet_hours_start: null,
      quiet_hours_end: null,
    }

    expect(shouldShowToast("mitigation_expired", prefs)).toBe(false)
    expect(shouldShowToast("resync_required", prefs)).toBe(false)
    expect(shouldShowToast("mitigation_created", prefs)).toBe(true)
    expect(shouldShowToast("mitigation_updated", prefs)).toBe(true)
  })

  it("suppresses non-critical events during quiet hours", () => {
    const now = new Date().getUTCHours()

    const prefs: NotificationPreferences = {
      muted_events: [],
      quiet_hours_start: now,
      quiet_hours_end: (now + 2) % 24,
    }

    // Non-critical: suppressed
    expect(shouldShowToast("mitigation_withdrawn", prefs)).toBe(false)
    expect(shouldShowToast("mitigation_expired", prefs)).toBe(false)
    expect(shouldShowToast("resync_required", prefs)).toBe(false)
    // Critical: still shown
    expect(shouldShowToast("mitigation_created", prefs)).toBe(true)
    expect(shouldShowToast("mitigation_updated", prefs)).toBe(true)
  })

  it("shows non-critical events outside quiet hours", () => {
    const now = new Date().getUTCHours()
    // Set quiet hours to a window that doesn't include now
    const start = (now + 4) % 24
    const end = (now + 6) % 24

    const prefs: NotificationPreferences = {
      muted_events: [],
      quiet_hours_start: start,
      quiet_hours_end: end,
    }

    expect(shouldShowToast("mitigation_expired", prefs)).toBe(true)
    expect(shouldShowToast("mitigation_withdrawn", prefs)).toBe(true)
  })

  describe("overnight in New York", () => {
    afterEach(() => { vi.useRealTimers() })

    it.each([
      ["2026-01-02T02:59:59Z", true],  // 21:59 on the previous day
      ["2026-01-02T03:00:00Z", false], // 22:00 on the previous day
      ["2026-01-02T05:00:00Z", false], // midnight
      ["2026-03-08T06:59:59Z", false], // 01:59 before the spring jump
      ["2026-03-08T07:00:00Z", true],  // 03:00, the first hour after the gap
      ["2026-11-01T05:30:00Z", false], // first 01:30
      ["2026-11-01T06:30:00Z", false], // repeated 01:30
      ["2026-11-01T07:00:00Z", true],  // 02:00, exclusive end
    ] as const)("applies 22:00 to 02:00 at %s", (instant, shown) => {
      vi.useFakeTimers({ now: Date.parse(instant) })
      const prefs = { muted_events: [], quiet_hours_start: 22, quiet_hours_end: 2 }
      const zone = "America/New_York"

      expect(shouldShowToast("mitigation_expired", prefs, zone)).toBe(shown)
      expect(shouldShowOperationsToast("resolved", prefs, zone)).toBe(shown)
      expect(shouldShowToast("mitigation_created", prefs, zone)).toBe(true)
    })
  })

  it("mutes TTL-extension updates with created and ignores a legacy escalated mute", () => {
    const legacy: NotificationPreferences = {
      muted_events: ["mitigation.escalated"],
      quiet_hours_start: null,
      quiet_hours_end: null,
    }

    expect(shouldShowToast("mitigation_updated", legacy)).toBe(true)
    expect(shouldShowToast("mitigation_created", legacy)).toBe(true)
    const created: NotificationPreferences = { ...legacy, muted_events: ["mitigation.created"] }
    expect(shouldShowToast("mitigation_updated", created)).toBe(false)
  })

  it("shows toast for unknown WS message types", () => {
    const prefs: NotificationPreferences = {
      muted_events: ["mitigation.created"],
      quiet_hours_start: null,
      quiet_hours_end: null,
    }

    expect(shouldShowToast("SomeUnknownType", prefs)).toBe(true)
  })

  it("operations degraded bypasses quiet hours but stays muteable; recovered obeys quiet hours", () => {
    const now = new Date().getUTCHours()

    const quiet: NotificationPreferences = {
      muted_events: [],
      quiet_hours_start: now,
      quiet_hours_end: (now + 2) % 24,
    }

    expect(shouldShowOperationsToast("open", quiet)).toBe(true)
    expect(shouldShowOperationsToast("resolved", quiet)).toBe(false)
    const muted: NotificationPreferences = { ...quiet, muted_events: ["operations.degraded"] }
    expect(shouldShowOperationsToast("open", muted)).toBe(false)
    const recoveredMuted: NotificationPreferences = { ...quiet, muted_events: ["operations.recovered"] }
    expect(shouldShowOperationsToast("resolved", recoveredMuted)).toBe(false)
  })

  it("muting takes precedence over quiet hours critical exception", () => {
    const now = new Date().getUTCHours()

    const prefs: NotificationPreferences = {
      muted_events: ["mitigation.created"],
      quiet_hours_start: now,
      quiet_hours_end: (now + 2) % 24,
    }

    // Created is critical (would survive quiet hours) but is explicitly muted
    expect(shouldShowToast("mitigation_created", prefs)).toBe(false)
  })
})

describe("operationsToastRaised", () => {
  const open = (causes: string[]) => ({ status: "open" as const, causes })

  it("raises an open and a newly added cause", () => {
    expect(operationsToastRaised(undefined, open(["withdrawal_pending"]))).toBe(true)
    expect(operationsToastRaised(["withdrawal_pending"], open(["reconciliation_failing", "withdrawal_pending"]))).toBe(true)
  })

  it("keeps a cleared cause within an open incident silent", () => {
    expect(operationsToastRaised(["reconciliation_failing", "withdrawal_pending"], open(["withdrawal_pending"]))).toBe(false)
    expect(operationsToastRaised(["withdrawal_pending"], open(["withdrawal_pending"]))).toBe(false)
  })

  it("raises a resolve", () => {
    expect(operationsToastRaised(["withdrawal_pending"], { status: "resolved", causes: ["withdrawal_pending"] })).toBe(true)
  })
})
