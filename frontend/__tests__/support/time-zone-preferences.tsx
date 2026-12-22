import { afterEach, beforeEach, vi } from "vitest"
import { cleanup } from "@testing-library/react"
import { useTimeFormat, useTimeZone } from "@/components/time-zone-provider"

const stamp = "2026-11-01T06:30:00Z"
const originalScrollIntoView = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollIntoView")

export function TimeReadout() {
  const { timeZone, formatTime } = useTimeFormat()
  const { setTimeZone } = useTimeZone()

  return <><output aria-label="Display time">{timeZone}: {formatTime(stamp)}</output><button onClick={() => setTimeZone("America/New_York")}>Choose New York</button></>
}

export function installTimeZoneSetup() {
  beforeEach(() => {
    localStorage.clear()
    // jsdom has no layout/scroll API; the actual Radix selection behavior still runs.
    Object.defineProperty(HTMLElement.prototype, "scrollIntoView", { configurable: true, value: vi.fn() })
    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-10-18T12:00:00Z"))
  })

  afterEach(() => {
    cleanup()
    localStorage.clear()
    vi.restoreAllMocks()

    if (originalScrollIntoView) Object.defineProperty(HTMLElement.prototype, "scrollIntoView", originalScrollIntoView)
    else Reflect.deleteProperty(HTMLElement.prototype, "scrollIntoView")
  })
}
