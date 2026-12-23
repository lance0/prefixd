import { afterEach, beforeEach, vi } from "vitest"
import { cleanup } from "@testing-library/react"
import { useTimeFormat, useTimeZone } from "@/components/time-zone-provider"

const stamp = "2026-11-01T06:30:00Z"

export function TimeReadout() {
  const { timeZone, formatTime } = useTimeFormat()
  const { setTimeZone } = useTimeZone()

  return <><output aria-label="Display time">{timeZone}: {formatTime(stamp)}</output><button type="button" onClick={() => setTimeZone("America/New_York")}>Choose New York</button></>
}

export function installTimeZoneSetup() {
  beforeEach(() => {
    localStorage.clear()
    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-10-18T12:00:00Z"))
  })

  afterEach(() => {
    cleanup()
    localStorage.clear()
    vi.restoreAllMocks()
  })
}
