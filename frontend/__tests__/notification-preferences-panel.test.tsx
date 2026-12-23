import { afterEach, describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { SWRConfig } from "swr"
import { NotificationPreferencesPanel } from "@/components/dashboard/notification-preferences"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { TimeReadout, installTimeZoneSetup } from "./support/time-zone-preferences"

installTimeZoneSetup()

afterEach(() => {
  vi.unstubAllGlobals()
})

// Real form interactions on throttled runners; see CONTRIBUTING.md.
describe("notification preferences with a legacy escalated mute", { timeout: 10_000 }, () => {
  it("hides the escalated option, drops the removed mute and preserves other settings", async () => {
    const stored = {
      muted_events: ["mitigation.escalated"],
      quiet_hours_start: 22,
      quiet_hours_end: 6,
    }

    const fetch = vi.fn(async (_url: string, init?: RequestInit) =>
      new Response(init?.method === "PUT" ? "" : JSON.stringify(stored), { status: 200 }))

    vi.stubGlobal("fetch", fetch)
    render(<SWRConfig value={{ provider: () => new Map() }}><TimeZoneProvider><TimeReadout /><NotificationPreferencesPanel /></TimeZoneProvider></SWRConfig>)

    expect(await screen.findByLabelText("Quiet hours start (UTC)")).toHaveValue("22")
    fireEvent.click(screen.getByRole("button", { name: "Choose New York" }))
    expect(screen.getByText("Quiet hours (America/New_York)")).toBeVisible()
    expect(screen.getByLabelText("Quiet hours start (America/New_York)")).toHaveValue("22")
    expect(screen.getByLabelText("Quiet hours end (America/New_York)")).toHaveValue("6")

    fireEvent.click(await screen.findByLabelText(/Rule expired/))
    expect(screen.queryByText(/escalated/i)).toBeNull()
    // Never emitted, so it is not offered; config.reloaded is the resync mute.
    expect(screen.queryByText(/Guardrail rejected/)).toBeNull()
    expect(screen.getByLabelText(/Live updates were missed/)).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Save preferences" }))

    await waitFor(() => expect(fetch).toHaveBeenCalledWith(
      expect.stringContaining("/v1/preferences"),
      expect.objectContaining({ method: "PUT" }),
    ))
    const put = fetch.mock.calls.find(([, init]) => init?.method === "PUT")

    expect(JSON.parse(String(put?.[1]?.body))).toEqual({
      muted_events: ["mitigation.expired"],
      quiet_hours_start: 22,
      quiet_hours_end: 6,
    })
  })
})
