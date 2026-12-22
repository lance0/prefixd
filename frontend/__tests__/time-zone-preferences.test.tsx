import { act } from "react"
import { describe, expect, it, vi } from "vitest"
import { fireEvent, render, screen } from "@testing-library/react"
import { renderToString } from "react-dom/server"
import { hydrateRoot } from "react-dom/client"
import { TimeZoneProvider, TIME_ZONE_STORAGE_KEY } from "@/components/time-zone-provider"
import { DisplayPreferencesPanel } from "@/components/dashboard/display-preferences"
import { TimeReadout, installTimeZoneSetup } from "./support/time-zone-preferences"

installTimeZoneSetup()

describe("browser display timezone", () => {
  it("defaults to UTC and persists an explicit choice across remounts", () => {
    const first = render(<TimeZoneProvider><TimeReadout /></TimeZoneProvider>)
    expect(screen.getByLabelText("Display time")).toHaveTextContent("UTC: 01 Nov 06:30:00 UTC")
    fireEvent.click(screen.getByRole("button", { name: "Choose New York" }))
    expect(screen.getByLabelText("Display time")).toHaveTextContent("America/New_York: 01 Nov 01:30:00 UTC-05:00")
    expect(localStorage.getItem(TIME_ZONE_STORAGE_KEY)).toBe("America/New_York")
    first.unmount()
    render(<TimeZoneProvider><TimeReadout /></TimeZoneProvider>)
    expect(screen.getByLabelText("Display time")).toHaveTextContent("America/New_York: 01 Nov 01:30:00 UTC-05:00")
  })

  it("reports an invalid stored choice and safely uses UTC", () => {
    localStorage.setItem(TIME_ZONE_STORAGE_KEY, "not/a-zone")
    render(<TimeZoneProvider><DisplayPreferencesPanel /><TimeReadout /></TimeZoneProvider>)
    expect(screen.getByLabelText("Display time")).toHaveTextContent("UTC: 01 Nov 06:30:00 UTC")
    expect(screen.getByText("Saved timezone is unavailable. UTC is in use.")).toBeInTheDocument()
  })

  it("selects a supported timezone through the labelled preference control", async () => {
    render(<TimeZoneProvider><DisplayPreferencesPanel /><TimeReadout /></TimeZoneProvider>)
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Display timezone" }), { key: "Enter" })
    const option = await screen.findByRole("option", { name: "America/New_York" })
    option.focus()
    fireEvent.keyDown(option, { key: "Enter" })
    expect(screen.getByLabelText("Display time")).toHaveTextContent("01:30:00 UTC-05:00")
    expect(localStorage.getItem(TIME_ZONE_STORAGE_KEY)).toBe("America/New_York")
  })

  it("uses UTC on the server and hydrates a saved zone without mismatched HTML", async () => {
    localStorage.setItem(TIME_ZONE_STORAGE_KEY, "America/New_York")
    const tree = <TimeZoneProvider><TimeReadout /></TimeZoneProvider>
    const container = document.createElement("div")
    container.innerHTML = renderToString(tree)
    expect(container.textContent).toContain("UTC: 01 Nov 06:30:00 UTC")
    document.body.appendChild(container)
    const onRecoverableError = vi.fn()
    let hydrated: ReturnType<typeof hydrateRoot> | undefined

    await act(async () => { hydrated = hydrateRoot(container, tree, { onRecoverableError }) })
    expect(container.textContent).toContain("America/New_York: 01 Nov 01:30:00 UTC-05:00")
    expect(onRecoverableError).not.toHaveBeenCalled()
    await act(async () => { hydrated?.unmount() })
    container.remove()
  })

  it("updates an already mounted view when another tab changes the saved choice", () => {
    render(<TimeZoneProvider><TimeReadout /></TimeZoneProvider>)
    act(() => {
      localStorage.setItem(TIME_ZONE_STORAGE_KEY, "America/New_York")
      window.dispatchEvent(new StorageEvent("storage", { key: TIME_ZONE_STORAGE_KEY }))
    })
    expect(screen.getByLabelText("Display time")).toHaveTextContent("01:30:00 UTC-05:00")
  })

  it("keeps the active choice but reports a failed browser save", () => {
    render(<TimeZoneProvider><DisplayPreferencesPanel /><TimeReadout /></TimeZoneProvider>)
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new DOMException("blocked", "SecurityError") })
    fireEvent.click(screen.getByRole("button", { name: "Choose New York" }))
    expect(screen.getByLabelText("Display time")).toHaveTextContent("01:30:00 UTC-05:00")
    expect(screen.getByText(/Could not save the timezone in this browser/)).toBeInTheDocument()
  })
})
