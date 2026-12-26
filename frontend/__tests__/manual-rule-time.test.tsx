import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { FlowSpecRuleDialog } from "@/components/dashboard/flowspec-rule-dialog"
import { TIME_ZONE_STORAGE_KEY, TimeZoneProvider } from "@/components/time-zone-provider"
import type { ConfigPlaybook, JsonValue } from "@/lib/api"
import { failure, json, renderApp, settle, useFakeController } from "./support/fake-controller"
import { choose } from "./support/native-select"

const controller = useFakeController()
const at = "2026-12-26T10:00:00Z"
const playbooks: ConfigPlaybook[] = [{ name: "udp_police", match: { vector: "udp_flood" }, steps: [{ action: "police", rate_bps: 5_000_000, ttl_seconds: 120 }] }]
const scope = { family: "ipv4", rd: "64500:40", route_targets: ["64500:777"], allow_source_only: true, min_source_prefix_length: 24, max_source_only_ttl_seconds: 60, max_source_only_active: 10 }

beforeEach(() => {
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks, total_playbooks: 1, loaded_at: at }))
})

afterEach(() => {
  localStorage.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

async function open(settings: { [key: string]: JsonValue } | null) {
  controller.route("GET", "/v1/config/settings", () => settings ? json({ settings, loaded_at: at }) : failure(503))
  renderApp(<TimeZoneProvider><FlowSpecRuleDialog open onOpenChange={vi.fn()} fromPlaybook /></TimeZoneProvider>, { withoutAuth: true })
  await settle()

  return screen.getByLabelText(/^TTL/)
}

async function chooseAttack() {
  const attack = screen.getByRole("combobox", { name: "Attack" })
  await waitFor(() => expect(attack).toBeEnabled())
  await choose(attack, "UDP flood")
  expect(screen.getByText(/from playbook udp_police/)).toBeInTheDocument()
}

const type = (field: HTMLElement, value: string) => fireEvent.change(field, { target: { value } })
const ending = () => document.getElementById("fs-ttl-end")?.textContent

describe("how long a rule added by hand lasts", { timeout: 10_000 }, () => {
  it.each<[string, { [key: string]: JsonValue } | null, string]>([
    ["30 minutes", { timers: { max_ttl_seconds: 3600 } }, "1800"],
    ["the longest time of the site when that is lower", { timers: { max_ttl_seconds: 900 } }, "900"],
    ["the longest life of a rule when that is lower", { timers: { max_ttl_seconds: 3600 }, guardrails: { max_lifetime_seconds: 600 } }, "600"],
    ["30 minutes when the limits cannot be read", null, "1800"],
  ])("starts at %s", async (_, settings, seconds) => {
    expect(await open(settings)).toHaveValue(seconds)
  })

  it("starts a source-only rule at the limit of its scope and goes back after it", async () => {
    const ttl = await open({ timers: { max_ttl_seconds: 1800 }, bgp: { vpn_scopes: { TRANSIT: scope } } })
    await choose(screen.getByRole("combobox", { name: "Routing scope" }), "TRANSIT (VPNv4)")
    expect(ttl).toHaveValue("1800")
    const sourceOnly = screen.getByRole("checkbox", { name: /Source-only rule/ })
    fireEvent.click(sourceOnly)
    expect(ttl).toHaveValue("60")
    expect(ending()).toContain("it cannot be extended by hand")
    fireEvent.click(sourceOnly)
    expect(ttl).toHaveValue("1800")
  })

  it("keeps a typed time in a source-only rule and names the limit", async () => {
    const ttl = await open({ bgp: { vpn_scopes: { TRANSIT: scope } } })
    type(ttl, "90")
    await choose(screen.getByRole("combobox", { name: "Routing scope" }), "TRANSIT (VPNv4)")
    fireEvent.click(screen.getByRole("checkbox", { name: /Source-only rule/ }))
    expect(ttl).toHaveValue("90")
    expect(screen.getByText("Source-only TTL must not exceed 60 seconds.")).toBeVisible()
  })

  it("does not take the time of a playbook", async () => {
    const ttl = await open({ timers: { max_ttl_seconds: 1800 } })
    await chooseAttack()
    expect(screen.getByLabelText(/^Rate/)).toHaveValue("5000000")
    expect(ttl).toHaveValue("1800")
    type(ttl, "700")
    await choose(screen.getByRole("combobox", { name: "Attack" }), "UDP flood")
    expect(ttl).toHaveValue("700")
  })

  it("keeps a time that was typed before the playbook was chosen", async () => {
    const ttl = await open({ timers: { max_ttl_seconds: 1800 } })
    type(ttl, "700")
    await chooseAttack()
    expect(ttl).toHaveValue("700")
  })

  it("shows the end in the display time zone and moves it with the clock and the time", async () => {
    localStorage.setItem(TIME_ZONE_STORAGE_KEY, "Europe/Paris")
    vi.useFakeTimers({ now: Date.parse(at) })
    const ttl = await open({ timers: { max_ttl_seconds: 1800 } })
    expect(ending()).toBe("Ends at 11:30:00 UTC+01:00, after 30 minutes, while the controller runs. Nothing extends it while the detector stays quiet, but you can extend it by hand on its page.")
    expect(ttl).toHaveAccessibleDescription(/^Ends at 11:30:00/)

    await act(() => vi.advanceTimersByTimeAsync(5000))
    expect(ending()).toContain("Ends at 11:30:05 UTC+01:00")
    type(ttl, "600")
    expect(ending()).toContain("Ends at 11:10:05 UTC+01:00, after 10 minutes")
    type(ttl, "")
    expect(ending()).toBe("Set a valid TTL.")
    expect(within(screen.getByRole("dialog")).queryByText(/Nothing extends it/)).not.toBeInTheDocument()
  })
})
