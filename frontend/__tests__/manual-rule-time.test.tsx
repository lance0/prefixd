import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { FlowSpecRuleDialog } from "@/components/dashboard/flowspec-rule-dialog"
import { TIME_ZONE_STORAGE_KEY, TimeZoneProvider } from "@/components/time-zone-provider"
import type { ConfigPlaybook, JsonValue } from "@/lib/api"
import { deferred, failure, json, renderApp, settle, useFakeController } from "./support/fake-controller"
import { choose } from "./support/native-select"

const controller = useFakeController()
const at = "2026-12-26T10:00:00Z"
const playbooks: ConfigPlaybook[] = [{ name: "udp_police", match: { vector: "udp_flood" }, steps: [{ action: "police", rate_bps: 5_000_000, ttl_seconds: 120 }] }]
const known = { mode: "enforced", timers: { max_ttl_seconds: 1800 }, guardrails: { max_lifetime_seconds: null } }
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

let mutate: ReturnType<typeof renderApp>["mutate"]

async function open(settings: { [key: string]: JsonValue } | null) {
  controller.route("GET", "/v1/config/settings", () => settings ? json({ settings, loaded_at: at }) : failure(503))
  ;({ mutate } = renderApp(<TimeZoneProvider><FlowSpecRuleDialog open onOpenChange={vi.fn()} fromPlaybook /></TimeZoneProvider>, { withoutAuth: true }))
  await settle()

  return screen.getByLabelText(/^TTL/)
}

/** Reads the settings again. SWR reads on focus no more than once in 5 seconds, so its own function is used. */
const refresh = () => act(async () => { await mutate()("config-settings").catch(() => {}) })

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
    const ttl = await open({ ...known, bgp: { vpn_scopes: { TRANSIT: scope } } })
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
    const ttl = await open(known)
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

  it.each<[string, { [key: string]: JsonValue } | null, string]>([
    ["that it can in enforced mode", known, "stays quiet, but you can extend it by hand on its page."],
    ["that it cannot in dry run", { ...known, mode: "dry-run" }, "stays quiet, and it cannot be extended by hand."],
    ["neither when the settings cannot be read", null, "stays quiet."],
    ["neither when the mode is unknown", { ...known, mode: null }, "stays quiet."],
    ["neither when the longest time is unknown", { ...known, timers: null }, "stays quiet."],
    ["neither when the longest life is unknown", { ...known, guardrails: {} }, "stays quiet."],
  ])("says about extending by hand %s", async (_, settings, end) => {
    await open(settings)
    expect(ending()?.endsWith(end)).toBe(true)
  })

  it("does not promise an extension from settings that can no longer be read", async () => {
    await open(known)
    controller.route("GET", "/v1/config/settings", () => failure(503))
    await refresh()
    expect(ending()?.endsWith("stays quiet.")).toBe(true)
  })

  describe("when the settings change an untouched time after a check", () => {
    const admitted = (warning?: string) => json({
      outcome: "admissible", checked_at: at, mode: "enforced", speaker_state: "unobserved",
      candidate: {
        victim_ip: "203.0.113.10", customer_id: warning ? null : "cust_a", service_id: null, pop: "test-pop",
        scope: { dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [] }, action: { action_type: "discard" }, ttl_seconds: 1800, expires_at_cap: null,
      }, failed_check: null, reason: null, ...(warning ? { warning } : null),
    })

    const press = async (name: string) => {
      fireEvent.click(screen.getByRole("button", { name }))
      await settle()
    }

    async function fillForm() {
      const ttl = await open(known)
      type(screen.getByLabelText(/^Destination IP or CIDR/), "203.0.113.10")
      type(screen.getByLabelText(/^Reason/), "attack")

      return ttl
    }

    async function lowerLimit() {
      controller.route("GET", "/v1/config/settings", () => json({ settings: { ...known, timers: { max_ttl_seconds: 900 } }, loaded_at: at }))
      await refresh()
    }

    it("removes the shown result", async () => {
      controller.route("POST", "/v1/mitigations/preview", () => admitted())
      const ttl = await fillForm()
      await press("Check admission")
      expect(screen.getByText("Controller checks passed")).toBeVisible()
      await lowerLimit()
      expect(ttl).toHaveValue("900")
      expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
    })

    it("removes Create anyway", async () => {
      controller.route("POST", "/v1/mitigations/preview", () => admitted("Address belongs to no customer"))
      const ttl = await fillForm()
      await press("Create rule")
      expect(screen.getByRole("button", { name: "Create anyway" })).toBeVisible()
      await lowerLimit()
      expect(ttl).toHaveValue("900")
      expect(screen.queryByRole("button", { name: "Create anyway" })).not.toBeInTheDocument()
    })

    it.each(["Check admission", "Create rule"])("ignores an answer to %s that arrives later", async (button) => {
      const answer = deferred<Response>()
      controller.route("POST", "/v1/mitigations/preview", () => answer.promise)
      const ttl = await fillForm()
      await press(button)
      expect(controller.calls("POST", "/v1/mitigations/preview")).toHaveLength(1)
      await lowerLimit()
      expect(ttl).toHaveValue("900")
      answer.resolve(admitted())
      await settle()
      expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
      expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
      expect(screen.getByRole("button", { name: "Create rule" })).toBeEnabled()
    })

    it("keeps the result when the time is typed", async () => {
      controller.route("POST", "/v1/mitigations/preview", () => admitted())
      const ttl = await fillForm()
      type(ttl, "700")
      await press("Check admission")
      await lowerLimit()
      expect(ttl).toHaveValue("700")
      expect(screen.getByText("Controller checks passed")).toBeVisible()
    })
  })
})
