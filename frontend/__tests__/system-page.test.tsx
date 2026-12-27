import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import type { HealthResponse } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

let served: Partial<HealthResponse>

type Speaker = NonNullable<HealthResponse["speaker"]>

const speaker = (lease?: Partial<Speaker["lease"]>): Speaker => ({
  backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true }, lease: lease ? { state: "live", remaining_seconds: 40, ...lease } : undefined,
})

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("viewer"))
  served = {
    status: "healthy", mode: "enforced", version: "0.29.0", pop: "iad1", uptime_seconds: 60, bgp_sessions: { router: "established" }, active_mitigations: 0, database: "connected",
    gobgp: { status: "connected" }, auth_mode: "credentials", automation: { state: "active" }, operations: { status: "ok", incidents: [] }, speaker: speaker({}),
  }
  controller.route("GET", "/v1/health/detail", () => json(served))
  controller.route("GET", "/v1/pops", () => json([{ pop: "ams1", active_mitigations: 1, total_mitigations: 4 }, { pop: "iad1", active_mitigations: 3, total_mitigations: 9 }]))
  controller.route("GET", "/v1/stats", () => json({ total_active: 4, total_mitigations: 1213, total_events: 4325, pops: [] }))
})

async function region(name: string) {
  return screen.findByRole("region", { name })
}

async function renderSystem() {
  renderApp(<AdminPage />, { url: "/admin" })

  return region("Health")
}

describe("whether it is healthy", () => {
  it("says so only when the controller says it and there is no warning", async () => {
    expect(await renderSystem()).toHaveTextContent("No problem is known")
  })

  it.each([
    ["a paused automation", { automation: { state: "paused" } }, "Automation is paused."],
    ["a dry run", { mode: "dry-run" }, "Dry run. This controller sends no routing changes."],
    ["a standby", { status: "standby" }, "Standby. This controller cannot change rules."],
    ["a reason", { status: "degraded", reasons: [{ code: "daemon_not_ready", message: "" }] }, "The speaker daemon reported not ready."],
  ] as const)("shows %s instead", async (_, change, words) => {
    // SAFETY: each case is a part of a health answer.
    Object.assign(served, change as Partial<HealthResponse>)
    const health = await renderSystem()
    expect(health).toHaveTextContent(words)
    expect(health).not.toHaveTextContent("No problem is known")
  })

  it("does not hide that it is degraded when it gives no reason", async () => {
    served.status = "degraded"
    expect(await renderSystem()).toHaveTextContent("The controller says that it is degradedIt gives no reason.")
  })

  it("names open controller and detector incidents with their class, causes and IDs", async () => {
    served.operations = {
      status: "degraded",
      incidents: [
        { incident_id: "inc-7", pop: "iad1", kind: "controller", resolved_at: null, opened_at: "2026-12-20T08:00:00Z", updated_at: "2026-12-20T09:00:00Z", causes: ["withdrawal_pending"] },
        { incident_id: "inc-8", pop: "iad1", kind: "detector", resolved_at: null, opened_at: "2026-12-20T07:00:00Z", updated_at: "2026-12-20T07:30:00Z", causes: ["detector_silent"] },
      ],
    }
    await renderSystem()
    const controller = screen.getByLabelText("Open controller incident")
    expect(controller).toHaveTextContent("Controller")
    expect(controller).toHaveTextContent("inc-7")
    expect(controller.querySelector("time")).toHaveAttribute("dateTime", "2026-12-20T08:00:00Z")
    const detector = screen.getByLabelText("Open detector incident")
    expect(detector).toHaveTextContent("Detector")
    expect(detector).toHaveTextContent("inc-8")
    expect(detector.querySelector("time")).toHaveAttribute("dateTime", "2026-12-20T07:00:00Z")
  })

  it("shows router session incident detail and keeps unknown causes readable", async () => {
    served.operations = {
      status: "degraded",
      incidents: [
        {
          incident_id: "inc-9",
          pop: "iad1",
          kind: "controller",
          resolved_at: null,
          opened_at: "2026-12-20T08:00:00Z",
          updated_at: "2026-12-20T09:00:00Z",
          causes: ["router_session_down", "future_cause"],
          detail: "Router sessions at iad1: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)",
        },
      ],
    }
    await renderSystem()
    const controller = screen.getByLabelText("Open controller incident")
    expect(controller).toHaveTextContent("router session down, future_cause")
    expect(controller).toHaveTextContent("Router sessions at iad1: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)")
  })
})

describe("what it is allowed to do", () => {
  it.each([
    [{}, "ModeEnforced"],
    [{ mode: "dry-run" }, "ModeDry run"],
    [{ status: "standby" }, "ModeStandby"],
    [{ mode: undefined }, "ModeNot known"],
  ] as const)("says it for %o", async (change, words) => {
    Object.assign(served, change)
    await renderSystem()
    expect(await region("This controller")).toHaveTextContent(words)
  })

  it("does not guess at the automation or the sign-in", async () => {
    delete served.automation
    served.auth_mode = "future"
    await renderSystem()
    expect(await region("This controller")).toHaveTextContent("AutomationNot knownThe controller did not say.")
    expect(await region("This controller")).toHaveTextContent("Sign-inNot known")
  })

  it("tells an automation that could not be read from one that the controller did not name", async () => {
    served.automation = { state: "unknown" }
    await renderSystem()
    expect(await region("This controller")).toHaveTextContent("AutomationNot knownThe controller could not read it. Detectors may be adding nothing.")
  })

  it.each([
    ["no lease in use", speaker(), "LeaseNone"],
    ["a renewed one", speaker({}), "LeaseRenewed"],
    ["an overdue one", speaker({ renewal_overdue: true }), "LeaseRenewal is overdue"],
    ["an expired one", speaker({ state: "expired" }), "LeaseOver"],
    ["an unknown one", speaker({ state: "unknown" }), "LeaseNot known"],
    ["no speaker metadata", undefined, "LeaseNot known"],
  ] as const)("says whether rules end without the controller: %s", async (_, value, words) => {
    Object.assign(served, { speaker: value })
    await renderSystem()
    expect(await region("Speaker")).toHaveTextContent(words)
  })
})

describe("the rest of the page", () => {
  it("marks the own location, and says how much is stored", async () => {
    await renderSystem()
    const locations = within(await region("Locations"))
    expect((await locations.findByText("iad1")).closest("li")).toHaveTextContent("iad1this controller3 active rules")
    expect(locations.getByText("ams1").closest("li")).toHaveTextContent(/^ams11 active rule$/)
    expect(locations.getByText("1,213 rules and 4,325 reports are stored.")).toBeInTheDocument()
  })

  it("loads the settings and the speaker rules only when somebody opens them", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { pop: "iad1" }, loaded_at: "2026-12-20T08:00:00Z" }))
    controller.route("GET", "/v1/speaker/routes", () => failure(503))
    await renderSystem()
    expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(0)
    expect(controller.calls("GET", "/v1/speaker/routes")).toHaveLength(0)

    const show = screen.getByRole("button", { name: "Show running settings" })
    expect(show).toHaveAttribute("aria-expanded", "false")
    fireEvent.click(show)
    expect(await screen.findByLabelText("Running settings", { selector: "pre" })).toHaveTextContent('"pop": "iad1"')
    fireEvent.click(screen.getByRole("button", { name: "Show speaker rules" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/speaker/routes").length).toBeGreaterThan(0))
    fireEvent.click(screen.getByRole("button", { name: "Hide running settings" }))
    expect(screen.queryByLabelText("Running settings", { selector: "pre" })).not.toBeInTheDocument()
  })
})
