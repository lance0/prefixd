import { cleanup, screen } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import type { HealthResponse } from "@/lib/api"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("viewer"))
  controller.route("GET", "/v1/health/detail", () => json({
    status: "healthy",
    version: "0.29.0",
    pop: "edge-1",
    uptime_seconds: 3600,
    bgp_sessions: {},
    active_mitigations: 0,
    database: "connected",
    gobgp: { status: "connected" },
    auth_mode: "credentials",
  }))
  controller.route("GET", "/v1/stats", () => json({
    total_active: 0,
    total_mitigations: 0,
    total_events: 0,
    pops: [],
  }))
  controller.route("GET", "/v1/safelist", () => json([]))
  controller.route("GET", "/v1/pops", () => json([]))
})

afterEach(cleanup)

describe("Administration status update check", () => {
  it("does not offer a comparison for a controller without a version", async () => {
    controller.route("GET", "/v1/health/detail", () => json({
      status: "healthy", pop: "edge-1", uptime_seconds: 3600, bgp_sessions: {},
      active_mitigations: 0, database: "connected", gobgp: { status: "connected" },
    }))
    renderApp(<AdminPage />, { url: "/admin" })

    expect(await screen.findByText(/Controller did not report a version/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Check for updates" })).toBeNull()
  })

  it("shows the explicit check beside the controller version", async () => {
    renderApp(<AdminPage />, { url: "/admin" })

    expect(await screen.findByRole("button", { name: "Check for updates" })).toBeInTheDocument()
    expect(screen.getByText("0.29.0")).toBeInTheDocument()
    expect(screen.getByText(/Checks GitHub from this browser/)).toBeInTheDocument()
  })
})

describe("Administration operations incident status", () => {
  async function check(operations: HealthResponse["operations"]) {
    const health: Omit<HealthResponse, "bgp_session_up"> = {
      status: "healthy", version: "0.29.0", pop: "edge-1", uptime_seconds: 3600, bgp_sessions: {},
      active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials",
    }

    if (operations) health.operations = operations
    controller.route("GET", "/v1/health/detail", () => json(health))
    renderApp(<AdminPage />, { url: "/admin" })

    const label = await screen.findByText("Incident check")

    return label.closest("div")!
  }

  it.each([
    ["ok", "No open incident", "text-success"],
    ["not_evaluated", "Not evaluated", "text-muted-foreground"],
    ["unknown", "Unknown", "text-muted-foreground"],
    ["degraded", "Incident open", "text-warning"],
  ] as const)("shows %s as %s in its own color", async (status, words, color) => {
    const shown = await check({ status, incidents: [] })
    expect(shown).toHaveTextContent(words)
    // The label above is always muted, so only the dot counts.
    expect(shown.querySelector("dd [aria-hidden]")).toHaveClass(color)
  })

  it("counts two open incidents when both classes are degraded", async () => {
    const shown = await check({
      status: "degraded",
      incidents: [
        { incident_id: "c1", pop: "edge-1", kind: "controller", causes: ["withdrawal_pending"], opened_at: "2026-12-21T02:00:00Z", updated_at: "2026-12-21T02:00:00Z", resolved_at: null },
        { incident_id: "d1", pop: "edge-1", kind: "detector", causes: ["detector_silent"], opened_at: "2026-12-21T02:00:00Z", updated_at: "2026-12-21T02:00:00Z", resolved_at: null },
      ],
    })
    expect(shown).toHaveTextContent("2 incidents open")
  })

  it("never shows a missing operations field as healthy", async () => {
    const shown = await check(undefined)
    expect(shown).toHaveTextContent("Unknown")
    expect(shown.querySelector(".text-success")).toBeNull()
  })
})
