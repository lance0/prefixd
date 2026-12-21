import { cleanup, screen, waitFor } from "@testing-library/react"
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
  async function pill(operations: HealthResponse["operations"]) {
    const health: Omit<HealthResponse, "bgp_session_up"> = {
      status: "healthy", version: "0.29.0", pop: "edge-1", uptime_seconds: 3600, bgp_sessions: {},
      active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials",
    }

    if (operations) health.operations = operations
    controller.route("GET", "/v1/health/detail", () => json(health))
    renderApp(<AdminPage />, { url: "/admin" })

    return waitFor(() => {
      const shown = screen.getByText("Operations incident").closest("[data-slot=card]")?.querySelector("[data-tone]")

      expect(shown).toBeInstanceOf(HTMLElement)

      return shown!
    })
  }

  it.each([
    ["ok", "success"],
    ["not_evaluated", "neutral"],
    ["unknown", "neutral"],
    ["degraded", "warning"],
  ] as const)("shows %s with the %s tone", async (status, tone) => {
    const shown = await pill({ status, incident: null })
    expect(shown).toHaveTextContent(status)
    expect(shown).toHaveAttribute("data-tone", tone)
  })

  it("never shows a missing operations field as healthy", async () => {
    const shown = await pill(undefined)
    expect(shown).toHaveTextContent("unavailable")
    expect(shown).toHaveAttribute("data-tone", "neutral")
  })
})
