import { cleanup, screen } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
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
