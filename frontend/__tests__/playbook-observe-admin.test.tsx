import { describe, expect, it } from "vitest"
import { screen } from "@testing-library/react"
import AdminPage from "@/app/(dashboard)/admin/page"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { setupPlaybookObserve } from "./support/playbook-observe"

const controller = useFakeController()

setupPlaybookObserve(controller)

describe("observing playbooks in the test panel and status page", () => {
  it("lists observing playbooks from health detail on the status page", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    controller.route("GET", "/v1/health/detail", () => json({
      status: "healthy",
      version: "0.30.0",
      pop: "edge-1",
      uptime_seconds: 3600,
      bgp_sessions: {},
      active_mitigations: 0,
      database: "connected",
      gobgp: { status: "connected" },
      auth_mode: "credentials",
      observing_playbooks: ["tuned", "copy"],
    }))
    controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
    controller.route("GET", "/v1/safelist", () => json([]))
    controller.route("GET", "/v1/pops", () => json([]))
    renderApp(<AdminPage />, { url: "/admin" })
    const list = await screen.findByRole("list", { name: "Observing playbooks" })
    expect(list).toHaveTextContent("tuned")
    expect(list).toHaveTextContent("copy")
  })
})
