import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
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
  }))
  controller.route("GET", "/v1/stats", () => json({
    total_active: 0,
    total_mitigations: 0,
    total_events: 0,
    pops: [],
  }))
  controller.route("GET", "/v1/safelist", () => json([]))
  controller.route("GET", "/v1/pops", () => json([]))
  controller.route("GET", "/v1/operators", () => json({ operators: [], count: 0 }))
})

afterEach(cleanup)

async function addSafelist(prefix: string) {
  fireEvent.change(await screen.findByRole("textbox", { name: "Safelist prefix" }), { target: { value: prefix } })
  fireEvent.click(screen.getByRole("button", { name: "Add" }))
  await waitFor(() => expect(controller.calls("POST", "/v1/safelist")).toHaveLength(1))
}

describe("safelist additions", () => {
  it("shows withdrawn mitigations and the host FlowSpec note after a complete add", async () => {
    const id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d"
    controller.route("POST", "/v1/safelist", () => json({ withdrawn_mitigation_ids: [id] }, 201))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.10/32")
    const status = await screen.findByRole("status")
    expect(status).toHaveTextContent("Added 203.0.113.10/32 to safelist.")
    expect(status).toHaveTextContent(`Withdrawn mitigations: ${id}`)
    expect(status).toHaveTextContent("Covered host FlowSpec rules are not withdrawn.")
    expect(screen.queryByText("Safelist entry saved, but some covered rules may still be in place.")).not.toBeInTheDocument()
  })

  it("warns instead of reporting success when withdrawal_error is present", async () => {
    const id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d"
    const error = "an overlapping mitigation was not confirmed withdrawn; reconciliation retries it"
    controller.route("POST", "/v1/safelist", () => json({ withdrawn_mitigation_ids: [id], withdrawal_error: error }, 201))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.10/32")
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Safelist entry saved, but some covered rules may still be in place.")
    expect(alert).toHaveTextContent(error)
    expect(alert).toHaveTextContent(`Withdrawn mitigations: ${id}`)
    expect(alert).toHaveTextContent("Covered host FlowSpec rules are not withdrawn.")
    // An ip filter would hide covering rules such as 203.0.113.0/24.
    // All statuses: withdrawal also covers legacy escalated rows, which the active filter hides.
    const review = within(alert).getByRole("link", { name: "Review all mitigations" })
    expect(review).toHaveAttribute("href", "/mitigations?status=all")
    expect(review.getAttribute("href")).not.toMatch(/[?&](ip|q)=/)
    expect(screen.queryByText("Added 203.0.113.10/32 to safelist.")).not.toBeInTheDocument()
  })

  it("shows the warning while the list refresh never answers", async () => {
    const error = "an overlapping mitigation was not confirmed withdrawn; reconciliation retries it"
    let reads = 0
    controller.route("GET", "/v1/safelist", () => (reads++ === 0 ? json([]) : new Promise<Response>(() => {})))
    controller.route("POST", "/v1/safelist", () => json({ withdrawn_mitigation_ids: [], withdrawal_error: error }, 201))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.20/32")
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent(error)
    expect(reads).toBe(2)
  })

  it("treats a response without withdrawal_error as a complete add", async () => {
    controller.route("POST", "/v1/safelist", () => json({}, 201))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.30/32")
    const status = await screen.findByRole("status")
    expect(status).toHaveTextContent("Added 203.0.113.30/32 to safelist.")
    expect(status).toHaveTextContent("Covered host FlowSpec rules are not withdrawn.")
    expect(status).not.toHaveTextContent("Withdrawn mitigations:")
    expect(screen.queryByText("Safelist entry saved, but some covered rules may still be in place.")).not.toBeInTheDocument()
  })
})
