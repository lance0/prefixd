import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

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
  fireEvent.click(await screen.findByRole("button", { name: "Protect an address" }))
  fireEvent.change(await screen.findByRole("textbox", { name: "Address or prefix" }), { target: { value: prefix } })
  fireEvent.click(screen.getByRole("button", { name: "Protect it" }))
  await waitFor(() => expect(controller.calls("POST", "/v1/safelist")).toHaveLength(1))
}

/** The answer above the list. The page has other status lines, for the search. */
async function notice() {
  return (await screen.findByText(/is protected now\./)).closest<HTMLElement>("[role=status]")
}

describe("safelist additions", () => {
  it("shows withdrawn mitigations and the host FlowSpec note after a complete add", async () => {
    const id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d"
    controller.route("POST", "/v1/safelist", () => json({ withdrawn_mitigation_ids: [id] }, 201))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.10/32")
    const status = await notice()
    expect(status).toHaveTextContent("203.0.113.10/32 is protected now.")
    expect(status).toHaveTextContent(`This rule was withdrawn: ${id}`)
    expect(status).toHaveTextContent("Blackholes and rules for networks are withdrawn. A scrubber diversion only starts to end now; Scrubbers shows when it is gone. Other rules for a single address stay until they end.")
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("warns instead of reporting success when withdrawal_error is present", async () => {
    const id = "7f72a903-63d1-4a4a-a5db-0517e0a7df1d"
    const error = "an overlapping mitigation was not confirmed withdrawn; reconciliation retries it"
    controller.route("POST", "/v1/safelist", () => json({ withdrawn_mitigation_ids: [id], withdrawal_error: error }, 201))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.10/32")
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("203.0.113.10/32 is protected now, but some rules for it can still be there.")
    expect(alert).toHaveTextContent(error)
    expect(alert).toHaveTextContent(`This rule was withdrawn: ${id}`)
    expect(alert).toHaveTextContent("Blackholes and rules for networks are withdrawn. A scrubber diversion only starts to end now; Scrubbers shows when it is gone. Other rules for a single address stay until they end.")
    // An ip filter would hide covering rules such as 203.0.113.0/24.
    // All statuses: withdrawal also covers legacy escalated rows, which the active filter hides.
    const review = within(alert).getByRole("link", { name: "Look at all rules" })
    expect(review).toHaveAttribute("href", "/mitigations?status=all")
    expect(review.getAttribute("href")).not.toMatch(/[?&](ip|q)=/)
    expect(screen.queryByText("is protected now.")).not.toBeInTheDocument()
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
    const status = await notice()
    expect(status).toHaveTextContent("203.0.113.30/32 is protected now.")
    expect(status).toHaveTextContent("Blackholes and rules for networks are withdrawn. A scrubber diversion only starts to end now; Scrubbers shows when it is gone. Other rules for a single address stay until they end.")
    expect(status).not.toHaveTextContent("withdrawn:")
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("matches an added address to its stored network and names the active rules", async () => {
    let reads = 0
    const added = { prefix: "192.0.2.10/32", reason: "test", added_by: "admin", added_at: "2026-12-23T10:00:00Z", expires_at: null }
    controller.route("GET", "/v1/safelist", () => json(reads++ === 0 ? [] : [added]))
    controller.route("POST", "/v1/safelist", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("192.0.2.10")
    const alert = await screen.findByRole("alert")
    await waitFor(() => {
      expect(alert).toHaveTextContent("192.0.2.10/32 is in the list. The controller's answer to the change got lost.")
      expect(within(screen.getByRole("list", { name: "Protected addresses" })).getByText("192.0.2.10/32")).toBeInTheDocument()
    })
    expect(alert).toHaveTextContent("Rules it covers are withdrawn within the next check, about 30 seconds; look at the active rules.")
    expect(within(alert).getByRole("link", { name: "active rules" })).toHaveAttribute("href", "/mitigations?status=active")
    expect(alert).not.toHaveTextContent("is not known")
    expect(screen.queryByRole("dialog", { name: "Protect an address" })).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/safelist").length).toBeGreaterThanOrEqual(2)
  })

  it.each([
    ["2001:0db8:0:0:0:0:0:1/128", "2001:db8::1"],
    ["192.0.2.10/32", "::ffff:192.0.2.10"],
  ])("matches stored %s when the add names it as %s", async (stored, typed) => {
    let reads = 0
    const added = { prefix: stored, reason: "test", added_by: "admin", added_at: "2026-12-23T10:00:00Z", expires_at: null }
    controller.route("GET", "/v1/safelist", () => json(reads++ === 0 ? [] : [added]))
    controller.route("POST", "/v1/safelist", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist(typed)
    const alert = await screen.findByRole("alert")
    await waitFor(() => expect(alert).toHaveTextContent(`${stored} is in the list. The controller's answer to the change got lost.`))
  })

  it("does not claim the entry is absent when the list cannot be read again", async () => {
    let reads = 0
    controller.route("GET", "/v1/safelist", () => (reads++ === 0 ? json([]) : failure(503)))
    controller.route("POST", "/v1/safelist", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await addSafelist("203.0.113.41/32")
    const alert = await screen.findByRole("alert")
    await waitFor(() => expect(alert).toHaveTextContent("The controller's answer to the change got lost. The list could not be read again, so whether 203.0.113.41/32 is there is not known."))
    expect(alert).not.toHaveTextContent("is not in the list")
    expect(controller.calls("GET", "/v1/safelist").length).toBeGreaterThanOrEqual(2)
  })
})
