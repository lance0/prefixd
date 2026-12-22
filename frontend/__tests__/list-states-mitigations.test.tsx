import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import type { Mitigation } from "@/lib/api"
import { formatTimestamp } from "@/lib/format"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { deferred, failure, renderApp, useFakeController } from "./support/fake-controller"
import { loaded, paginationEvents, serveMitigations } from "./support/list-states"

const controller = useFakeController()

describe("list states", () => {
  it("shows a failed mitigations fetch as an error with retry, never as an empty table", async () => {
    serveMitigations(controller, () => failure(502))
    renderApp(<MitigationsContentLive />)
    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load mitigations")
    expect(screen.getByRole("alert")).toHaveTextContent("Rules may still be active")
    expect(screen.queryByRole("table")).not.toBeInTheDocument()
    expect(screen.queryByText(/No mitigations/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Retry mitigations" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2))
  })

  it("keeps the toolbar usable while showing skeleton rows for the first load", async () => {
    serveMitigations(controller, () => deferred<Response>().promise)
    renderApp(<MitigationsContentLive />)
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
    expect(screen.getByRole("status", { name: "Loading mitigations" })).toBeInTheDocument()
    expect(screen.getByPlaceholderText("Search IP, vector or ID…")).toBeEnabled()
  })

  it("separates an empty status selection from a search that matches nothing", async () => {
    serveMitigations(controller, loaded([]))
    renderApp(<MitigationsContentLive />)
    expect(await screen.findByText("No mitigations with these statuses")).toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText("Search IP, vector or ID…"), { target: { value: "198.51.100.9" } })
    expect(await screen.findByText("No matching mitigations")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Clear search and filters" }))
    expect(screen.getByPlaceholderText("Search IP, vector or ID…")).toHaveValue("")
    expect(await screen.findByText("No mitigations with these statuses")).toBeInTheDocument()
  })

  it("exposes status filters as pressed toggles", async () => {
    serveMitigations(controller, loaded([]))
    renderApp(<MitigationsContentLive />)
    const active = await screen.findByRole("button", { name: "active" })
    expect(active).toHaveAttribute("aria-pressed", "true")
    fireEvent.click(active)
    expect(active).toHaveAttribute("aria-pressed", "false")
    expect(screen.getByRole("button", { name: "expired" })).toHaveAttribute("aria-pressed", "false")
  })

  it("offers only the statuses this version writes", async () => {
    serveMitigations(controller, loaded([]))
    renderApp(<MitigationsContentLive />)
    await screen.findByRole("button", { name: "active" })

    const group = screen.getByRole("group", { name: "Status" })
    expect(within(group).getAllByRole("button").map((button) => button.textContent?.trim().toLowerCase()))
      .toEqual(["active", "expired", "withdrawn", "withdrawing"])
    expect(within(group).queryByRole("button", { name: "pending" })).not.toBeInTheDocument()
    expect(within(group).queryByRole("button", { name: "rejected" })).not.toBeInTheDocument()
    expect(within(group).queryByRole("button", { name: "escalated" })).not.toBeInTheDocument()
  })

  it.each(["active", "escalated"] as const)("keeps %s rows live with expiry and withdrawal controls", async (status) => {
    const expiresAt = new Date(Date.now() + 26 * 60_000 + 30_000).toISOString()

    const now = new Date().toISOString()

    const mitigation: Mitigation = {
      mitigation_id: "m-1", scope_hash: "scope-1", status, customer_id: null, service_id: null, pop: "iad1",
      victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "police", rate_bps: 5_000_000,
      dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53], created_at: now, updated_at: now,
      expires_at: expiresAt, withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "e-1", last_event_id: "e-1",
      reason: "udp flood", acknowledged_at: null, acknowledged_by: null,
    }

    serveMitigations(controller, loaded([mitigation]))
    renderApp(<MitigationsContentLive />)
    const deadline = await screen.findByText(formatTimestamp(expiresAt))
    expect(deadline).toBeVisible()
    expect(deadline.closest("td")).toHaveTextContent(/Expires in 26m/)
    expect(deadline.closest("td")?.querySelector("time")).toHaveAttribute("dateTime", expiresAt)
    expect(screen.getByRole("button", { name: "Withdraw mitigation" })).toBeEnabled()
    const checkbox = screen.getByRole("checkbox", { name: "Select mitigation 203.0.113.10" })
    fireEvent.click(checkbox)
    expect(checkbox).toBeChecked()
  })

  it("renders a stored pending row without live expiry or withdrawal controls", async () => {
    const expiresAt = new Date(Date.now() + 26 * 60_000 + 30_000).toISOString()
    const now = new Date().toISOString()

    const mitigation: Mitigation = {
      mitigation_id: "m-1", scope_hash: "scope-1", status: "pending", customer_id: null, service_id: null, pop: "iad1",
      victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "police", rate_bps: 5_000_000,
      dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53], created_at: now, updated_at: now,
      expires_at: expiresAt, withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "e-1", last_event_id: "e-1",
      reason: "udp flood", acknowledged_at: null, acknowledged_by: null,
    }

    serveMitigations(controller, loaded([mitigation]))
    renderApp(<MitigationsContentLive />)
    const deadline = await screen.findByText(formatTimestamp(expiresAt))
    expect(deadline.closest("td")).not.toHaveTextContent(/Expires in/)
    expect(screen.getAllByText("pending").length).toBeGreaterThan(0)
    expect(screen.queryByRole("button", { name: "Withdraw mitigation" })).not.toBeInTheDocument()
    expect(screen.queryByRole("checkbox", { name: "Select mitigation 203.0.113.10" })).not.toBeInTheDocument()
  })

  it("tags only dry-run-origin rows as simulations", async () => {
    const now = new Date().toISOString()

    const base: Mitigation = {
      mitigation_id: "m-1", scope_hash: "scope-1", status: "active", customer_id: null, service_id: null, pop: "iad1",
      victim_ip: "203.0.113.1", vector: "udp_flood", action_type: "discard", rate_bps: null,
      dst_prefix: "203.0.113.1/32", protocol: 17, dst_ports: [53], created_at: now, updated_at: now,
      expires_at: new Date(Date.now() + 600_000).toISOString(), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "e-1",
      last_event_id: "e-1", reason: "udp flood", acknowledged_at: null, acknowledged_by: null, origin_mode: "dry-run",
    }

    serveMitigations(controller, loaded([
      base,
      { ...base, mitigation_id: "m-2", victim_ip: "203.0.113.2", origin_mode: "enforced" },
      { ...base, mitigation_id: "m-3", victim_ip: "203.0.113.3", origin_mode: null },
    ]))
    renderApp(<MitigationsContentLive />)
    await screen.findByRole("link", { name: "203.0.113.1" })
    const rowFor = (ip: string) => screen.getByRole("link", { name: ip }).closest("tr")

    expect(rowFor("203.0.113.1")).toHaveTextContent("Simulation")
    expect(rowFor("203.0.113.2")).not.toHaveTextContent("Simulation")
    expect(rowFor("203.0.113.3")).not.toHaveTextContent(/Simulation|Origin unknown/)
  })
})

describe("list pagination", () => {
  it("returns to the first matching page when mitigation search leaves multiple pages", async () => {
    const mitigations: Mitigation[] = paginationEvents.map((event, index) => ({
      mitigation_id: `mitigation-${index + 1}`, scope_hash: `scope-${index + 1}`, status: "active",
      customer_id: null, service_id: null, pop: "iad1", victim_ip: index === 0 ? "198.51.100.1" : event.victim_ip,
      vector: "udp_flood", action_type: "discard", rate_bps: null, dst_prefix: `${index === 0 ? "198.51.100.1" : event.victim_ip}/32`,
      protocol: 17, dst_ports: [], created_at: event.event_timestamp, updated_at: event.event_timestamp,
      expires_at: "2026-10-24T12:00:00Z", withdrawn_at: null, triggering_event_id: event.event_id,
      last_event_id: event.event_id, reason: "flood", acknowledged_at: null, acknowledged_by: null,
    }))

    serveMitigations(controller, loaded(mitigations))
    renderApp(<MitigationsContentLive />)
    await screen.findByText("Page 1")
    fireEvent.click(screen.getByRole("button", { name: "Next" }))
    await screen.findByText("Page 2")
    fireEvent.click(screen.getByRole("button", { name: "Next" }))
    await screen.findByText("Page 3")
    fireEvent.change(screen.getByRole("textbox", { name: "Search mitigations" }), { target: { value: "203.0.113." } })
    expect(await screen.findByText("Page 1")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "203.0.113.2" })).toBeInTheDocument()
  })
})
