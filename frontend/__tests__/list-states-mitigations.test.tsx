import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import type { Mitigation } from "@/lib/api"
import { NowProvider } from "@/components/dashboard/now-provider"
import { RulesView } from "@/components/dashboard/rules-view"
import { WebSocketProvider } from "@/components/websocket-provider"
import { deferred, failure, renderApp, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, typeAndEnter, windowWidth } from "./support/list-page"
import { loaded, serveMitigations } from "./support/list-states"
import { choose } from "./support/native-select"

const controller = useFakeController()

beforeEach(() => windowWidth(1440))

const status = () => screen.getByRole("combobox", { name: "Status" })

describe("list states", () => {
  it("shows a failed mitigations fetch as an error with retry, never as an empty table", async () => {
    serveMitigations(controller, () => failure(502))
    renderApp(<RulesView />)
    expect(await screen.findByRole("alert")).toHaveTextContent("The active rules could not be loaded")
    expect(screen.getByRole("alert")).toHaveTextContent("Rules can still be active")
    expect(screen.queryByRole("table")).not.toBeInTheDocument()
    expect(screen.queryByText(/No active rules/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2))
  })

  it("keeps the filters usable while showing skeleton rows for the first load", async () => {
    serveMitigations(controller, () => deferred<Response>().promise)
    renderApp(<RulesView />)
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
    expect(screen.getByRole("status", { name: "Loading active rules" })).toBeInTheDocument()
    expect(screen.getByRole("searchbox", { name: "Search rules" })).toBeEnabled()
  })

  it("separates no active rules from a search that matches nothing", async () => {
    serveMitigations(controller, loaded([]))
    renderApp(<RulesView />)
    expect(await screen.findByText("No active rules")).toBeInTheDocument()

    typeAndEnter("Search rules", "198.51.100.9")
    expect(await screen.findByText("No active rules match these filters")).toBeInTheDocument()
    fireEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0])
    expect(screen.getByRole("searchbox", { name: "Search rules" })).toHaveValue("")
    expect(await screen.findByText("No active rules")).toBeInTheDocument()
  })

  it("opens with every rule that can still be in effect, also one that is being removed", async () => {
    serveMitigations(controller, loaded([]))
    renderApp(<RulesView />)
    await screen.findByText("No active rules")
    expect(status()).toHaveValue("active")
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("status")).toBe("active,escalated,withdrawing")
  })

  it("offers only the statuses this version writes", async () => {
    serveMitigations(controller, loaded([]))
    renderApp(<RulesView />)
    await screen.findByText("No active rules")
    expect(within(status()).getAllByRole("option").map(({ textContent }) => textContent)).toEqual(["Any status", "Active", "Being removed", "Ended", "Time ran out", "Withdrawn"])

    for (const [name, asked] of [["Ended", "expired,withdrawn"], ["Time ran out", "expired"], ["Withdrawn", "withdrawn"], ["Being removed", "withdrawing"]]) {
      await choose(status(), name)
      await waitFor(() => expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("status")).toBe(asked))
    }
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
    renderApp(<WebSocketProvider><NowProvider><RulesView /></NowProvider></WebSocketProvider>)
    await waitFor(() => expect(itemIds()).toEqual(["m-1"]))
    expect(itemButton("m-1").closest("tr")).toHaveTextContent("26 min")
    const checkbox = screen.getByRole("checkbox", { name: "Select the rule for 203.0.113.10" })
    fireEvent.click(checkbox)
    expect(checkbox).toBeChecked()
    expect(window.location.search).toBe("")
    fireEvent.click(itemButton("m-1"))
    expect(window.location.search).toBe("?id=m-1")
    expect(within(await screen.findByRole("complementary", { name: "Details" })).getByRole("button", { name: /^Withdraw/ })).toBeEnabled()
  })

  it("shows a stored pending row as not active, without withdrawal controls", async () => {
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
    renderApp(<WebSocketProvider><NowProvider><RulesView /></NowProvider></WebSocketProvider>)
    await waitFor(() => expect(itemIds()).toEqual(["m-1"]))
    expect(itemButton("m-1").closest("tr")).toHaveTextContent("Not active")
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
    fireEvent.click(itemButton("m-1"))
    expect(within(await screen.findByRole("complementary", { name: "Details" })).queryByRole("button", { name: /^Withdraw/ })).not.toBeInTheDocument()
  })

  it("says only of rules from a dry run that they are from one", async () => {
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
    renderApp(<WebSocketProvider><NowProvider><RulesView /></NowProvider></WebSocketProvider>)
    await waitFor(() => expect(itemIds()).toHaveLength(3))
    const rowFor = (id: string) => itemButton(id).closest("tr")

    expect(rowFor("m-1")).toHaveTextContent("Dry run")
    expect(rowFor("m-2")).not.toHaveTextContent("Dry run")
    expect(rowFor("m-3")).not.toHaveTextContent("Dry run")
  })
})
