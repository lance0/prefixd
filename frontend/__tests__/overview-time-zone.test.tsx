import { describe, expect, it, vi } from "vitest"
import { fireEvent, screen, waitFor } from "@testing-library/react"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { RuleSummary } from "@/components/dashboard/rule-details"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { ruleRow } from "@/lib/rule-row"
import type { RuleState } from "@/lib/rule-state"
import type { AuditEntry, Mitigation } from "@/lib/api"
import { TimeReadout, installTimeZoneSetup } from "./support/time-zone-preferences"

const controller = useFakeController()
const stamp = "2026-11-01T06:30:00Z"

const held: RuleState = { id: "held", group: "held", line: "none", problem: null, detail: null }

installTimeZoneSetup()

describe("browser display timezone", () => {
  it("rerenders real mitigation and audit views without changing timestamps, TTL or API queries", async () => {
    const now = Date.parse("2026-11-01T05:00:00Z")
    vi.spyOn(Date, "now").mockReturnValue(now)
    const expires = "2026-11-01T06:05:00Z"

    const mitigation: Mitigation = {
      mitigation_id: "rule-1", scope_hash: "scope-1", status: "active",
      customer_id: null, service_id: null, pop: "example", victim_ip: "192.0.2.10",
      dst_prefix: "192.0.2.10/32", action_type: "discard", rate_bps: null,
      vector: "unknown", protocol: null, dst_ports: [], reason: "owned fixture",
      created_at: stamp, updated_at: stamp, expires_at: expires, withdrawn_at: null,
      triggering_event_id: "event-1", last_event_id: "event-1",
      acknowledged_at: null, acknowledged_by: null,
    }

    const audit: AuditEntry = {
      audit_id: "audit-1", schema_version: 1, timestamp: stamp, actor_type: "system", actor_id: null,
      action: "mitigation.created", target_type: "mitigation", target_id: "rule-1", details: {},
    }

    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/audit", () => json({ entries: [audit], count: 1, next_cursor: null, has_more: false }))
    const { container } = renderApp(<TimeZoneProvider><TimeReadout /><RuleSummary row={ruleRow(mitigation, held, { byAddress: new Map(), byId: new Map() })} attack={null} /><AuditLogContentLive /></TimeZoneProvider>)
    expect((await screen.findAllByTitle("01 Nov 06:30:00 UTC"))[0]).toHaveTextContent("06:30:00")
    expect(screen.getByRole("timer")).toHaveTextContent(/^65.min$/)
    const requests = controller.requests.map(request => [request.method, request.path, request.query.toString()])
    fireEvent.click(screen.getByRole("button", { name: "Choose New York" }))
    expect(screen.getByTitle("01 Nov 01:05:00 UTC-05:00")).toBeInTheDocument()
    expect(screen.getAllByTitle("01 Nov 01:30:00 UTC-05:00")[0]).toHaveTextContent("01:30:00")
    expect(screen.getByRole("timer")).toHaveTextContent(/^65.min$/)
    expect(container.querySelector(`time[datetime="${expires}"]`)).toBeInTheDocument()
    expect(container.querySelector(`time[datetime="${stamp}"]`)).toBeInTheDocument()
    await waitFor(() => expect(controller.requests.map(request => [request.method, request.path, request.query.toString()])).toEqual(requests))
  })
})
