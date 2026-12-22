import { cleanup, fireEvent, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import type { AuditEntry } from "@/lib/api"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { paginationEvents } from "./support/list-states"

const controller = useFakeController()

describe("list states", () => {
  it("shows the audit log's readable coded error and never the raw body or extra fields", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/audit", () => json({
      code: "storage_unavailable",
      error: "The database could not complete the request; check the current state before retrying.",
      details: { reason: "submitted value 203.0.113.10" },
      echo: "submitted value 203.0.113.10",
    }, 503))
    renderApp(<AuditLogContentLive />)
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("The database could not complete the request")
    expect(alert).toHaveTextContent("before retrying. Recorded entries")
    expect(alert).not.toHaveTextContent("submitted value")
    expect(alert).not.toHaveTextContent('"code"')

    cleanup()

    controller.route("GET", "/v1/audit", () => new Response("submitted value 203.0.113.10", { status: 503 }))
    renderApp(<AuditLogContentLive />)
    const uncoded = await screen.findByRole("alert")
    expect(uncoded).toHaveTextContent("API error 503")
    expect(uncoded).not.toHaveTextContent("submitted value")
  })
})

describe("list pagination", () => {
  it("returns to the first matching page when audit search leaves multiple pages", async () => {
    const entries: AuditEntry[] = paginationEvents.map((event, index) => ({
      audit_id: `audit-${index + 1}`, timestamp: event.event_timestamp, schema_version: 1,
      actor_type: "operator", actor_id: "alice", action: "mitigation.withdrawn",
      target_type: "mitigation", target_id: `route-${index + 1}`, details: { group: index === 0 ? "outside" : "matching" },
    }))

    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/audit", () => json({ entries, count: entries.length, next_cursor: null, has_more: false }))
    renderApp(<AuditLogContentLive />)
    await screen.findByText("Page 1 of 3")
    fireEvent.click(screen.getByRole("button", { name: "Next" }))
    fireEvent.click(screen.getByRole("button", { name: "Next" }))
    fireEvent.change(screen.getByRole("textbox", { name: "Search audit log" }), { target: { value: "matching" } })
    expect(await screen.findByText("Page 1 of 2")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "route-2" })).toHaveAttribute("href", "/mitigations/route-2")
  })
})
