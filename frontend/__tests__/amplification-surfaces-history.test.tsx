import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { EventDetailPanel } from "@/components/dashboard/event-detail-panel"
import { RulesView } from "@/components/dashboard/rules-view"
import type { Event } from "@/lib/api"
import { json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds } from "./support/list-page"
import {
  createdAt, installAmplificationEnvironment, rule, sourcePortRule,
} from "./support/amplification-surfaces"

const controller = useFakeController()

installAmplificationEnvironment(controller)

describe("amplification match display", () => {
  it("distinguishes split destinations on desktop and mobile without hiding the full match", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))

    const mitigations = [
      rule("first", { dst_ports: [53, 80, 123, 443, 5353] }),
      rule("second", { dst_ports: [8080] }),
      sourcePortRule,
    ]

    controller.route("GET", "/v1/mitigations", () => json({ mitigations, count: 3, next_cursor: null, has_more: false }))
    renderApp(<RulesView />, { url: "/mitigations" })
    await waitFor(() => expect(itemIds()).toHaveLength(3))
    expect(itemButton("first").closest("tr")).toHaveTextContent("UDP 5 ports")
    expect(itemButton("second").closest("tr")).toHaveTextContent("UDP 8080")
    // The rest is in the hint and in the record.
    expect(screen.getByText("UDP 5 ports")).toHaveAttribute("title", "UDP dst 53, 80, 123, 443, 5353")
    fireEvent.click(itemButton("first"))
    fireEvent.click(await screen.findByRole("button", { name: "Decision, history and full record" }))
    expect((await screen.findAllByText(/dst 53, 80, 123, 443, 5353/)).length).toBeGreaterThan(0)
  })

  it("shows source ports, fragments and packet length in the mitigation list", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    await act(async () => {
      renderApp(<RulesView />, { url: "/mitigations" })
    })
    await settle()
    const ids = itemIds()
    expect(ids.length).toBeGreaterThan(2)

    // The list says that there is more, and the record says what.
    for (const id of ids) expect(itemButton(id ?? "").closest("tr")).toHaveTextContent("UDP, more conditions")
    const words = () => screen.getByRole("complementary", { name: "Details" }).textContent
    fireEvent.click(itemButton(sourcePortRule.mitigation_id))
    fireEvent.click(await screen.findByRole("button", { name: "Decision, history and full record" }))
    expect(words()).toMatch(/123, 389, 1900, 3702, 5353/)
  })

  it("shows the event's top source ports, and nothing when the detector sent none", () => {
    const event: Event = {
      event_id: "event-amp", external_event_id: null, pop: "iad1", action: "ban", source: "fastnetmon", event_timestamp: createdAt,
      ingested_at: createdAt, victim_ip: "203.0.113.10", vector: "udp_amplification", protocol: 17,
      bps: 1_000_000_000, pps: 100_000, top_dst_ports_json: "[]", top_src_ports_json: "[123,389]", confidence: 0.9,
    }

    const { rerender } = renderApp(<EventDetailPanel Title="h2" event={event} onClose={vi.fn()} />)
    expect(screen.getByText("From ports").nextSibling).toHaveTextContent("123, 389")
    rerender(<EventDetailPanel Title="h2" event={{ ...event, top_src_ports_json: null }} onClose={vi.fn()} />)
    expect(screen.queryByText("From ports")).not.toBeInTheDocument()
  })
})
