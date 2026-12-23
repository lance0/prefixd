import { act, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { EventDetailPanel } from "@/components/dashboard/event-detail-panel"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import type { Event } from "@/lib/api"
import { json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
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
    renderApp(<MitigationsContentLive />, { url: "/mitigations" })
    const long = await screen.findByText("UDP dst 53, 80, 123 +2", { selector: "td" })
    expect(long).toHaveAttribute("title", "Destination ports: 53, 80, 123, 443, 5353")
    expect(screen.getByText(/UDP dst 53, 80, 123 \+2 · created/)).toHaveAttribute("title", long.title)
    expect(screen.getByText("UDP dst 8080", { selector: "td" })).toBeVisible()
    expect(screen.getByText(/^UDP from .* src /, { selector: "td" })).not.toHaveTextContent("dst")
  })

  it("shows source ports, fragments and packet length in the mitigation list", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    await act(async () => {
      renderApp(<MitigationsContentLive />, { url: "/mitigations" })
    })
    await settle()
    const ports = await screen.findByText("UDP from 198.51.100.0/24 src 123, 389, 1900, 3702, 5353, 11211", { selector: "td" })
    // A long port list wraps inside its cell instead of widening the table.
    expect(ports).toHaveClass("whitespace-normal", "break-words")
    expect(screen.getByText("UDP non-first fragments", { selector: "td" })).toBeInTheDocument()
    expect(screen.getByText("UDP src 11211 length 1000–65535 B", { selector: "td" })).toBeInTheDocument()
  })

  it("shows the event's top source ports, and nothing when the detector sent none", () => {
    const event: Event = {
      event_id: "event-amp", external_event_id: null, action: "ban", source: "fastnetmon", event_timestamp: createdAt,
      ingested_at: createdAt, victim_ip: "203.0.113.10", vector: "udp_amplification", protocol: 17,
      bps: 1_000_000_000, pps: 100_000, top_dst_ports_json: "[]", top_src_ports_json: "[123,389]", confidence: 0.9,
    }

    const { rerender } = renderApp(<EventDetailPanel Title="h2" event={event} onClose={vi.fn()} />)
    expect(screen.getByText("From ports").nextSibling).toHaveTextContent("123, 389")
    rerender(<EventDetailPanel Title="h2" event={{ ...event, top_src_ports_json: null }} onClose={vi.fn()} />)
    expect(screen.queryByText("From ports")).not.toBeInTheDocument()
  })
})
