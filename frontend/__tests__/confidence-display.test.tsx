import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { formatConfidence } from "@/lib/confidence"
import { ConfidenceBar } from "@/components/dashboard/confidence-bar"
import { EventDetailPanel } from "@/components/dashboard/event-detail-panel"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { Search } from "@/components/dashboard/search"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import type { Event } from "@/lib/api"
import { json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const event: Event = {
  event_id: "event-1", external_event_id: null, pop: "iad1", action: "ban", source: "fastnetmon",
  event_timestamp: "2026-10-18T12:00:00Z", ingested_at: "2026-10-18T12:00:01Z",
  victim_ip: "203.0.113.10", vector: "udp_flood", protocol: 17,
  bps: null, pps: null, top_dst_ports_json: "[53]", confidence: 0.95,
}

// JSON cannot carry NaN, so the API's invalid confidence is an out-of-range fraction.
const events = [0.95, 0, null, 1.5].map((confidence, index) => ({
  ...event, confidence, event_id: `event-${index}`, victim_ip: `203.0.113.${index + 10}`,
}))

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("viewer"))
  vi.clearAllMocks()
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({
    media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn(),
  })))
  controller.route("GET", "/v1/events", () => json({ events, count: events.length, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/mitigations", () => json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
})

describe("confidence fraction formatting", () => {
  it.each([
    [undefined, "Unavailable"], [null, "Unavailable"],
    [Number.NaN, "Invalid"], [Infinity, "Invalid"], [-Infinity, "Invalid"],
    [-0.1, "Invalid"], [1.1, "Invalid"],
    [0, "0%"], [0.499, "50%"], [0.5, "50%"], [0.799, "80%"],
    [0.8, "80%"], [0.95, "95%"], [1, "100%"],
  ])("formats %s as %s without inventing evidence", (value, label) => {
    expect(formatConfidence(value)).toBe(label)
  })

  it.each([0, 0.499, 0.5, 0.799, 0.8, 0.95, 1])("uses fraction %s for the bar and its accessible value", (value) => {
    render(<ConfidenceBar value={value} />)
    const bar = screen.getByRole("meter", { name: "Confidence" })
    expect(bar).toHaveAttribute("aria-valuenow", String(value * 100))
    expect(bar).toHaveAttribute("aria-valuetext", formatConfidence(value))
    expect(bar.firstElementChild).toHaveStyle({ width: `${value * 100}%` })
    expect(bar.firstElementChild).toHaveClass(value >= 0.8 ? "bg-primary" : "bg-muted-foreground")
    expect(screen.getByText(formatConfidence(value))).toBeInTheDocument()
  })

  it.each([undefined, null, Number.NaN, Infinity, -0.1, 1.1])("does not draw a zero bar for unavailable or invalid %s", (value) => {
    render(<ConfidenceBar value={value} />)
    expect(screen.queryByRole("meter")).not.toBeInTheDocument()
    expect(screen.getByText(formatConfidence(value))).toBeInTheDocument()
  })
})

describe("confidence display callers", () => {
  it("shows API fractions, zero, missing and invalid confidence in event list rows", async () => {
    renderApp(<EventsContentLive />)
    await screen.findByText("203.0.113.10")

    for (const [index, label] of ["95%", "0%", "Unavailable", "Invalid"].entries()) {
      const row = screen.getByText(`203.0.113.${index + 10}`).closest("tr")!
      expect(within(row).getByText(label)).toBeInTheDocument()
      expect(within(row).queryByText("0.95%")).not.toBeInTheDocument()
    }
  })

  it.each([
    [0, "0%", "Low"], [0.499, "50%", "Low"], [0.5, "50%", "Medium"],
    [0.799, "80%", "Medium"], [0.8, "80%", "High"], [0.95, "95%", "High"],
    [1, "100%", "High"], [null, "Unavailable", null], [Number.NaN, "Invalid", null],
  ])("shows detail confidence %s with raw fraction classification", (confidence, label, level) => {
    renderApp(<EventDetailPanel Title="h2" event={{ ...event, confidence }} onClose={vi.fn()} />)
    const fact = screen.getByText("Confidence").nextElementSibling!
    expect(fact).toHaveTextContent(label)
    expect(fact).not.toHaveTextContent("0.95%")
    expect(fact).toHaveTextContent(level ? `${level}. How sure the detector is, not whether a rule works.` : "The detector sent no valid confidence.")
  })

  it("preserves zero and missing confidence in the reports that Search finds", async () => {
    const observer = class { observe() {} unobserve() {} disconnect() {} }
    const scrollIntoView = Object.getOwnPropertyDescriptor(Element.prototype, "scrollIntoView")
    Object.defineProperty(Element.prototype, "scrollIntoView", { configurable: true, value: vi.fn() })
    vi.stubGlobal("ResizeObserver", observer)

    try {
      signIn(controller, "credentials", operatorResponse("viewer"))
      renderApp(<Search open onOpenChange={vi.fn()} />)
      fireEvent.change(screen.getByRole("combobox", { name: "Search" }), { target: { value: "203.0.113" } })
      await waitFor(() => expect(controller.calls("GET", "/v1/events")).toHaveLength(1))
      await settle()

      for (const label of ["95%", "0%", "Unavailable", "Invalid"]) {
        expect(await screen.findByText(label)).toBeInTheDocument()
      }
    } finally {
      cleanup()
      vi.unstubAllGlobals()

      if (scrollIntoView) Object.defineProperty(Element.prototype, "scrollIntoView", scrollIntoView)
      else Reflect.deleteProperty(Element.prototype, "scrollIntoView")
    }
  })

  it("uses the same confidence states in IP history", async () => {
    controller.route("GET", "/v1/ip/203.0.113.10/history", () => json({ ip: "203.0.113.10", events, mitigations: [], customer: null, service: null }))
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })

    for (const label of ["95%", "0%", "Unavailable", "Invalid"]) {
      expect(await screen.findByText(label)).toBeInTheDocument()
    }
  })

  it("uses percentages and explicit missing confidence in the waiting signals of a confirming detector", async () => {
    controller.route("GET", "/v1/signals/corroborator/cache", () => json({
      total: events.length, by_source: [],
      signals: events.map(e => ({
        signal_id: e.event_id, source: e.source, vector: e.vector, confidence: e.confidence,
        customer_id: null, service_id: null, pop: null, interface: null,
        ingested_at: e.ingested_at, expires_at: "2026-10-18T13:00:00Z",
      })),
    }))
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/config/correlation", () => json({
      config: {
        enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1,
        sources: { fastnetmon: { weight: 1, type: "telemetry", confidence_mapping: {}, mode: "corroborating", match_dimensions: ["pop"] } },
      },
      loaded_at: "2026-10-18T12:00:00Z", revision: "rev-a",
    }))
    renderApp(<CorrelationPage />, { url: "/correlation?id=fastnetmon" })

    for (const label of [/^95% confidence/, /^0% confidence/, /^No confidence/, /^Invalid confidence/]) {
      expect(await screen.findByText(label)).toBeInTheDocument()
    }
  })
})
