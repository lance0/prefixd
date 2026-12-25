import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { Suspense } from "react"
import { describe, expect, it, onTestFinished } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import type { Event, Mitigation } from "@/lib/api"
import { formatBps } from "@/lib/format"
import { failure, json, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const id = "00000000-0000-4000-8000-000000000123"
const ingested = new Date(Date.now() - 60_000).toISOString()

const mitigation: Mitigation = {
  mitigation_id: id, scope_hash: "scope", status: "active",
  customer_id: null, service_id: null, pop: "iad1", victim_ip: "203.0.113.10",
  vector: "udp_flood", action_type: "police", rate_bps: 10_000_000,
  dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53], src_ports: [],
  created_at: ingested, updated_at: ingested, expires_at: new Date(Date.now() + 300_000).toISOString(),
  withdrawn_at: null, triggering_event_id: "event-first", last_event_id: "event-last",
  reason: "flood", acknowledged_at: null, acknowledged_by: null,
}

function report(n: number): Event {
  const at = new Date(Date.parse(ingested) - n * 1000).toISOString()
  return {
    event_id: `event-${n}`, external_event_id: `detector-${n}`, pop: "iad1", source: n === 1 ? "fastnetmon" : `detector-${n}`,
    event_timestamp: at, ingested_at: at, victim_ip: "203.0.113.10", vector: "udp_flood",
    protocol: 17, bps: 1_000_000_000, pps: 100_000, top_dst_ports_json: "[53]", confidence: 0.9,
    action: "ban", outcome: "extended", outcome_mitigation_ids: [id],
  }
}

async function renderPage() {
  signIn(controller, "none", null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: ingested }))
  controller.route("GET", `/v1/mitigations/${id}`, () => json(mitigation))
  controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/audit", () => json({ entries: [], count: 0, next_cursor: null, has_more: false }))
  let app!: ReturnType<typeof renderApp>
  await act(async () => {
    app = renderApp(
      <Suspense fallback={null}>
        <MitigationDetailPage params={Promise.resolve({ id })} />
      </Suspense>,
      { url: `/mitigations/${id}` },
    )
  })
  await waitFor(() => expect(controller.calls("GET", `/v1/mitigations/${id}`)).toHaveLength(1))
  await settle()
  await settle()

  /** Reads the lists of events again, as the live feed does. */
  return () => act(async () => { await app.mutate()((key) => Array.isArray(key) && key[0] === "events" && key[1] === "list") })
}

describe("reports that kept a rule", () => {
  it("is folded and reads nothing until it opens, then pages 20 at a time", async () => {
    const first = Array.from({ length: 20 }, (_, index) => report(index + 1))
    controller.route("GET", "/v1/events", ({ query }) =>
      query.get("mitigation_id") !== id
        ? json({ events: [], count: 0, next_cursor: null, has_more: false })
        : query.has("cursor")
          ? json({ events: [report(21)], count: 1, next_cursor: null, has_more: false })
          : json({ events: first, count: 20, next_cursor: "e1.next", has_more: true }))
    await renderPage()

    const keptReads = () => controller.calls("GET", "/v1/events").filter(({ query }) => query.get("mitigation_id") === id)
    const toggle = screen.getByRole("button", { name: "Reports that kept this rule" })
    expect(toggle).toHaveAttribute("aria-expanded", "false")
    expect(keptReads()).toHaveLength(0)

    fireEvent.click(toggle)
    await waitFor(() => expect(keptReads()).toHaveLength(1))
    const read = keptReads()[0]
    expect(read.query.get("mitigation_id")).toBe(id)
    expect(read.query.get("limit")).toBe("20")
    expect(read.query.has("cursor")).toBe(false)

    const section = screen.getByRole("region", { name: "Reports that kept this rule" })
    expect(section).toHaveTextContent("A refused report that renewed this rule is not listed; its reason names the rule. Reports from before outcomes were stored, or removed by retention, can be missing.")
    const rows = await within(section).findAllByRole("listitem")
    expect(rows).toHaveLength(20)
    expect(rows[0]).toHaveTextContent("fastnetmon")
    expect(rows[0].textContent).toContain(formatBps(1_000_000_000))
    expect(rows[0].querySelector(`time[datetime="${first[0].ingested_at}"]`)).toBeInTheDocument()
    expect(within(rows[0]).getByRole("link", { name: "fastnetmon" })).toHaveAttribute("href", "/events?id=event-1")

    // The address history beside the panel lists the same report first.
    const beside = document.body.insertBefore(document.createElement("button"), document.body.firstChild)
    beside.dataset.item = "event-21"
    onTestFinished(() => beside.remove())
    fireEvent.click(within(section).getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(keptReads()).toHaveLength(2))
    const more = keptReads()[1]
    expect(more.query.get("mitigation_id")).toBe(id)
    expect(more.query.get("limit")).toBe("20")
    expect(more.query.get("cursor")).toBe("e1.next")
    await waitFor(() => expect(within(section).getAllByRole("listitem")).toHaveLength(21))
    expect(within(section).queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
    await waitFor(() => expect(within(section).getByRole("link", { name: "detector-21" })).toHaveFocus())
  })

  it("keeps the shown reports after Load more and offers the newer ones", async () => {
    let first = [report(1), report(2)]
    controller.route("GET", "/v1/events", ({ query }) => query.has("cursor")
      ? json({ events: [report(3)], count: 1, next_cursor: null, has_more: false })
      : json({ events: first, count: 2, next_cursor: "e1.next", has_more: true }))
    const refresh = await renderPage()
    fireEvent.click(screen.getByRole("button", { name: "Reports that kept this rule" }))
    const section = screen.getByRole("region", { name: "Reports that kept this rule" })
    const shown = () => within(section).getAllByRole("link").map(({ textContent }) => textContent)
    fireEvent.click(await within(section).findByRole("button", { name: "Load more" }))
    await waitFor(() => expect(shown()).toEqual(["fastnetmon", "detector-2", "detector-3"]))
    expect(within(section).queryByRole("button", { name: "Show latest reports" })).not.toBeInTheDocument()

    first = [report(0), report(1)]
    await refresh()
    expect(shown()).toEqual(["fastnetmon", "detector-2", "detector-3"])
    fireEvent.click(within(section).getByRole("button", { name: "Show latest reports" }))
    expect(shown()).toEqual(["detector-0", "fastnetmon"])
    expect(within(section).queryByRole("button", { name: "Show latest reports" })).not.toBeInTheDocument()
  })

  it("says that an empty list could not be read again, with a retry", async () => {
    let isBroken = false
    controller.route("GET", "/v1/events", () => isBroken ? failure(503) : json({ events: [], count: 0, next_cursor: null, has_more: false }))
    const refresh = await renderPage()
    fireEvent.click(screen.getByRole("button", { name: "Reports that kept this rule" }))
    const section = screen.getByRole("region", { name: "Reports that kept this rule" })
    await within(section).findByText("No ban that lists this rule is stored.")
    expect(within(section).queryByRole("status")).not.toBeInTheDocument()

    isBroken = true
    await refresh()
    const notice = await within(section).findByRole("status")
    expect(notice).toHaveTextContent("These reports could not be read again.")
    isBroken = false
    fireEvent.click(within(notice).getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(notice).not.toBeInTheDocument())
    expect(within(section).getByText("No ban that lists this rule is stored.")).toBeInTheDocument()
  })

  it("stops at the newest 1,000 reports and says older ones are not shown", async () => {
    const total = 1001
    controller.route("GET", "/v1/events", ({ query }) => {
      if (query.get("mitigation_id") !== id) return json({ events: [], count: 0, next_cursor: null, has_more: false })
      const offset = Number(query.get("cursor") ?? "0")
      const events = Array.from({ length: 20 }, (_, index) => report(offset + index + 1))
      const next = offset + events.length
      return json({ events, count: events.length, next_cursor: next < total ? String(next) : null, has_more: next < total })
    })
    await renderPage()
    fireEvent.click(screen.getByRole("button", { name: "Reports that kept this rule" }))
    const section = await screen.findByRole("region", { name: "Reports that kept this rule" })
    await waitFor(() => expect(within(section).getAllByRole("listitem")).toHaveLength(20))

    for (let count = 40; count <= 1000; count += 20) {
      fireEvent.click(within(section).getByRole("button", { name: "Load more" }))
      await waitFor(() => expect(within(section).getAllByRole("listitem")).toHaveLength(count))
    }

    expect(within(section).queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
    expect(within(section).getByRole("status")).toHaveTextContent("The newest 1,000 reports. There are older ones, which this list cannot show.")
  }, 30_000)
})
