import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { act, cleanup, fireEvent, screen, waitFor } from "@testing-library/react"
import { Search } from "@/components/dashboard/search"
import { useAddRuleForm, openAddRule } from "@/lib/add-rule"
import type { Event, Mitigation } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController, type ApiRequest } from "./support/fake-controller"

const controller = useFakeController()

const mitigation: Mitigation = {
  mitigation_id: "4b8e0f62-1d3a-4c55-9a70-2f61c8d3e914", scope_hash: "scope-1", status: "active",
  customer_id: "cust-acme", service_id: null, pop: "iad1", victim_ip: "203.0.113.10",
  vector: "udp_flood", action_type: "discard", rate_bps: null,
  dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53],
  created_at: "2026-10-18T11:59:00Z", updated_at: "2026-10-18T11:59:00Z",
  expires_at: "2026-10-18T12:09:00Z", withdrawn_at: null,
  triggering_event_id: "event-1", last_event_id: "event-1", reason: "DNS flood detected",
  acknowledged_at: null, acknowledged_by: null,
}

const event: Event = {
  event_id: "7c1e2a90-35d4-4f08-b6e2-90a1d4c7f352", external_event_id: null, pop: "iad1", action: "ban", source: "fastnetmon",
  event_timestamp: "2026-10-18T12:00:00Z", ingested_at: "2026-10-18T12:00:01Z",
  victim_ip: "198.51.100.7", vector: "syn_flood", protocol: 6,
  bps: null, pps: null, top_dst_ports_json: "[443]", confidence: 0.8,
}

const scrollIntoView = Object.getOwnPropertyDescriptor(Element.prototype, "scrollIntoView")

beforeEach(() => {
  // Search scrolls the marked line into view in a browser.
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  Object.defineProperty(Element.prototype, "scrollIntoView", { configurable: true, value: vi.fn() })
})

afterEach(() => {
  cleanup()
  openAddRule(null)

  if (scrollIntoView) Object.defineProperty(Element.prototype, "scrollIntoView", scrollIntoView)
  else Reflect.deleteProperty(Element.prototype, "scrollIntoView")
})

const field = () => screen.getByRole("combobox", { name: "Search" })
const lines = () => screen.queryAllByRole("option").map((option) => option.textContent)

/** Answers like the controller: `q` is a part of the address, the ID or, for a rule, the customer. */
function serve() {
  const has = ({ query }: ApiRequest, ...values: string[]) => values.some((value) => value.includes(query.get("q") ?? ""))
  controller.route("GET", "/v1/mitigations", (request) => {
    const mitigations = has(request, mitigation.mitigation_id, mitigation.victim_ip, "cust-acme") ? [mitigation] : []

    return json({ mitigations, count: mitigations.length, next_cursor: null, has_more: false })
  })
  controller.route("GET", "/v1/events", (request) => {
    const events = has(request, event.event_id, event.victim_ip) ? [event] : []

    return json({ events, count: events.length, next_cursor: null, has_more: false })
  })
}

function RequestedForm() {
  return <output>{useAddRuleForm() ?? "none"}</output>
}

describe("search quick actions", () => {
  it("opens Add rule on the page the person is on", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    const onOpenChange = vi.fn()
    const { router } = renderApp(<><Search open onOpenChange={onOpenChange} /><RequestedForm /></>, { url: "/events" })
    await settle()
    fireEvent.click(screen.getByRole("option", { name: /Add rule/ }))
    expect(screen.getByText("guided")).toBeInTheDocument()
    expect(onOpenChange).toHaveBeenCalledWith(false)
    expect(router.push).not.toHaveBeenCalled()
  })

  it("does not offer Add rule or pages with a refused role to a viewer", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    renderApp(<Search open onOpenChange={vi.fn()} />, { url: "/mitigations" })
    await settle()
    expect(screen.queryByRole("option", { name: /Add rule/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("option", { name: /Changes|Access/ })).not.toBeInTheDocument()
    expect(screen.getByRole("option", { name: /Reports/ })).toBeInTheDocument()
  })
})

describe("search", () => {
  beforeEach(() => signIn(controller, "credentials", operatorResponse("admin")))

  it.each([
    ["an event ID", event.event_id.slice(0, 13), "198.51.100.7", `/events?id=${event.event_id}`],
    ["a mitigation ID", mitigation.mitigation_id.slice(0, 13), "203.0.113.10", `/mitigations/${mitigation.mitigation_id}`],
    ["a customer", "cust-acme", "203.0.113.10", `/mitigations/${mitigation.mitigation_id}`],
  ])("keeps a result matched by %s that loads after typing, and opens it from the keyboard", async (_, query, ip, route) => {
    const mitigations = deferred<Response>()
    const events = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => mitigations.promise)
    controller.route("GET", "/v1/events", () => events.promise)
    const onOpenChange = vi.fn()
    const { router } = renderApp(<Search open onOpenChange={onOpenChange} />)

    fireEvent.change(field(), { target: { value: query } })
    await waitFor(() => expect(controller.calls("GET", "/v1/events")).toHaveLength(1))
    expect(controller.calls("GET", "/v1/events")[0].query.get("q")).toBe(query)
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("q")).toBe(query)
    expect(screen.queryByText(ip)).not.toBeInTheDocument()
    expect(screen.getByText("Searching…")).toBeInTheDocument()

    const isReport = route.startsWith("/events")
    mitigations.resolve(json({ mitigations: isReport ? [] : [mitigation], count: 1, next_cursor: null, has_more: false }))
    events.resolve(json({ events: isReport ? [event] : [], count: 1, next_cursor: null, has_more: false }))
    await settle()

    const row = (await screen.findByText(ip)).closest("[role='option']")
    expect(row).not.toBeNull()
    expect(screen.getAllByRole("option")).toEqual([row])

    fireEvent.keyDown(field(), { key: "Enter" })
    expect(onOpenChange).toHaveBeenCalledWith(false)
    expect(router.push).toHaveBeenCalledWith(route)
  })

  it("loads nothing while it is closed or before something is typed", async () => {
    serve()
    const { rerender } = renderApp(<Search open={false} onOpenChange={vi.fn()} />)
    await settle()
    rerender(<Search open onOpenChange={vi.fn()} />)
    await settle()
    expect([...controller.calls("GET", "/v1/mitigations"), ...controller.calls("GET", "/v1/events")]).toHaveLength(0)
  })

  it("offers everything about a typed address, before the rules that load later", async () => {
    serve()
    const { router } = renderApp(<Search open onOpenChange={vi.fn()} />)
    fireEvent.change(field(), { target: { value: "203.0.113.10" } })
    expect(lines()).toEqual(["Everything about 203.0.113.10"])
    await screen.findByText(/Drop UDP port 53/)
    expect(lines()[0]).toBe("Everything about 203.0.113.10")
    fireEvent.click(screen.getByRole("option", { name: "Everything about 203.0.113.10" }))
    expect(router.push).toHaveBeenCalledWith("/ip-history?ip=203.0.113.10")
  })

  it.each(["203.0.113", "203.0.113.999", "udp:53"])("does not take %s for an address", (text) => {
    serve()
    renderApp(<Search open onOpenChange={vi.fn()} />)
    fireEvent.change(field(), { target: { value: text } })
    expect(screen.queryByText(/Everything about/)).not.toBeInTheDocument()
  })

  it.each([["mitigations", "Rules"], ["events", "Reports"], ["safelist", "Protected addresses"], ["audit log", "Changes"]])("finds a page by its old name %s", async (old, page) => {
    serve()
    renderApp(<Search open onOpenChange={vi.fn()} />)
    await settle()
    fireEvent.change(field(), { target: { value: old } })
    expect(screen.getByRole("option", { name: new RegExp(`^${page}`) })).toBeInTheDocument()
  })

  it("drops the results of the last text at once when more is typed", async () => {
    serve()
    renderApp(<Search open onOpenChange={vi.fn()} />)
    fireEvent.change(field(), { target: { value: "203.0.113" } })
    await screen.findByText(/Drop UDP port 53/)
    fireEvent.change(field(), { target: { value: "203.0.113.99" } })
    expect(lines()).toEqual(["Everything about 203.0.113.99"])
    expect(screen.getByText("Searching…")).toBeInTheDocument()
  })

  it("does not say that nothing was found when a list could not be searched", async () => {
    serve()
    controller.route("GET", "/v1/mitigations", () => failure(503))
    renderApp(<Search open onOpenChange={vi.fn()} />)
    fireEvent.change(field(), { target: { value: "192.0.2.77x" } })
    expect(await screen.findByText("Rules could not be searched. There may be matches.")).toBeInTheDocument()
    expect(screen.queryByText("Nothing found.")).not.toBeInTheDocument()
  })

  it("does not give the state of a rule that could not be read again", async () => {
    serve()
    renderApp(<Search open onOpenChange={vi.fn()} />)
    fireEvent.change(field(), { target: { value: mitigation.victim_ip } })
    expect(await screen.findByText("active")).toBeInTheDocument()
    controller.route("GET", "/v1/mitigations", () => failure(503))
    fireEvent.focus(window)
    expect(await screen.findByText("Rules could not be searched. There may be matches.")).toBeInTheDocument()
    expect(screen.queryByText("active")).not.toBeInTheDocument()
    expect(screen.getByText("out of date")).toBeInTheDocument()
  })

  it("does not give the state of a rule when the next read takes too long", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })

    try {
      serve()
      renderApp(<Search open onOpenChange={vi.fn()} />)
      fireEvent.change(field(), { target: { value: mitigation.victim_ip } })
      expect(await screen.findByText("active")).toBeInTheDocument()
      controller.route("GET", "/v1/mitigations", () => deferred<Response>().promise)
      await act(() => vi.advanceTimersByTimeAsync(25_000))
      expect(screen.getByText("out of date")).toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it.each([
    ["outgoing_only", "syn flood, fastnetmon, outgoing attack"],
    ["not_owned", "syn flood, fastnetmon, not a customer address"],
  ] as const)("says in words what came of a report that is %s", async (outcome, words) => {
    controller.route("GET", "/v1/events", () => json({ events: [{ ...event, outcome }], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
    renderApp(<Search open onOpenChange={() => {}} />)
    fireEvent.change(field(), { target: { value: event.victim_ip } })
    expect(await screen.findByText(words, { exact: false })).toBeInTheDocument()
  })

  it("shows a source-only rule with the target that the lists use, without an address history link", async () => {
    const sourceOnly: Mitigation = { ...mitigation, victim_ip: "any", dst_prefix: "", src_prefix: "198.51.100.0/24" }
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [sourceOnly], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", "/v1/events", () => json({ events: [], count: 0, next_cursor: null, has_more: false }))
    const { router } = renderApp(<Search open onOpenChange={vi.fn()} />)

    fireEvent.change(field(), { target: { value: "cust-acme" } })
    const option = await screen.findByRole("option", { name: /198\.51\.100\.0\/24 → any/ })
    expect(screen.queryByText(/Everything about/)).not.toBeInTheDocument()
    fireEvent.click(option)
    expect(router.push).toHaveBeenCalledWith(`/mitigations/${sourceOnly.mitigation_id}`)
  })

  it("offers all rules and reports with the encoded search text when more may match", async () => {
    const rules = Array.from({ length: 5 }, (_, index) => ({
      ...mitigation,
      mitigation_id: `00000000-0000-4000-8000-00000000000${index}`,
    }))
    const reports = Array.from({ length: 5 }, (_, index) => ({
      ...event,
      event_id: `00000000-0000-4000-8000-00000000010${index}`,
    }))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: rules, count: 5, next_cursor: "next", has_more: true }))
    controller.route("GET", "/v1/events", () => json({ events: reports, count: 5, next_cursor: "next", has_more: true }))
    const { router } = renderApp(<Search open onOpenChange={vi.fn()} />)
    const query = "cust & co"

    fireEvent.change(field(), { target: { value: query } })
    const allRules = await screen.findByRole("option", { name: `All rules for ${query}` })
    const allReports = await screen.findByRole("option", { name: `All reports for ${query}` })
    fireEvent.click(allRules)
    expect(router.push).toHaveBeenCalledWith("/mitigations?status=all&q=cust%20%26%20co")
    fireEvent.click(allReports)
    expect(router.push).toHaveBeenCalledWith("/events?q=cust%20%26%20co")
  })

  it("does not offer all matches when the search failed", async () => {
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation], count: 1, next_cursor: "next", has_more: true }))
    controller.route("GET", "/v1/events", () => json({ events: [event], count: 1, next_cursor: "next", has_more: true }))
    renderApp(<Search open onOpenChange={vi.fn()} />)

    fireEvent.change(field(), { target: { value: "cust-acme" } })
    expect(await screen.findByRole("option", { name: "All rules for cust-acme" })).toBeInTheDocument()
    expect(await screen.findByRole("option", { name: "All reports for cust-acme" })).toBeInTheDocument()
    controller.route("GET", "/v1/mitigations", () => failure(503))
    controller.route("GET", "/v1/events", () => failure(503))
    fireEvent.focus(window)
    expect(await screen.findByText("Rules and Reports could not be searched. There may be matches.")).toBeInTheDocument()
    expect(screen.queryByRole("option", { name: /^All (rules|reports) for / })).not.toBeInTheDocument()
  })

  it("does not offer all matches when there are no more", async () => {
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", "/v1/events", () => json({ events: [event], count: 1, next_cursor: null, has_more: false }))
    renderApp(<Search open onOpenChange={vi.fn()} />)

    fireEvent.change(field(), { target: { value: "cust-acme" } })
    expect(await screen.findByText("active")).toBeInTheDocument()
    expect(await screen.findByText(event.victim_ip)).toBeInTheDocument()
    expect(screen.queryByRole("option", { name: /^All (rules|reports) for / })).not.toBeInTheDocument()
  })

  it("offers all matches when the count is unknown", async () => {
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation], count: 1, next_cursor: null }))
    controller.route("GET", "/v1/events", () => json({ events: [event], count: 1, next_cursor: null }))
    renderApp(<Search open onOpenChange={vi.fn()} />)

    fireEvent.change(field(), { target: { value: "cust-acme" } })
    expect(await screen.findByRole("option", { name: "All rules for cust-acme" })).toBeInTheDocument()
    expect(await screen.findByRole("option", { name: "All reports for cust-acme" })).toBeInTheDocument()
  })

  it("keeps the marked reports line when rules arrive after reports", async () => {
    const rules = deferred<Response>()
    const reports = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => rules.promise)
    controller.route("GET", "/v1/events", () => reports.promise)
    renderApp(<Search open onOpenChange={vi.fn()} />)

    fireEvent.change(field(), { target: { value: event.event_id } })
    await waitFor(() => expect(controller.calls("GET", "/v1/events")).toHaveLength(1))
    reports.resolve(json({ events: [event], count: 1, next_cursor: null, has_more: false }))
    await settle()
    const report = await screen.findByRole("option", { name: /198\.51\.100\.7/ })
    await waitFor(() => expect(report).toHaveAttribute("data-highlighted"))

    rules.resolve(json({ mitigations: [mitigation], count: 1, next_cursor: null, has_more: false }))
    await settle()
    expect(await screen.findByRole("option", { name: /203\.0\.113\.10/ })).toBeInTheDocument()
    expect(screen.getAllByRole("option")[0]).toBe(report)
    expect(report).toHaveAttribute("data-highlighted")
  })
})
