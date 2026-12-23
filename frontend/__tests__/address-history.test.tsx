import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { NowProvider } from "@/components/dashboard/now-provider"
import { WebSocketProvider } from "@/components/websocket-provider"
import type { IpHistoryEvent, Mitigation } from "@/lib/api"
import { mitigation as sample } from "./support/diverted-indicator"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"
import { choose } from "./support/native-select"

const controller = useFakeController()

const at = (minute: number) => new Date(Date.UTC(2026, 9, 22, 12) - minute * 60_000).toISOString()

/** 150 reports, one each minute, and rules from 30 and from 120 minutes ago. */
const events: IpHistoryEvent[] = Array.from({ length: 150 }, (_, index) => ({
  event_id: `event-${index}`, source: "fastnetmon", vector: "udp_flood", event_timestamp: at(index), ingested_at: at(index), bps: 1e9, pps: 1000, confidence: 0.9,
}))

const rule = (id: string, minute: number, change: Partial<Mitigation> = {}): Mitigation => ({ ...sample, mitigation_id: id, victim_ip: "203.0.113.10", created_at: at(minute), ...change })
let rules: Mitigation[]

const calls = () => controller.calls("GET", "/v1/ip/203.0.113.10/history")

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  windowWidth(1440)
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  rules = [rule("rule-30", 30), rule("rule-120", 120, { status: "active", withdrawn_at: null, expires_at: "2099-01-01T00:00:00Z" })]
  controller.route("GET", "/v1/ip/203.0.113.10/history", ({ query }) => {
    const limit = Number(query.get("limit"))

    return json({ ip: "203.0.113.10", customer: { customer_id: "c", name: "Example Hosting" }, service: { service_id: "s", name: "DNS" }, events: events.slice(0, limit), mitigations: rules.slice(0, limit) })
  })
  controller.route("GET", "/v1/events", () => json({ events: [], count: 0, has_more: false, next_cursor: null }))
  serveLive(() => rules.filter(({ status }) => status === "active"))
})

/** The live list of rules, for every address. */
function serveLive(live: () => Mitigation[] | null) {
  controller.route("GET", "/v1/mitigations", () => {
    const found = live()

    return found ? json({ mitigations: found, count: found.length, has_more: false, next_cursor: null }) : failure(500)
  })
}

const open = (query = "") => renderApp(<WebSocketProvider><NowProvider><IpHistoryPage /></NowProvider></WebSocketProvider>, { url: `/ip-history?ip=203.0.113.10${query}` })
const details = async () => within(await screen.findByRole("complementary", { name: "Details" }))

describe("One address", () => {
  it("joins reports and rules, and leaves out what would stand behind a gap", async () => {
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    // The rule from 120 minutes ago is older than the 100 loaded reports.
    expect(itemIds()).toContain("rule-30")
    expect(itemIds()).not.toContain("rule-120")
    expect(screen.getByText("The newest 101 entries. There can be older ones.")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("203.0.113.10")
    expect(screen.getByText("DNS · Example Hosting")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(152))
    expect(calls().at(-1)!.query.get("limit")).toBe("1000")
    expect(screen.getByText("All 152 entries.")).toBeInTheDocument()
    // "Load more" is gone, so the focus goes to the first row that is new.
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
    expect(itemButton(itemIds()[101] ?? "")).toHaveFocus()
  })

  it("shows every rule when only rules are asked for, however many reports are newer", async () => {
    open()
    fireEvent.click(await screen.findByRole("button", { name: "1 rule is active" }))
    await waitFor(() => expect(itemIds()).toEqual(["rule-30", "rule-120"]))
    expect(window.location.search).toBe("?ip=203.0.113.10&show=rules")
    expect(screen.queryByRole("columnheader", { name: "Detector" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "1 rule is active" })).not.toBeInTheDocument()
    await choose(screen.getByRole("combobox", { name: "Show" }), "Only reports")
    expect(itemIds()).toHaveLength(100)
  })

  it("keeps what is loaded when the longer history fails, and tries again", async () => {
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    controller.route("GET", "/v1/ip/203.0.113.10/history", () => failure(502))
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("The older entries could not be loaded.")
    expect(itemIds()).toHaveLength(101)
  })

  it("looks an address up from the form, and has the one before after Back", async () => {
    renderApp(<IpHistoryPage />, { url: "/ip-history" })
    expect(await screen.findByText("Which address?")).toBeInTheDocument()
    expect(controller.requests.some(({ path }) => path.startsWith("/v1/ip/"))).toBe(false)
    fireEvent.change(screen.getByRole("textbox", { name: "IP address" }), { target: { value: " 203.0.113.10 " } })
    fireEvent.click(screen.getByRole("button", { name: "Look up" }))
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    expect(window.location.search).toBe("?ip=203.0.113.10")
    window.history.back()
    expect(await screen.findByText("Which address?")).toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "IP address" })).toHaveValue("")
  })

  it("opens a linked rule that is older than the loaded reports", async () => {
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10&id=rule-120" })
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    expect(itemIds()).not.toContain("rule-120")
    const details = within(screen.getByRole("complementary", { name: "Details" }))
    expect(details.getByRole("link", { name: "Open the full page" })).toHaveAttribute("href", "/mitigations/rule-120")
    expect(details.queryByText("There is no report with this ID.")).not.toBeInTheDocument()
  })

  it("opens a linked rule that is in no answer about the address", async () => {
    const old = deferred<Response>()
    controller.route("GET", "/v1/mitigations/rule-old", () => old.promise)
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10&id=rule-old" })
    const details = within(await screen.findByRole("complementary", { name: "Details" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations/rule-old")).toHaveLength(1))
    expect(details.getByRole("status", { name: "Loading the entry" })).toBeInTheDocument()
    old.resolve(json(rule("rule-old", 9000)))
    expect(await details.findByRole("link", { name: "Open the full page" })).toHaveAttribute("href", "/mitigations/rule-old")
  })

  it("opens a rule and a report in the same details", async () => {
    controller.route("GET", "/v1/mitigations/rule-30", () => json(rules[0]))
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    fireEvent.click(itemButton("rule-30"))
    const details = within(screen.getByRole("complementary", { name: "Details" }))
    expect(details.getByRole("link", { name: "Open the full page" })).toHaveAttribute("href", "/mitigations/rule-30")
    fireEvent.click(itemButton("event-0"))
    expect(await details.findByText("There is no entry with this ID.")).toBeInTheDocument()
  })

  it("withdraws with W, as the panel says", async () => {
    rules[1] = { ...rules[1], withdrawal_pending: null }
    open("&id=rule-120")
    expect((await details()).getByRole("button", { name: "Withdraw" })).toHaveTextContent("W")
    fireEvent.keyDown(document.body, { key: "w" })
    expect(await screen.findByRole("alertdialog")).toHaveAccessibleName("Withdraw the rule for 203.0.113.10?")
  })

  it("does not show a rule of another address, and offers the way there", async () => {
    controller.route("GET", "/v1/mitigations/rule-b", () => json(rule("rule-b", 5, { victim_ip: "198.51.100.7" })))
    const { router } = open("&id=rule-b")
    const panel = await details()
    expect(await panel.findByText("This link is to a rule that is not about this address.")).toBeInTheDocument()
    expect(panel.getByRole("link", { name: "Open the rule there" })).toHaveAttribute("href", "/ip-history?ip=198.51.100.7&id=rule-b")
    expect(panel.queryByRole("link", { name: "Open the full page" })).not.toBeInTheDocument()
    fireEvent.keyDown(document.body, { key: "Enter" })
    expect(router.push).not.toHaveBeenCalled()
  })

  it.each([["any", "The rule is for any address."], ["198.51.100.0/24", "The rule is about 198.51.100.0/24."]])("sends a rule for %s to its own page", async (victim_ip, words) => {
    controller.route("GET", "/v1/mitigations/rule-b", () => json(rule("rule-b", 5, { victim_ip })))
    open("&id=rule-b")
    const panel = await details()
    expect(await panel.findByText((_, element) => element?.tagName === "P" && element.textContent === words)).toBeInTheDocument()
    expect(panel.getByRole("link", { name: "Open the rule" })).toHaveAttribute("href", "/mitigations/rule-b")
  })

  it("does not show a report of another address", async () => {
    const report = { ...events[0], event_id: "report-b", external_event_id: null, action: "ban", victim_ip: "198.51.100.7", protocol: 17, top_dst_ports_json: "[]" }
    controller.route("GET", "/v1/events", ({ query }) => json({ events: query.get("q") === "report-b" ? [report] : [], count: 1, has_more: false, next_cursor: null }))
    controller.route("GET", "/v1/mitigations/report-b", () => json({ error: "no", code: "not_found" }, 404))
    open("&id=report-b")
    const panel = await details()
    expect(await panel.findByText("This link is to a report that is not about this address.")).toBeInTheDocument()
    expect(panel.getByRole("link", { name: "Open the report there" })).toHaveAttribute("href", "/ip-history?ip=198.51.100.7&id=report-b")
  })

  it("takes a rule with the prefix of the one address as its own", async () => {
    controller.route("GET", "/v1/mitigations/rule-b", () => json(rule("rule-b", 5, { victim_ip: "203.0.113.10/32" })))
    open("&id=rule-b")
    expect(await (await details()).findByRole("link", { name: "Open the full page" })).toBeInTheDocument()
  })

  it("never says that something is not there because a read failed", async () => {
    let status = 500
    controller.route("GET", "/v1/mitigations/gone", () => (status === 500 ? failure(500) : json({ error: "no", code: "not_found" }, 404)))
    open("&id=gone")
    const panel = await details()
    expect(await panel.findByText("This entry could not be loaded")).toBeInTheDocument()
    expect(panel.queryByText(/There is no/)).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/events").some(({ query }) => query.get("q") === "gone")).toBe(false)
    status = 404
    fireEvent.click(panel.getByRole("button", { name: "Retry" }))
    expect(await panel.findByText("There is no entry with this ID.")).toBeInTheDocument()
  })

  it("says that the item could not be loaded when the history could not", async () => {
    controller.route("GET", "/v1/ip/203.0.113.10/history", () => failure(502))
    open("&id=rule-30")
    expect(await (await details()).findByText("This entry could not be loaded")).toBeInTheDocument()
  })

  it.each([["the history", 1], ["the live list", 0]])("shows the newer one of two answers about a rule: %s", async (_name, minutes) => {
    // The live list was read before the rule was withdrawn, or the history was.
    const active = rule("rule-30", 30, { status: "active", withdrawn_at: null, expires_at: "2099-01-01T00:00:00Z", updated_at: at(30) })
    // That a removal is under way is only in the live list.
    const leaving = { ...active, withdrawal_pending: { requested_at: at(0), operation_id: "op" } }
    rules = [minutes === 1 ? rule("rule-30", 30, { status: "withdrawn", updated_at: at(29) }) : active]
    serveLive(() => [minutes === 1 ? active : leaving])
    open("&show=rules")
    await waitFor(() => expect(itemIds()).toEqual(["rule-30"]))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations").length).toBeGreaterThan(0))
    await settle()
    await waitFor(() => expect(itemButton("rule-30").closest("tr")).toHaveTextContent(minutes === 1 ? "Ended" : /Removing|Not removed/))
  })

  it("counts the active rules of the live list, also those behind the loaded history", async () => {
    serveLive(() => [rule("x", 9000, { status: "active", withdrawn_at: null }), rule("y", 9001, { status: "active", withdrawn_at: null, victim_ip: "203.0.113.10/32" }), rule("other", 1, { status: "active", victim_ip: "203.0.113.1" })])
    open()
    expect(await screen.findByRole("button", { name: "2 rules are active" })).toBeInTheDocument()
  })

  it("does not say how many rules are active when the live list cannot be read", async () => {
    serveLive(() => null)
    open()
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    expect(await screen.findByText("How many rules are active is not known.")).toBeInTheDocument()
    expect(screen.queryByText(/rules? (is|are) active$/)).not.toBeInTheDocument()
  })

  it("says that there can be older ones at the most that it can load, and asks only for the long answer from then on", async () => {
    const many = Array.from({ length: 1000 }, (_, index) => ({ ...events[0], event_id: `event-${index}`, ingested_at: at(index) }))
    controller.route("GET", "/v1/ip/203.0.113.10/history", ({ query }) => json({ ip: "203.0.113.10", customer: null, service: null, events: many.slice(0, Number(query.get("limit"))), mitigations: [] }))
    vi.useFakeTimers()

    try {
      open()
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.getByText("No customer prefix or service asset lists this address.")).toBeInTheDocument()
      fireEvent.click(screen.getByRole("button", { name: "Load more" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.getByText("The newest 1,000 entries. There can be older ones, which this list cannot show. Reports and Rules can find them.")).toBeInTheDocument()
      const before = calls().length
      const reports = () => controller.calls("GET", "/v1/events").filter(({ query }) => query.get("q") === "203.0.113.10")
      const read = reports().length
      await act(() => vi.advanceTimersByTimeAsync(30_000))
      expect(calls().slice(before).map(({ query }) => query.get("limit"))).toEqual(["1000", "1000"])
      expect(reports().slice(read).map(({ query }) => query.get("limit"))).toEqual(["1000", "1000"])
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  }, 30_000)

  it("does not say that an address never had anything", async () => {
    controller.route("GET", "/v1/ip/203.0.113.10/history", () => json({ ip: "203.0.113.10", customer: null, service: null, events: [], mitigations: [] }))
    open()
    expect(await screen.findByText("There is no report and no rule for it. Older ones can have been removed.")).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent(/never/)
  })
})
