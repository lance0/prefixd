import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import type { IpHistoryEvent, Mitigation } from "@/lib/api"
import { mitigation as sample } from "./support/diverted-indicator"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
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
  rules = [rule("rule-30", 30), rule("rule-120", 120, { status: "active", withdrawn_at: null, expires_at: "2099-01-01T00:00:00Z" })]
  controller.route("GET", "/v1/ip/203.0.113.10/history", ({ query }) => {
    const limit = Number(query.get("limit"))

    return json({ ip: "203.0.113.10", customer: { customer_id: "c", name: "Example Hosting", policy_profile: "strict" }, service: { service_id: "s", name: "DNS" }, events: events.slice(0, limit), mitigations: rules.slice(0, limit) })
  })
  controller.route("GET", "/v1/events", () => json({ events: [], count: 0, has_more: false, next_cursor: null }))
})

describe("One address", () => {
  it("joins reports and rules, and leaves out what would stand behind a gap", async () => {
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    // The rule from 120 minutes ago is older than the 100 loaded reports.
    expect(itemIds()).toContain("rule-30")
    expect(itemIds()).not.toContain("rule-120")
    expect(screen.getByText("The newest 101 entries. There are older ones.")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("203.0.113.10")
    expect(screen.getByText("DNS · Example Hosting · Policy strict")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(152))
    expect(calls().at(-1)!.query.get("limit")).toBe("1000")
    expect(screen.getByText("All 152 entries.")).toBeInTheDocument()
  })

  it("shows every rule when only rules are asked for, however many reports are newer", async () => {
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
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

  it("opens a rule and a report in the same details", async () => {
    controller.route("GET", "/v1/mitigations/rule-30", () => json(rules[0]))
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(itemIds()).toHaveLength(101))
    fireEvent.click(itemButton("rule-30"))
    const details = within(screen.getByRole("complementary", { name: "Details" }))
    expect(details.getByRole("link", { name: "Open the full page" })).toHaveAttribute("href", "/mitigations/rule-30")
    fireEvent.click(itemButton("event-0"))
    expect(await details.findByText("There is no report with this ID.")).toBeInTheDocument()
  })
})
