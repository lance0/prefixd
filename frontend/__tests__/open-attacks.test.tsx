import type { ReactElement } from "react"
import { act, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import InventoryPage from "@/app/(dashboard)/inventory/page"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import type { Attack, Event } from "@/lib/api"
import { failure, json, operatorResponse, signIn, useFakeController } from "./support/fake-controller"
import { at, customer, renderLive, report, serveInventory } from "./support/inventory"
import { itemButton } from "./support/list-page"

const controller = useFakeController()
const ADDRESS = "203.0.113.20"
const open: Attack = { state: "open", coverage: "none", rules_refused: 0, rules_live: 0, closes_at: at(3000) }
const ended: Attack = { ...open, state: "ended", coverage: undefined, ended_at: at(-30), ended_by: "safelist" }
let shown: Event

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  shown = report("one", ADDRESS, { source: "fastnetmon", attack: open })
  serveInventory(controller, { customers: [customer("acme", ["203.0.113.0/24"])] })
  controller.route("GET", "/v1/events", () => json({ events: [shown], count: 1, next_cursor: null, has_more: false }))
  // It has less than the list of reports: nothing about what came of one.
  controller.route("GET", `/v1/ip/${ADDRESS}/history`, () => json({ ip: ADDRESS, customer: null, service: null, mitigations: [], events: [(({ attack: _, outcome: __, action: ___, ...rest }) => rest)(shown)] }))
  controller.route("GET", "/v1/mitigations/one", () => json({ code: "not_found", error: "mitigation not found" }, 404))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 1, confidence_threshold: 0.5, default_weight: 1, sources: { fastnetmon: { weight: 1, type: "detector", confidence_mapping: {} } } }, playbook_overrides: [], loaded_at: at(0), revision: "c" }))
})

const row = () => itemButton("one").closest("tr")!
const details = () => screen.getByRole("complementary", { name: "Details" })

const PLACES: [string, ReactElement, string, () => HTMLElement, string][] = [
  ["reports", <EventsContentLive key="reports" />, "/events", row, "Attack ended"],
  ["history of an address", <IpHistoryPage key="history" />, `/ip-history?ip=${ADDRESS}`, row, "Attack ended"],
  ["details of a customer", <InventoryPage key="customer" />, "/inventory?id=acme", details, "Rule added"],
  ["details of a detector", <CorrelationPage key="detector" />, "/correlation?id=fastnetmon", details, "Rule added"],
]

describe("an open attack without a rule", () => {
  it.each(PLACES)("stands out in the %s, until it has ended", async (_name, page, url, place, after) => {
    const { unmount } = renderLive(page, url)
    await waitFor(() => expect(place()).toHaveTextContent("Attack open, no rule"))
    unmount()
    shown = { ...shown, attack: ended }
    renderLive(page, url)
    await waitFor(() => expect(place()).toHaveTextContent(after))
    expect(place()).not.toHaveTextContent("Attack open")
  })
})

describe("the report of an attack that could not be read again", () => {
  it.each([
    ["the list", <EventsContentLive key="list" />, "/events?id=one"],
    ["its own read", <IpHistoryPage key="own" />, `/ip-history?ip=198.51.100.7&id=one`],
  ])("does not say that the attack is still open, when it comes from %s", async (name, page, url) => {
    controller.route("GET", "/v1/ip/198.51.100.7/history", () => json({ ip: "198.51.100.7", customer: null, service: null, mitigations: [], events: [] }))

    if (name !== "the list") shown = { ...shown, victim_ip: "198.51.100.7" }
    const { mutate } = renderLive(page, url)
    await waitFor(() => expect(within(details()).getByText("This attack is still open and has no live rule.")).toBeInTheDocument())
    controller.route("GET", "/v1/events", () => failure(502))
    await act(async () => { await mutate()(() => true).catch(() => {}) })
    await waitFor(() => expect(within(details()).getByText("It was open when this report was last read.")).toBeInTheDocument())
    expect(screen.queryByText("This attack is still open and has no live rule.")).not.toBeInTheDocument()
    expect(screen.queryByText("Add a rule by hand if it still needs one.")).not.toBeInTheDocument()
  })

  it("still says that the attack has ended", async () => {
    shown = { ...shown, attack: ended }
    const { mutate } = renderLive(<EventsContentLive />, "/events?id=one")
    await waitFor(() => expect(within(details()).getByText("This attack ended when its address was protected.")).toBeInTheDocument())
    controller.route("GET", "/v1/events", () => failure(502))
    await act(async () => { await mutate()(() => true).catch(() => {}) })
    await waitFor(() => expect(screen.getByText("The reports could not be read again.")).toBeInTheDocument())
    expect(screen.getByText("This attack ended when its address was protected.")).toBeInTheDocument()
  })
})
