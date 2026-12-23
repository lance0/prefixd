import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import type { ReactElement } from "react"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import type { AuditEntry } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { sampleGroups } from "./support/correlation"
import { itemIds, windowWidth } from "./support/list-page"
import { paginationEvents } from "./support/list-states"

const controller = useFakeController()

const change: AuditEntry = {
  audit_id: "audit-1", timestamp: "2026-10-22T12:00:00Z", schema_version: 1, actor_type: "operator", actor_id: "alice", action: "withdraw",
  target_type: "mitigation", target_id: "rule-1", details: { reason: "customer asked" }, victim_ip: "203.0.113.10",
}

interface View {
  page: () => ReactElement
  path: string
  /** Without a filter, and with one that the server gets. */
  url: string
  filtered: string
  /** What the controller answers with `rows`, as its own field. */
  body: (rows: boolean) => object
  name: string
  empty: string
  noMatch: string
}

const paged = { count: 0, next_cursor: null, has_more: false }

const views: [string, View][] = [
  ["Reports", { page: () => <EventsContentLive />, path: "/v1/events", url: "/events", filtered: "/events?vector=syn_flood", body: (rows) => ({ events: rows ? paginationEvents.slice(0, 2) : [], ...paged }), name: "reports", empty: "No reports are stored", noMatch: "No reports match these filters" }],
  ["Changes", { page: () => <AuditLogContentLive />, path: "/v1/audit", url: "/audit-log", filtered: "/audit-log?action=withdraw", body: (rows) => ({ entries: rows ? [change] : [], ...paged }), name: "changes", empty: "No changes are recorded", noMatch: "No changes match these filters" }],
  ["Attacks", { page: () => <GroupsTab />, path: "/v1/signal-groups", url: "/correlation/groups", filtered: "/correlation/groups?status=all", body: (rows) => ({ groups: rows ? sampleGroups : [], ...paged }), name: "attacks", empty: "No attack is open now", noMatch: "No attacks match these filters" }],
  ["One address", { page: () => <IpHistoryPage />, path: "/v1/ip/203.0.113.10/history", url: "/ip-history?ip=203.0.113.10", filtered: "/ip-history?ip=203.0.113.10&show=rules", body: (rows) => ({ ip: "203.0.113.10", customer: null, service: null, mitigations: [], events: rows ? paginationEvents.slice(0, 2) : [] }), name: "entries", empty: "Nothing is recorded for this address", noMatch: "No entries match these filters" }],
]

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  windowWidth(1440)
  controller.route("GET", "/v1/events", () => json({ events: [], ...paged }))
  controller.route("GET", "/v1/signal-groups", () => json({ groups: [], ...paged }))
})

/** The card with the rows, or with what stands in their place. */
const card = () => within(screen.getAllByRole("region").find((region) => region.dataset.slot === "card")!)

describe.each(views)("the states of a list: %s", (_name, { page, path, url, filtered, body, name, empty, noMatch }) => {
  it("is loading, and not empty, until the first answer", async () => {
    const pending = deferred<Response>()
    controller.route("GET", path, async () => (await pending.promise).clone())
    renderApp(page(), { url })
    await waitFor(card)
    expect(await card().findByRole("status", { name: new RegExp(`^Loading .*${name}$`) })).toBeInTheDocument()
    expect(screen.queryByText(empty)).not.toBeInTheDocument()
    pending.resolve(json(body(false)))
    expect(await screen.findByText(empty)).toBeInTheDocument()
    expect(card().queryByRole("status", { name: /^Loading/ })).not.toBeInTheDocument()
  })

  it("says that nothing matches, and shows everything again in one click", async () => {
    controller.route("GET", path, () => json(body(false)))
    const { mutate } = renderApp(page(), { url: filtered })
    expect(await screen.findByText(noMatch)).toBeInTheDocument()
    expect(screen.queryByText(empty)).not.toBeInTheDocument()
    controller.route("GET", path, () => json(body(true)))
    fireEvent.click(card().getByRole("button", { name: "Clear filters" }))
    // The history of an address is one read for all filters.
    await act(async () => { await mutate()(() => true) })
    await waitFor(() => expect(itemIds().length).toBeGreaterThan(0))
    expect(window.location.pathname + window.location.search).toBe(url)
  })

  it("says that a read failed, and never that nothing is there", async () => {
    controller.route("GET", path, () => failure(500))
    renderApp(page(), { url })
    await waitFor(card)
    expect(await card().findByRole("alert")).toHaveTextContent(new RegExp(`^The .*${name} could not be loaded`))
    expect(screen.queryByText(empty)).not.toBeInTheDocument()
    expect(screen.queryByText(noMatch)).not.toBeInTheDocument()
    controller.route("GET", path, () => json(body(true)))
    fireEvent.click(card().getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(itemIds().length).toBeGreaterThan(0))
    expect(card().queryByRole("alert")).not.toBeInTheDocument()
  })

  it("keeps the rows when they cannot be read again, and says how old they are", async () => {
    controller.route("GET", path, () => json(body(true)))
    const { mutate } = renderApp(page(), { url })
    await waitFor(() => expect(itemIds().length).toBeGreaterThan(0))
    const rows = itemIds()
    controller.route("GET", path, () => failure(502))
    await act(async () => { await mutate()(() => true).catch(() => {}) })
    expect(await card().findByText(new RegExp(`${name} could not be read again.`))).toBeInTheDocument()
    expect(card().getByText(/What you see was read at/)).toBeInTheDocument()
    expect(itemIds()).toEqual(rows)
  })
})
