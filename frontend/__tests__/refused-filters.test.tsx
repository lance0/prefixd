import type { ReactElement } from "react"
import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { CustomersView } from "@/components/dashboard/customers-view"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { ProtectedView } from "@/components/dashboard/protected-view"
import { RulesView } from "@/components/dashboard/rules-view"
import { failure, json, operatorResponse, settle, signIn, useFakeController } from "./support/fake-controller"
import { at, customer, entry, renderLive, report, rule, serveInventory } from "./support/inventory"
import { itemIds } from "./support/list-page"

const controller = useFakeController()
const LONG = "x".repeat(257)

const change = { audit_id: "change", timestamp: at(-60), schema_version: 1, actor_type: "operator", actor_id: "alice", action: "withdraw", target_type: "mitigation", target_id: "one", victim_ip: null, details: {} }

const group = {
  group_id: "group", victim_ip: "203.0.113.10", vector: "udp_flood", created_at: at(-60), window_expires_at: at(240), derived_confidence: 0.8,
  source_count: 1, status: "open", corroboration_met: false, playbook_name: null,
}

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  serveInventory(controller, { customers: [customer("acme", ["203.0.113.0/24"])], safelist: [entry("192.0.2.1/32")], rules: [rule("one", "203.0.113.10")], reports: [report("report", "203.0.113.10")] })
  controller.route("GET", "/v1/audit", () => json({ entries: [change], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/audit/actions", () => json(["withdraw"]))
  controller.route("GET", "/v1/signal-groups", () => json({ groups: [group], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/ip/203.0.113.10/history", () => json({ ip: "203.0.113.10", customer: null, service: null, events: [report("report", "203.0.113.10")], mitigations: [rule("one", "203.0.113.10")] }))
  controller.route("GET", "/v1/operators", () => json({ operators: [{ ...operatorResponse("admin"), created_at: at(-600), created_by: null, last_login_at: at(-60) }], count: 1 }))
  controller.route("GET", "/v1/tokens", () => json({ tokens: [], count: 0 }))
  controller.route("GET", "/v1/sso-accounts", () => json({ accounts: [], count: 0 }))
})

/** The page, its address, and what it reads its rows from when a filter goes to the controller. */
const PAGES: Record<string, { page: ReactElement; url: string; reads?: string }> = {
  rules: { page: <RulesView />, url: "/mitigations?", reads: "/v1/mitigations" },
  reports: { page: <EventsContentLive />, url: "/events?", reads: "/v1/events" },
  attacks: { page: <GroupsTab />, url: "/correlation?tab=groups&", reads: "/v1/signal-groups" },
  changes: { page: <AuditLogContentLive />, url: "/audit-log?", reads: "/v1/audit" },
  customers: { page: <CustomersView />, url: "/inventory?" },
  protected: { page: <ProtectedView />, url: "/safelist?" },
  access: { page: <AdminPage />, url: "/admin?tab=users&" },
  history: { page: <IpHistoryPage />, url: "/ip-history?ip=203.0.113.10&" },
}

const shownRows = () => [...itemIds(), ...screen.queryAllByText("192.0.2.1/32").map(() => "192.0.2.1/32")]

/** What the page itself reads for every address, such as the live rules, has another question. */
const questions = (path: string | undefined) => (path ? controller.calls("GET", path).filter((call) => call.query.get("limit") === "100" && !call.query.has("outcome")).length : 0)

describe("a filter in the address that the page does not know", () => {
  it.each([
    ["rules", "q"], ["reports", "q"], ["reports", "since"], ["attacks", "since"], ["changes", "q"], ["changes", "since"],
    ["customers", "q"], ["customers", "show"], ["protected", "q"], ["access", "q"], ["access", "show"], ["history", "show"],
  ])("shows no rows of the %s for a wrong %s, says why, and shows them after Clear", async (name, filter) => {
    const { page, url } = PAGES[name]
    renderLive(page, `${url}${filter}=${filter === "q" ? LONG : "2d"}`)
    const message = await screen.findByText("Nothing is shown for these filters")
    expect(message.parentElement).toHaveTextContent(filter === "q" ? "This text is too long to search for." : `The address of this page has “2d” for the filter “${filter}”, which is not one of its choices.`)
    expect(shownRows()).toEqual([])
    const exports = screen.queryByRole("button", { name: "Export CSV" })

    if (exports) expect(exports).toBeDisabled()

    if (filter === "q") expect(screen.getByRole("searchbox")).toHaveAccessibleDescription("This text is too long to search for. So nothing is shown.")
    else expect(screen.getByRole("combobox", { name: filter === "since" ? "Time" : "Show" })).toHaveValue("2d")

    fireEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0])
    await waitFor(() => expect(shownRows()).not.toEqual([]))
  })

  it.each([["reports", "since=2d"], ["attacks", "since=2d"], ["changes", "since=2d"], ["changes", `q=${LONG}`], ["reports", `q=${LONG}`]])("does not ask the controller for the %s without it (%s)", async (name, query) => {
    const { page, url, reads } = PAGES[name]
    const { unmount } = renderLive(page, url)
    await waitFor(() => expect(questions(reads)).toBeGreaterThan(0))
    unmount()
    const before = questions(reads)
    renderLive(page, url + query)
    await screen.findByText("Nothing is shown for these filters")
    expect(questions(reads)).toBe(before)
  })

  it.each([
    ["rules", "status=2d"], ["reports", "outcome=2d"], ["attacks", "status=2d"], ["changes", "actor_type=2d"], ["changes", "operation_id=2d"],
  ])("shows no rows of the %s when the controller refuses %s", async (name, query) => {
    const { page, url, reads } = PAGES[name]
    const [filter, value] = query.split("=")
    controller.route("GET", reads ?? "", (request) => (request.query.get(filter) === value ? failure(400) : json({ mitigations: [rule("one", "203.0.113.10")], events: [report("report", "203.0.113.10")], groups: [group], entries: [change], count: 1, next_cursor: null, has_more: false })))
    renderLive(page, url + query)
    expect(await screen.findByText(/^The .* could not be loaded$/)).toBeInTheDocument()
    expect(shownRows()).toEqual([])
    const exports = screen.queryByRole("button", { name: "Export CSV" })

    if (exports) expect(exports).toBeDisabled()
  })

  it.each([["rules", "customer=2d", "customer_id"], ["rules", "pop=2d", "pop"], ["reports", "vector=2d", "vector"], ["reports", "source=2d", "source"], ["attacks", "vector=2d", "vector"], ["changes", "action=2d", "action"]])("asks the controller for the %s with %s as it stands there", async (name, query, parameter) => {
    const { page, url, reads } = PAGES[name]
    renderLive(page, url + query)
    await waitFor(() => expect(controller.calls("GET", reads ?? "").some((call) => call.query.get(parameter) === "2d")).toBe(true))
    expect(screen.queryByText("Nothing is shown for these filters")).not.toBeInTheDocument()
  })
})

it("still opens the rule of a link whose search is refused", async () => {
  controller.route("GET", "/v1/mitigations/one", () => json(rule("one", "203.0.113.10")))
  renderLive(<RulesView />, `/mitigations?q=${LONG}&id=one`)
  await waitFor(() => expect(screen.getByRole("complementary", { name: "Details" })).toHaveTextContent("203.0.113.10"))
})

describe("a text in the address that is only too long because of its spaces", () => {
  it.each(["rules", "reports", "customers", "protected"])("is not cut to nothing for the %s, which would show every row", async (name) => {
    const { page, url } = PAGES[name]
    const spaces = " ".repeat(257)
    vi.useFakeTimers({ shouldAdvanceTime: true })
    renderLive(page, `${url}q=${encodeURIComponent(spaces)}`)
    await screen.findByText("Nothing is shown for these filters")
    // Longer than the pause after which a filter goes to the address.
    await act(() => vi.advanceTimersByTimeAsync(1_000))
    vi.useRealTimers()
    await settle()
    expect(new URLSearchParams(window.location.search).get("q")).toBe(spaces)
    expect(screen.getByRole("searchbox")).toHaveAccessibleDescription("This text is too long to search for. So nothing is shown.")
    expect(shownRows()).toEqual([])

    // An edit counts without the spaces around it.
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "   " } })
    await waitFor(() => expect(shownRows()).not.toEqual([]))
  })
})
