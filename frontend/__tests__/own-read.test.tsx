import { Suspense } from "react"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import SignalGroupDetailPage from "@/app/(dashboard)/correlation/groups/[id]/page"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import type { Mitigation, SignalGroupDetailResponse } from "@/lib/api"
import { deferred, failure, json, operatorResponse, signIn, useFakeController } from "./support/fake-controller"
import { at, renderLive, rule, serveInventory } from "./support/inventory"
import { itemButton, itemIds } from "./support/list-page"

// Where a page shows what two reads brought, each record is judged by the read that it comes from.

const controller = useFakeController()
const ADDRESS = "203.0.113.10"

type Read = "live" | "siblings" | "own" | "history" | "group"
let failing: Set<Read>
let hanging: Set<Read>
let main: Mitigation
let siblings: Mitigation[]
let live: Mitigation[]
let group: SignalGroupDetailResponse

const answer = (read: Read, body: () => object) => () => (hanging.has(read) ? deferred<Response>().promise : failing.has(read) ? failure(502) : json(body()))
const rows = (mitigations: Mitigation[]) => ({ mitigations, count: mitigations.length, next_cursor: null, has_more: false })

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  failing = new Set()
  hanging = new Set()
  main = rule("one", ADDRESS, { triggering_event_id: "report" })
  siblings = [rule("two", ADDRESS, { triggering_event_id: "report", dst_ports: [80] }), rule("three", ADDRESS, { triggering_event_id: "report", dst_ports: [443], status: "withdrawn", withdrawn_at: at(-30) })]
  live = [main, siblings[0]]
  group = {
    group_id: "group", victim_ip: ADDRESS, vector: "udp_flood", created_at: at(-60), window_expires_at: at(240), derived_confidence: 0.4,
    source_count: 1, status: "open", corroboration_met: false, playbook_name: null, mitigation_id: null, events: [],
  }
  serveInventory(controller, {})
  controller.route("GET", "/v1/speaker/routes", () => json({
    backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec",
    routes: [53, 80].map((port) => ({ nlri: { dst_prefix: `${ADDRESS}/32`, src_prefix: null, protocol: 17, dst_ports: [port] }, actions: [{ action_type: "discard" }] })),
  }))
  controller.route("GET", "/v1/mitigations", ({ query }) => (query.has("victim_ip") ? answer("siblings", () => rows([main, ...siblings]))() : answer("live", () => rows(live))()))
  controller.route("GET", "/v1/mitigations/one", answer("own", () => main))
  controller.route("GET", `/v1/ip/${ADDRESS}/history`, answer("history", () => ({ ip: ADDRESS, customer: null, service: null, events: [], mitigations: [main, ...siblings].map(({ withdrawal_pending: _, ...rest }) => rest) })))
  controller.route("GET", "/v1/signal-groups", () => json({ groups: [group], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/signal-groups/group", answer("group", () => group))
})

const wait = async (seconds: number) => {
  for (let second = 0; second < seconds; second++) await act(() => vi.advanceTimersByTimeAsync(1_000))
}

const clocked = (test: () => Promise<void>) => async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })

  try {
    await test()
  } finally {
    vi.useRealTimers()
  }
}

const openRule = async () => {
  await act(async () => { renderLive(<Suspense fallback={null}><MitigationDetailPage params={Promise.resolve({ id: "one" })} /></Suspense>, "/mitigations/one") })
  await screen.findByRole("region", { name: "Other rules from the same report" })
  // The first read of the speaker can be from before the rules were known here.
  await wait(31)
}

/** A line of "Other rules from the same report". */
const other = (name: string) => within(screen.getByRole("region", { name: "Other rules from the same report" })).getByRole("link", { name }).closest("li")!
/** The state beside the name of the page. */
const state = () => screen.getByText(/ · Location /).parentElement!
const proof = () => screen.getByRole("region", { name: "What is proven" })

describe("a rule and the other rules from its report", () => {
  it("are out of date each with their own read", clocked(async () => {
    await openRule()
    expect(other("UDP dst 80")).toHaveTextContent("Active")
    failing.add("siblings")
    await wait(6)
    expect(screen.getByText("The other rules could not be read again.")).toBeInTheDocument()
    expect(other("UDP dst 80")).toHaveTextContent("Out of date")
    // That a rule has ended does not change any more.
    expect(other("UDP dst 443")).toHaveTextContent("Ended")
    expect(state()).toHaveTextContent("Active")

    failing = new Set(["own"])
    fireEvent.click(within(screen.getByRole("region", { name: "Other rules from the same report" })).getByRole("button", { name: "Retry" }))
    await wait(6)
    expect(screen.getByText("This rule could not be read again.")).toBeInTheDocument()
    expect(state()).toHaveTextContent("Out of date")
    expect(proof()).toHaveTextContent("Read earlier; unknown now")
    expect(other("UDP dst 80")).toHaveTextContent("Active")
  }))

  it("stay as they are when only the list for the rest of the page fails", clocked(async () => {
    await openRule()
    failing.add("live")
    await wait(21)
    expect(state()).toHaveTextContent("Active")
    expect(proof()).toHaveTextContent("Yes, a matching rule")
    expect(other("UDP dst 80")).toHaveTextContent("Active")
  }))

  it("are out of date when their read does not answer, before it fails", clocked(async () => {
    await openRule()
    hanging = new Set(["own", "siblings"])
    await wait(25)
    expect(screen.queryByText("This rule could not be read again.")).not.toBeInTheDocument()
    expect(state()).toHaveTextContent("Out of date")
    expect(other("UDP dst 80")).toHaveTextContent("Out of date")
  }))
})

describe("a rule that has ended", () => {
  it.each(["expired", "withdrawn"] as const)("stays ended when neither it nor the list can be read again (%s)", (status) => clocked(async () => {
    main = rule("one", ADDRESS, { triggering_event_id: "report", status })
    live = [siblings[0]]
    await openRule()
    failing = new Set(["own", "live"])
    await wait(21)
    expect(screen.getByText("This rule could not be read again.")).toBeInTheDocument()
    expect(state()).toHaveTextContent("Ended")
    expect(state()).not.toHaveTextContent("Out of date")
  })())
})

describe("the history of an address", () => {
  const row = (id: string) => itemButton(id).closest("tr")!

  it("has rules that are out of date with the read that they come from", clocked(async () => {
    live = [main]
    renderLive(<IpHistoryPage />, `/ip-history?ip=${ADDRESS}`)
    await waitFor(() => expect(itemIds()).toEqual(expect.arrayContaining(["one", "two", "three"])))
    await wait(31)
    expect(row("one")).toHaveTextContent("Active")
    // Only the live list says whether a removal is pending.
    expect(row("two")).toHaveTextContent("Not confirmed")
    failing.add("history")
    await wait(6)
    expect(row("two")).toHaveTextContent("Out of date")
    expect(row("three")).toHaveTextContent("Ended")
    expect(row("one")).toHaveTextContent("Active")

    failing = new Set(["live"])
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await wait(21)
    expect(row("one")).toHaveTextContent("Out of date")
    expect(row("two")).toHaveTextContent("Not confirmed")
  }))
})

describe("an attack that could not be read again", () => {
  const openPage = async () => { await act(async () => { renderLive(<Suspense fallback={null}><SignalGroupDetailPage params={Promise.resolve({ id: "group" })} /></Suspense>, "/correlation/groups/group") }) }

  it("does not say on its page that it still waits", clocked(async () => {
    await openPage()
    expect(await screen.findByText("Not enough evidence yet")).toBeInTheDocument()
    failing.add("group")
    await wait(6)
    expect(screen.getByText("This attack could not be read again.")).toBeInTheDocument()
    expect(screen.queryByText("Not enough evidence yet")).not.toBeInTheDocument()
    expect(screen.queryByText("Waits for reports")).not.toBeInTheDocument()
    expect(screen.getAllByText("Out of date")).toHaveLength(2)
    expect(screen.getByText("When it was last read, there was not enough evidence yet.")).toBeInTheDocument()
  }))

  it("stays what it was once it has closed", clocked(async () => {
    group = { ...group, status: "expired" }
    await openPage()
    expect(await screen.findByText("There was not enough evidence")).toBeInTheDocument()
    failing.add("group")
    await wait(6)
    expect(screen.getByText("This attack could not be read again.")).toBeInTheDocument()
    expect(screen.getByText("No new rule")).toBeInTheDocument()
    expect(screen.getByText("There was not enough evidence")).toBeInTheDocument()
    expect(screen.queryByText("Out of date")).not.toBeInTheDocument()
  }))

  it("says so beside the list too, whose own read is good", clocked(async () => {
    renderLive(<GroupsTab />, "/correlation?tab=groups&id=group")
    const details = within(await screen.findByRole("complementary", { name: "Details" }))
    expect(await details.findByText("Not enough evidence yet")).toBeInTheDocument()
    failing.add("group")
    await wait(6)
    expect(details.getByText("Out of date")).toBeInTheDocument()
    expect(itemButton("group").closest("tr")).toHaveTextContent("Waits for reports")
  }))
})
