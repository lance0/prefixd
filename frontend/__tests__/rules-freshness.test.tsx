import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { useBulkWithdraw } from "@/components/dashboard/bulk-withdraw"
import { RulesView } from "@/components/dashboard/rules-view"
import type { Mitigation } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { renderLive } from "./support/inventory"
import { itemButton, itemIds, windowWidth } from "./support/list-page"

const controller = useFakeController()

const rule = (id: string, change: Partial<Mitigation> = {}): Mitigation => ({
  mitigation_id: id, scope_hash: id, status: "active", customer_id: null, service_id: null, pop: "iad1",
  victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "discard", rate_bps: null, dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53],
  created_at: new Date(Date.now() - 60_000).toISOString(), updated_at: new Date(Date.now() - 60_000).toISOString(), expires_at: new Date(Date.now() + 600_000).toISOString(),
  withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "e", last_event_id: "e", reason: "flood", acknowledged_at: null, acknowledged_by: null, ...change,
})

let rows: Mitigation[]
let failing: "list" | "live" | null
/** How long an answer takes. */
let delay = 0

/** The list asks for as many rows as it shows, the rest of the page for all live ones. */
const isList = (query: URLSearchParams) => query.get("limit") === "100" || query.get("limit") === "200"

beforeEach(() => {
  windowWidth(1440)
  rows = [rule("one"), rule("two", { victim_ip: "203.0.113.11" })]
  failing = null
  delay = 0
  vi.stubGlobal("WebSocket", class { close() {} })
  signIn(controller, "credentials", operatorResponse("operator"))
  controller.route("GET", "/v1/mitigations", async ({ query }) => {
    if (delay > 0) await new Promise((resolve) => { setTimeout(resolve, delay) })

    if (failing === (isList(query) ? "list" : "live")) return failure(502)
    const page = isList(query) ? rows.slice(0, Number(query.get("limit"))) : rows

    return json({ mitigations: page, count: page.length, next_cursor: null, has_more: page.length < rows.length })
  })
  controller.route("GET", "/v1/mitigations/one", () => json(rows[0]))
})

const open = async (url = "/mitigations") => {
  renderLive(<RulesView />, url)
  await waitFor(() => expect(itemIds()).toContain("one"))
  await waitFor(() => expect(itemButton("one").closest("tr")).not.toHaveTextContent("Out of date"))
}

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

describe("rows of the rules list", () => {
  it("go out of date with their own list, whatever the other reads do", clocked(async () => {
    await open()
    failing = "list"
    await wait(21)
    expect(itemButton("one").closest("tr")).toHaveTextContent("Out of date")
  }))

  it("stay as they are when only the read for the rest of the page fails", clocked(async () => {
    await open()
    failing = "live"
    await wait(21)
    expect(itemButton("one").closest("tr")).not.toHaveTextContent("Out of date")
  }))

  it("do not go out of date between two reads of a longer list", clocked(async () => {
    rows = Array.from({ length: 150 }, (_, index) => rule(index ? `more-${index}` : "one"))
    await open()
    fireEvent.click(screen.getByRole("button", { name: /Load more/ }))
    await waitFor(() => expect(itemIds()).toHaveLength(150))
    delay = 2_000
    const seen: string[] = []

    for (let second = 0; second < 20; second++) {
      await wait(1)
      seen.push(itemButton("one").closest("tr")?.textContent ?? "")
    }

    expect(seen.filter((text) => text.includes("Out of date"))).toEqual([])
  }))

  it("get the same boxes until one changes, so that a second that passes draws none again", () => {
    const seen = new Set<unknown>()

    function Probe({ second }: { second: number }) {
      const { picking, above } = useBulkWithdraw(rows, "active")
      seen.add(picking)

      return <><button type="button" onClick={() => picking.onPick(["one"], true)}>Pick at {second}</button>{above}</>
    }

    const { rerender } = renderApp(<Probe second={1} />)
    rerender(<Probe second={2} />)
    expect(seen.size).toBe(1)
    fireEvent.click(screen.getByRole("button", { name: "Pick at 2" }))
    expect(seen.size).toBe(2)
  })
})

describe("a linked rule", () => {
  it("names a rule a person added as added by hand, in the list and the drawer", async () => {
    rows[0] = rule("one", { vector: "unknown", policy_decision: null, reason: "Manual dashboard drill" })
    await open()
    const row = itemButton("one").closest("tr")!
    expect(row).toHaveTextContent("Added by hand")
    expect(row).not.toHaveTextContent("Unknown attack")
    expect(itemButton("one")).toHaveTextContent(/Added by hand/)
    fireEvent.click(itemButton("one"))
    const details = within(await screen.findByRole("complementary", { name: "Details" }))
    await details.findByRole("button", { name: /^Withdraw/ })
    expect(details.queryByText("Unknown attack")).not.toBeInTheDocument()
    expect(details.getAllByText("Added by hand").length).toBeGreaterThanOrEqual(2)
    expect(details.getByText("Attack").parentElement).toHaveTextContent("Added by hand")
  })

  it("opens when only the list cannot be read", async () => {
    failing = "list"
    renderLive(<RulesView />, "/mitigations?id=one")
    expect(await screen.findByRole("alert")).toHaveTextContent("could not be loaded")
    const details = within(await screen.findByRole("complementary", { name: "Details" }))
    expect(await details.findByRole("button", { name: /^Withdraw/ })).toBeInTheDocument()
  })
})

describe("details whose own read fails", () => {
  it.each([["active", "Out of date"], ["withdrawn", "This rule has ended"]] as const)("say of a rule that is %s: %s", async (status, words) => {
    rows[0] = rule("one", { status })
    let reads = 0
    controller.route("GET", "/v1/mitigations/one", () => (reads++ === 0 ? json(rows[0]) : failure(502)))
    const { mutate } = renderLive(<RulesView />, "/mitigations?id=one&status=all")
    const details = within(await screen.findByRole("complementary", { name: "Details" }))
    await waitFor(() => expect(details.queryByText("Out of date")).not.toBeInTheDocument())
    await waitFor(() => expect(reads).toBe(1))
    await act(async () => { await mutate()(["mitigation", "one"]).catch(() => {}) })
    expect(await details.findByText("This rule could not be read again.")).toBeInTheDocument()
    expect(details.getByText(words)).toBeInTheDocument()
  })
})

describe("W", () => {
  it("does what the button of the details can do, also when the list is behind", async () => {
    controller.route("GET", "/v1/mitigations/one", () => json({ ...rows[0], status: "withdrawn", withdrawn_at: new Date().toISOString(), updated_at: new Date().toISOString() }))
    await open("/mitigations?id=one")
    const details = within(screen.getByRole("complementary", { name: "Details" }))
    await waitFor(() => expect(details.queryByRole("button", { name: /^Withdraw/ })).not.toBeInTheDocument())
    fireEvent.keyDown(document.body, { key: "w" })
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
  })

  it("asks when only the rule's own record says that it is active", async () => {
    rows[0] = rule("one", { withdrawal_pending: { actor: "ops", reason: "over", requested_at: new Date().toISOString(), operation_id: "op" } })
    controller.route("GET", "/v1/mitigations/one", () => json(rule("one")))
    await open("/mitigations?id=one")
    expect(await within(screen.getByRole("complementary", { name: "Details" })).findByRole("button", { name: /^Withdraw/ })).toBeInTheDocument()
    fireEvent.keyDown(document.body, { key: "w" })
    expect(await screen.findByRole("alertdialog")).toBeInTheDocument()
  })
})
