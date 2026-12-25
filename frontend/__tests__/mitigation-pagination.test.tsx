import { choose } from "./support/native-select"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { SWRConfig } from "swr"
import { useEffect, type ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { RulesView } from "@/components/dashboard/rules-view"
import { Toaster } from "@/components/ui/toast"
import { getAllMitigations, type Mitigation } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, typeAndEnter } from "./support/list-page"

const controller = useFakeController()

const rows: Mitigation[] = Array.from({ length: 121 }, (_, index) => ({
  mitigation_id: `mitigation-${index + 1}`, scope_hash: `scope-${index + 1}`, status: "active",
  customer_id: index === 120 ? "older-customer" : "acme", service_id: null, pop: index === 120 ? "old-pop" : "iad1",
  victim_ip: `203.0.113.${index + 1}`, vector: "udp_flood", action_type: "discard", rate_bps: null,
  dst_prefix: `203.0.113.${index + 1}/32`, protocol: 17, dst_ports: [],
  created_at: "2026-10-27T10:00:00Z", updated_at: "2026-10-27T10:00:00Z", expires_at: "2026-10-27T11:00:00Z",
  withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "event-1", last_event_id: "event-1", reason: "flood",
  acknowledged_at: null, acknowledged_by: null,
}))

let served = rows
let fails = false

beforeEach(() => {
  served = rows
  fails = false
  signIn(controller, "credentials", operatorResponse("operator"))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: ["acme", "older-customer"].map((customer_id) => ({ customer_id, services: [] })) }))
  controller.route("GET", "/v1/pops", () => json([{ pop: "iad1" }, { pop: "old-pop" }]))
  controller.route("GET", "/v1/mitigations", ({ query }) => {
    if (fails) return failure(502)
    const q = query.get("q")?.toLowerCase() ?? ""

    const sorted = query.get("sort") === "expires_at" ? served.toSorted((a, b) => a.expires_at.localeCompare(b.expires_at)) : served

    const matching = sorted.filter((row) =>
      (!query.get("customer_id") || row.customer_id === query.get("customer_id")) &&
      (!query.get("pop") || row.pop === query.get("pop")) &&
      [row.victim_ip, row.vector, row.customer_id ?? "", row.mitigation_id].some((value) => value.toLowerCase().includes(q)))

    const start = Number(query.get("cursor") ?? 0)
    const limit = Number(query.get("limit") ?? 100)
    const page = matching.slice(start, start + limit)
    const hasMore = start + page.length < matching.length

    return json({ mitigations: page, count: page.length, next_cursor: hasMore ? String(start + limit) : null, has_more: hasMore })
  })
})

const card = () => screen.getByRole("region", { name: /rules$/i })
const search = () => screen.getByRole("searchbox", { name: "Search rules" })
const box = (address: string) => screen.getByRole("checkbox", { name: `Select the rule for ${address}` })
const lastRead = () => controller.calls("GET", "/v1/mitigations").at(-1)!.query

describe("complete mitigation navigation", () => {
  it("loads the older rules into the same list, and says when that is all of them", async () => {
    renderApp(productionDedup(<RulesView />))
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(card()).toHaveTextContent("The newest 100 active rules. There are older ones.")
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(121))
    expect(itemIds().at(-1)).toBe("mitigation-121")
    expect(card()).toHaveTextContent("All 121 active rules.")
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
  })

  it("searches and filters on the server, with choices that no loaded rule has", async () => {
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    typeAndEnter("Search rules", "older-customer")
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-121"]))
    expect(lastRead().get("q")).toBe("older-customer")
    typeAndEnter("Search rules", "")
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    await choose(screen.getByRole("combobox", { name: "Customer" }), "older-customer")
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-121"]))
    expect(lastRead().get("customer_id")).toBe("older-customer")
  })

  it("keeps every filter in the address, and reads it from there", async () => {
    const { router } = renderApp(<RulesView />, { url: "/mitigations?status=all&customer=acme&pop=iad1&q=203.0.113.7" })
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-7", "mitigation-70", "mitigation-71", "mitigation-72", "mitigation-73", "mitigation-74", "mitigation-75", "mitigation-76", "mitigation-77", "mitigation-78", "mitigation-79"]))
    expect(Object.fromEntries(controller.calls("GET", "/v1/mitigations")[0].query)).toEqual({ customer_id: "acme", pop: "iad1", q: "203.0.113.7", limit: "100" })
    expect(search()).toHaveValue("203.0.113.7")
    expect(screen.getByRole("combobox", { name: "Status" })).toHaveValue("all")
    await choose(screen.getByRole("combobox", { name: "Status" }), "Withdrawn")
    expect(window.location.search).toBe("?status=withdrawn&customer=acme&pop=iad1&q=203.0.113.7")
    await waitFor(() => expect(lastRead().get("status")).toBe("withdrawn"))
    await choose(screen.getByRole("combobox", { name: "Status" }), "Active")
    // What the page opens with is left out.
    expect(window.location.search).toBe("?customer=acme&pop=iad1&q=203.0.113.7")
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    expect(window.location.search).toBe("")
    expect(search()).toHaveValue("")
    expect(router.push).not.toHaveBeenCalled()
  })

  it("asks the controller for the next to end, since the loaded rules may not have it", async () => {
    // The oldest rule ends first, and it is not among the newest 100.
    served = rows.map((row, index) => ({ ...row, expires_at: new Date(Date.parse("2026-10-28T11:00:00Z") - index * 60_000).toISOString() }))
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(lastRead().has("sort")).toBe(false)
    expect(itemIds()[0]).toBe("mitigation-1")
    await choose(screen.getByRole("combobox", { name: "Order" }), "Ending first")
    expect(window.location.search).toBe("?sort=end")
    await waitFor(() => expect(itemIds().slice(0, 2)).toEqual(["mitigation-121", "mitigation-120"]))
    expect(lastRead().get("sort")).toBe("expires_at")
    expect(card()).toHaveTextContent("The next 100 active rules to end. There are later ones.")
    expect(screen.getByRole("columnheader", { name: /^Ends/ })).toHaveAttribute("aria-sort", "ascending")
    expect(itemButton("mitigation-121")).toHaveAccessibleName(/, ends /)
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(121))
    expect(itemIds().at(-1)).toBe("mitigation-1")
    // The order is no filter.
    expect(screen.queryByRole("button", { name: "Clear filters" })).not.toBeInTheDocument()
    await choose(screen.getByRole("combobox", { name: "Order" }), "Newest first")
    expect(window.location.search).toBe("")
  })

  it.each([
    ["the order", async () => { await choose(screen.getByRole("combobox", { name: "Order" }), "Ending first") }, "mitigation-121"],
    ["a filter", async () => { await choose(screen.getByRole("combobox", { name: "Customer" }), "acme") }, "mitigation-1"],
    ["the search", async () => { typeAndEnter("Search rules", "203.0.113") }, "mitigation-1"],
  ])("picks nothing any more after %s changed, so that a withdrawal is about the list on screen", async (_, change, first) => {
    served = rows.map((row, index) => ({ ...row, expires_at: new Date(Date.parse("2026-10-28T11:00:00Z") - index * 60_000).toISOString() }))
    controller.route("POST", "/v1/mitigations/withdraw", () => failure(500))
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(121))
    const all = () => screen.getByRole("checkbox", { name: "Select all active rules in the list" })
    fireEvent.click(all())
    expect(screen.getByText("100 selected")).toBeInTheDocument()
    await change()
    await waitFor(() => expect(card()).not.toHaveAttribute("aria-busy"))
    expect(itemIds()[0]).toBe(first)
    expect(screen.queryByText(/selected/)).not.toBeInTheDocument()
    fireEvent.click(all())
    const listed = itemIds().slice(0, 100)
    fireEvent.click(screen.getByRole("button", { name: "Withdraw selected (100)" }))
    fireEvent.change(screen.getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(screen.getByRole("button", { name: "Withdraw 100" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/mitigations/withdraw")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations/withdraw")[0].body!)).toMatchObject({ mitigation_ids: listed })
  })

  const go = async (move: () => void, search: string) => {
    act(move)
    await waitFor(() => expect(window.location.search).toBe(search))
    await waitFor(() => expect(document.querySelector("[aria-busy=true]")).not.toBeInTheDocument())
  }

  const confirmTwo = () => {
    fireEvent.click(box("203.0.113.1"))
    fireEvent.click(box("203.0.113.2"))
    fireEvent.click(screen.getByRole("button", { name: "Withdraw selected (2)" }))
    fireEvent.change(screen.getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })

    return screen.getByRole("button", { name: "Withdraw 2" })
  }

  const barButton = () => screen.queryByRole("button", { name: /^Withdraw selected/, hidden: true })

  it.each([
    ["the order", "?sort=end"], ["a filter", "?customer=acme"], ["the search", "?q=203.0.113"], ["Back", "back"], ["Forward", "forward"],
  ])("closes the open confirmation when %s changes the list, and sends nothing for it", async (_, change) => {
    controller.route("POST", "/v1/mitigations/withdraw", () => failure(500))
    renderApp(<RulesView />, { url: "/mitigations" })
    await waitFor(() => expect(itemIds()).toHaveLength(100))

    if (change === "back" || change === "forward") await go(() => window.history.pushState(null, "", "/mitigations?pop=iad1"), "?pop=iad1")

    if (change === "forward") await go(() => window.history.back(), "")
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    const submit = confirmTwo()
    expect(submit).toBeEnabled()

    if (change === "back") await go(() => window.history.back(), "")
    else if (change === "forward") await go(() => window.history.forward(), "?pop=iad1")
    else await go(() => window.history.pushState(null, "", `/mitigations${change}`), change)
    // Sends the old rules when the dialog is still there.
    fireEvent.click(submit)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(barButton()).not.toBeInTheDocument()
    await settle()
    expect(controller.calls("POST", "/v1/mitigations/withdraw")).toHaveLength(0)
  })

  it.each([["without them", "?pop=old-pop"], ["with them in another order", "?sort=end"]])("keeps the results of a sent withdrawal over a list %s, and does not pick its rules again", async (_, other) => {
    const ids = ["mitigation-1", "mitigation-2"]
    const notSaved = () => json({ results: ids.map((mitigation_id) => ({ mitigation_id, status: "not_saved", code: "storage_unavailable", error: "speaker down" })), withdrawn: 0, pending: 0, failed: 2, unknown: 0 })
    const first = deferred<Response>()
    let sent = 0
    controller.route("POST", "/v1/mitigations/withdraw", () => (++sent === 1 ? first.promise : notSaved()))
    renderApp(<RulesView />, { url: `/mitigations${other}` })
    await waitFor(() => expect(itemIds().length).toBeGreaterThan(0))
    await go(() => window.history.pushState(null, "", "/mitigations"), "")
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    fireEvent.click(confirmTwo())
    await waitFor(() => expect(sent).toBe(1))
    await go(() => window.history.back(), other)
    await act(async () => { first.resolve(notSaved()) })
    const dialog = screen.getByRole("alertdialog")
    expect(await within(dialog).findByRole("list", { name: "Withdrawal results" })).toHaveTextContent(/203\.0\.113\.1.*Not saved.*203\.0\.113\.2.*Not saved/)
    expect(barButton()).not.toBeInTheDocument()
    // The retry is about the rules that the dialog lists.
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry failed (2)" }))
    await waitFor(() => expect(sent).toBe(2))
    expect(controller.calls("POST", "/v1/mitigations/withdraw").map(({ body }) => JSON.parse(body!).mitigation_ids)).toEqual([ids, ids])
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Retry failed (2)" })).toBeEnabled())
    expect(barButton()).not.toBeInTheDocument()
    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(barButton()).not.toBeInTheDocument()
  })

  it("puts the rules under the day that they end on, also after overdue ones", async () => {
    const day = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString()
    served = [1, 0, -1].map((days, index) => ({ ...rows[index], expires_at: day(days) }))
    renderApp(<RulesView />, { url: "/mitigations?sort=end" })
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-3", "mitigation-2", "mitigation-1"]))
    expect(screen.getAllByRole("rowheader").map((heading) => heading.textContent)).toEqual(["Yesterday", "Today", expect.stringMatching(/^\d+ \w+/)])
  })

  it("keeps ended rules the newest first, because they have no time left", async () => {
    renderApp(<RulesView />, { url: "/mitigations?sort=end&status=ended" })
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(lastRead().has("sort")).toBe(false)
    expect(screen.queryByRole("combobox", { name: "Order" })).not.toBeInTheDocument()
    expect(screen.getByRole("columnheader", { name: /^Time \(/ })).toHaveAttribute("aria-sort", "descending")
  })

  it("keeps the rules when older ones cannot be loaded, and tries again", async () => {
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    fails = true
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    expect(await screen.findByText("The older active rules could not be loaded. Try again.")).toBeInTheDocument()
    expect(itemIds()).toHaveLength(100)
    fails = false
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(121))
  })

  it("drops a picked rule that is no longer listed, but keeps what an open confirmation is about", async () => {
    served = [rows[0]]
    controller.route("POST", "/v1/mitigations/withdraw", () => failure(500))
    vi.useFakeTimers()

    try {
      renderApp(<RulesView />)
      await act(() => vi.advanceTimersByTimeAsync(0))
      const all = () => screen.getByRole("checkbox", { name: "Select all active rules in the list" })
      fireEvent.click(all())
      expect(screen.getByText("1 selected")).toBeInTheDocument()
      served = [rows[1]]
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(screen.queryByText("1 selected")).not.toBeInTheDocument()
      expect(all()).not.toBeChecked()
      served = rows.slice(0, 21)
      await act(() => vi.advanceTimersByTimeAsync(5000))
      fireEvent.click(box("203.0.113.21"))
      expect(all()).toHaveAttribute("aria-checked", "mixed")
      fireEvent.click(screen.getByRole("button", { name: "Withdraw selected (1)" }))
      served = rows.slice(0, 20)
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(screen.getByRole("alertdialog")).toHaveTextContent("Withdraw the selected rule?")
      fireEvent.change(screen.getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
      fireEvent.click(screen.getByRole("button", { name: "Withdraw 1" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(JSON.parse(controller.calls("POST", "/v1/mitigations/withdraw")[0].body!)).toMatchObject({ mitigation_ids: ["mitigation-21"] })
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("picks no more rules than the controller takes at once", async () => {
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(121))
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all active rules in the list" }))
    expect(screen.getByRole("button", { name: "Withdraw selected (100)" })).toBeInTheDocument()
    expect(screen.getByText("100 selected")).toHaveTextContent("the most at once")
    expect(box("203.0.113.101")).not.toBeChecked()
    fireEvent.click(screen.getByRole("button", { name: "Clear selection" }))
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()
    expect(itemButton("mitigation-1")).toHaveFocus()
  })
})

describe("complete CSV input", () => {
  it("walks all matching cursors rather than exporting the visible page", async () => {
    served = Array.from({ length: 1201 }, (_, index) => ({ ...rows[0], mitigation_id: `csv-${index}` }))
    const exported = await getAllMitigations({ q: "udp_flood", pop: "iad1" })
    expect(exported).toHaveLength(1201)
    expect(exported.at(-1)?.mitigation_id).toBe("csv-1200")
    expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(2)
    expect(controller.calls("GET", "/v1/mitigations")[1].query.get("cursor")).toBe("1000")
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("limit")).toBe("1000")
  })

  it("exports destination and source ports as the last two columns", async () => {
    const original = { create: URL.createObjectURL, revoke: URL.revokeObjectURL }
    const blobs: Blob[] = []
    URL.createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob)

      return "blob:test"
    })
    URL.revokeObjectURL = vi.fn()
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {})
    served = [{ ...rows[0], dst_ports: [53, 123, 389], src_ports: [123] }, rows[1]]

    try {
      renderApp(<><RulesView /><Toaster /></>)
      await waitFor(() => expect(itemIds()).not.toHaveLength(0))
      fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
      await waitFor(() => expect(blobs).toHaveLength(1))
      const [header, withPorts, withoutPorts] = (await blobs[0].text()).split("\n").map((line) => line.split(","))
      expect(header.slice(-2)).toEqual(['"dst_ports"', '"src_ports"'])
      expect(withPorts.slice(-2)).toEqual(['"53 123 389"', '"123"'])
      expect(withoutPorts.slice(-2)).toEqual(['""', '""'])
    } finally {
      URL.createObjectURL = original.create
      URL.revokeObjectURL = original.revoke
      click.mockRestore()
    }
  })

  it("does not download a partial CSV when a later export page fails", async () => {
    const original = URL.createObjectURL
    URL.createObjectURL = vi.fn(() => "blob:test")
    controller.route("GET", "/v1/mitigations", ({ query }) => query.get("cursor") === "export-next"
      ? failure(502)
      : json({ mitigations: [rows[0]], count: 1, next_cursor: "export-next", has_more: true }))

    try {
      renderApp(<><RulesView /><Toaster /></>)
      await waitFor(() => expect(itemIds()).not.toHaveLength(0))
      fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
      expect((await screen.findAllByText(/No file was downloaded/)).length).toBeGreaterThan(0)
      expect(URL.createObjectURL).not.toHaveBeenCalled()
      await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled())
    } finally {
      URL.createObjectURL = original
    }
  })

  it("refuses a failed later page and a repeated or missing continuation", async () => {
    let calls = 0
    controller.route("GET", "/v1/mitigations", () => ++calls === 1
      ? json({ mitigations: [rows[0]], count: 1, next_cursor: "next", has_more: true })
      : failure(502))
    await expect(getAllMitigations({})).rejects.toThrow()

    for (const next_cursor of ["next", null]) {
      controller.route("GET", "/v1/mitigations", () => json({ mitigations: [rows[0]], count: 1, next_cursor, has_more: true }))
      await expect(getAllMitigations({})).rejects.toThrow("Incomplete mitigation export")
    }
  })
})

const productionDedup = (children: ReactNode) => <SWRConfig value={{ dedupingInterval: 2000 }}>{children}</SWRConfig>

function ReplayProbe({ events }: { events: string[] }) {
  useEffect(() => {
    events.push("setup")

    return () => { events.push("cleanup") }
  }, [events])

  return null
}

describe("review regressions", () => {
  it("loads a remounted identical key while its original request is still pending", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => pending.promise)
    const view = renderApp(productionDedup(<RulesView />))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
    view.rerender(productionDedup(<p>Details</p>))
    view.rerender(productionDedup(<RulesView />))
    await settle()
    pending.resolve(json({ mitigations: [rows[0]], count: 1, next_cursor: null, has_more: false }))
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-1"]))
  })

  it("loads a pending first request across StrictMode replay without waiting for polling", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => pending.promise)
    const events: string[] = []
    renderApp(productionDedup(<><RulesView /><ReplayProbe events={events} /></>), { reactStrictMode: true })
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
    expect(events.slice(0, 3)).toEqual(["setup", "cleanup", "setup"])
    pending.resolve(json({ mitigations: [rows[0]], count: 1, next_cursor: null, has_more: false }))
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-1"]))
  })

  it("excludes empty configured customer IDs before rendering customer choices", async () => {
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [{ customer_id: "", services: [] }, { customer_id: "acme", services: [] }] }))
    renderApp(<RulesView />)
    const options = within(screen.getByRole("combobox", { name: "Customer" }))
    expect(await options.findByRole("option", { name: "acme" })).toBeInTheDocument()
    expect(options.getAllByRole("option")).toHaveLength(2)
  })

  it("keeps the rules of the last valid search while the text is too long", async () => {
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    const reads = controller.calls("GET", "/v1/mitigations").length
    typeAndEnter("Search rules", "β".repeat(129))
    await settle()
    expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(reads)
    expect(itemIds()).toHaveLength(100)
    expect(search()).toHaveValue("β".repeat(129))
    expect(search()).toHaveAttribute("aria-invalid", "true")
    expect(screen.getByRole("alert")).toHaveTextContent("The list shows the search before it.")
    typeAndEnter("Search rules", "β".repeat(128))
    await screen.findByText("No active rules match these filters")
    expect(lastRead().get("q")).toBe("β".repeat(128))
    typeAndEnter("Search rules", "203.0.113.121")
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-121"]))
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("reads a link from before, whose search was for every status", async () => {
    renderApp(<RulesView />, { url: "/mitigations?ip=203.0.113.121" })
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-121"]))
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("q")).toBe("203.0.113.121")
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("status")).toBeNull()
    expect(window.location.search).toBe("?q=203.0.113.121&status=all")
  })

  it("opens with no status filter from a status=all link", async () => {
    renderApp(<RulesView />, { url: "/mitigations?status=all" })
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("status")).toBeNull()
    expect(screen.getByRole("combobox", { name: "Status" })).toHaveValue("all")
  })

  it.each([["β".repeat(129), "too long"], ["x".repeat(257), "too long"], ["bad\0query", "a character"]])("shows and exports nothing for an invalid search from a link (%#)", async (query, reason) => {
    renderApp(<RulesView />, { url: `/mitigations?q=${encodeURIComponent(query)}` })
    expect(await screen.findByText("Nothing is shown for these filters")).toBeInTheDocument()
    expect(search()).toHaveValue(query)
    expect(search()).toHaveAccessibleDescription(new RegExp(`${reason}.*So nothing is shown\\.$`))
    expect(itemIds()).toHaveLength(0)
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeDisabled()
    // Not even while the question before it had an answer.
    expect(controller.calls("GET", "/v1/mitigations").filter((call) => call.query.get("limit") === "100")).toHaveLength(0)
    fireEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0])
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled()
  })

  it("takes an empty filter in a link as one that is not set", async () => {
    renderApp(<RulesView />, { url: "/mitigations?status=" })
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("status")).toBe("active,escalated,withdrawing")
    expect(screen.getByRole("combobox", { name: "Status" })).toHaveValue("active")
  })

  it("omits empty and reserved lowercase all POP choices while preserving exact identifiers", async () => {
    controller.route("GET", "/v1/pops", () => json([{ pop: "" }, { pop: "all" }, { pop: "All" }, { pop: "iad1" }]))
    renderApp(<RulesView />)
    const options = within(await screen.findByRole("combobox", { name: "Location" }))
    expect(options.getAllByRole("option").map(({ textContent }) => textContent)).toEqual(["All locations", "All", "iad1"])
  })

  it("asks for a location only where there are several", async () => {
    controller.route("GET", "/v1/pops", () => json([{ pop: "iad1" }]))
    renderApp(<RulesView />)
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(screen.queryByRole("combobox", { name: "Location" })).not.toBeInTheDocument()
  })

  it.each([["Customer", "customer_id"], ["Location", "pop"]])("can select an actual %s named All without selecting everything", async (filter, parameter) => {
    served = rows.map((row, index) => index === 120 ? { ...row, customer_id: "All", pop: "All" } : row)
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [{ customer_id: "All", services: [] }, { customer_id: "acme", services: [] }] }))
    controller.route("GET", "/v1/pops", () => json([{ pop: "All" }, { pop: "iad1" }]))
    renderApp(<RulesView />)
    await choose(await screen.findByRole("combobox", { name: filter }), "All")
    await waitFor(() => expect(itemIds()).toEqual(["mitigation-121"]))
    expect(lastRead().get(parameter)).toBe("All")
  })
})
