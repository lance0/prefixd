import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import EventsPage from "@/app/(dashboard)/events/page"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { getAllEvents, getEvents, type Event } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, typeAndEnter, windowWidth } from "./support/list-page"

const controller = useFakeController()

const rows: Event[] = Array.from({ length: 225 }, (_, index) => ({
  event_id: `00000000-0000-0000-0000-${(225 - index).toString(16).padStart(12, "0")}`,
  external_event_id: null, pop: "iad1", action: "ban", source: index === 224 ? "All" : "all",
  vector: index === 224 ? "Β_%\\" : "udp_flood", victim_ip: `2001:db8::${index + 1}`,
  event_timestamp: "2026-10-28T00:00:00Z", ingested_at: "2026-10-27T10:00:00Z",
  protocol: 17, bps: 1000, pps: 10, top_dst_ports_json: "[]", confidence: 0.9,
}))

let served = rows
/** An answer of this many rows fails. */
let failedLimit: string | null = null

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  served = rows
  failedLimit = null
  windowWidth(1440)
  controller.route("GET", "/v1/events", ({ query }) => {
    if (failedLimit !== null && query.get("limit") === failedLimit) return failure(502)
    const q = query.get("q")?.toLowerCase() ?? ""

    const matching = served.filter((row) =>
      (!query.has("source") || row.source === query.get("source")) &&
      (!query.has("vector") || row.vector === query.get("vector")) &&
      (!query.has("outcome") || query.get("outcome")!.split(",").includes(row.outcome ?? "not_recorded")) &&
      (!query.has("start") || Date.parse(row.ingested_at) >= Date.parse(query.get("start")!)) &&
      [row.victim_ip, row.event_id].some((value) => value.toLowerCase().includes(q)))

    const offset = Number(query.get("cursor") ?? 0)
    const limit = Number(query.get("limit") ?? 100)
    const page = matching.slice(offset, offset + limit)
    const hasMore = offset + page.length < matching.length

    return json({ events: page, count: page.length, has_more: hasMore, next_cursor: hasMore ? String(offset + limit) : null })
  })
})

function renderEvents(query = "") {
  return renderApp(<EventsPage />, { url: `/events${query}`, reactStrictMode: true })
}

const calls = () => controller.calls("GET", "/v1/events")
const asked = (name: string) => calls().at(-1)!.query.get(name)
const details = () => screen.findByRole("complementary", { name: "Details" })
const loadMore = () => fireEvent.click(screen.getByRole("button", { name: "Load more" }))
const hasRows = (count: number) => waitFor(() => expect(itemIds()).toHaveLength(count))

/** jsdom draws no frame any more, for the tests after this one, when the timer of its next frame never ends. */
async function endFakeTimers() {
  await act(() => vi.advanceTimersByTimeAsync(20))
  vi.clearAllTimers()
  vi.useRealTimers()
}

describe("complete event history", () => {
  it("loads 100 tied rows at a time to the last one, and says when there are more", async () => {
    renderEvents()
    await hasRows(100)
    expect(screen.getByText(/The newest 100 reports. There are older ones./)).toHaveRole("status")
    loadMore()
    await hasRows(200)
    loadMore()
    await hasRows(225)
    expect(itemIds()).toEqual(rows.map(({ event_id }) => event_id))
    expect(screen.getByText(/All 225 reports./)).toHaveRole("status")
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
    // The button is gone, so the keyboard goes on with the first new row.
    await waitFor(() => expect(itemButton(rows[200].event_id)).toHaveFocus())
    expect(screen.getByRole("columnheader", { name: /^Time/ })).toHaveAttribute("aria-sort", "descending")
    // Each time all rows in one answer, so that none of them can be out of date.
    expect([...new Set(calls().map((call) => call.query.get("limit")))]).toEqual(["100", "200", "300"])
    expect(calls().every((call) => !call.query.has("cursor"))).toBe(true)
  })

  it("asks the server with the filters of the address, for a link and for Back", async () => {
    renderEvents(`?q=DB8&source=All&vector=${encodeURIComponent("Β_%\\")}`)
    await waitFor(() => expect(itemIds()).toEqual([rows[224].event_id]))
    expect([asked("q"), asked("source"), asked("vector")]).toEqual(["DB8", "All", "Β_%\\"])
    expect(screen.getByRole("searchbox", { name: "Search reports" })).toHaveValue("DB8")
    expect(screen.getByRole("combobox", { name: "Detector" })).toHaveValue("All")
    expect(screen.getByRole("combobox", { name: "Attack" })).toHaveValue("Β_%\\")
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await hasRows(100)
    expect(window.location.search).toBe("")
    expect(screen.getByRole("searchbox", { name: "Search reports" })).toHaveValue("")
    act(() => window.history.back())
    await waitFor(() => expect(itemIds()).toEqual([rows[224].event_id]))
    expect(screen.getByRole("searchbox", { name: "Search reports" })).toHaveValue("DB8")
  })

  it("sends one request after a pause in typing, and none for each key", async () => {
    vi.useFakeTimers()

    try {
      renderEvents()
      await act(() => vi.advanceTimersByTimeAsync(0))
      const before = calls().length
      const input = screen.getByRole("searchbox", { name: "Search reports" })

      for (const value of ["d", "db", "db8", "db8:", "db8::", "db8::2", "db8::22", "db8::225"]) {
        fireEvent.change(input, { target: { value } })
        await act(() => vi.advanceTimersByTimeAsync(100))
      }

      expect(calls()).toHaveLength(before)
      await act(() => vi.advanceTimersByTimeAsync(300))
      expect(calls().slice(before).map((call) => call.query.get("q"))).toEqual(["db8::225"])
      expect(window.location.search).toBe("?q=db8%3A%3A225")
      expect(itemIds()).toEqual([rows[224].event_id])
    } finally {
      await endFakeTimers()
    }
  })

  it("keeps the rows when older ones fail, and loads them on the next try", async () => {
    failedLimit = "200"
    renderEvents()
    await hasRows(100)
    loadMore()
    expect(await screen.findByRole("alert")).toHaveTextContent("The older reports could not be loaded.")
    expect(itemIds()).toHaveLength(100)
    failedLimit = null
    loadMore()
    await hasRows(200)
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  const readAgain = (view: ReturnType<typeof renderEvents>) => act(async () => { await view.mutate()((key) => Array.isArray(key) && key[1] === "list") })

  it("shows a changed result and a late report behind the first 100, with one request", async () => {
    const view = renderEvents()
    await hasRows(100)
    loadMore()
    await hasRows(200)
    const before = calls().length
    const late = { ...rows[0], event_id: "late" }
    served = rows.map((row, index) => (index === 150 ? { ...row, outcome: "mitigated" as const } : row)).toSpliced(170, 0, late)
    await readAgain(view)
    expect(calls().slice(before).map(({ query }) => Object.fromEntries(query))).toEqual([{ limit: "200" }])
    expect(itemIds()).toEqual(served.slice(0, 200).map(({ event_id }) => event_id))
    expect(itemButton(rows[150].event_id).closest("tr")).toHaveTextContent("Rule added")
    expect(screen.getByText(/The newest 200 reports. There are older ones./)).toHaveRole("status")
  })

  it("shows a report whose result came late and belongs behind the first 100 of a filter", async () => {
    served = rows.map((row, index) => (index === 180 ? row : { ...row, outcome: "failed" as const }))
    const view = renderEvents("?outcome=failed")
    await hasRows(100)
    loadMore()
    await hasRows(200)
    expect(itemIds()).not.toContain(rows[180].event_id)
    served = rows.map((row) => ({ ...row, outcome: "failed" as const }))
    await readAgain(view)
    expect(itemIds()[180]).toBe(rows[180].event_id)
    expect(itemIds()).toHaveLength(200)
  })

  it("lets new reports push old ones out, and has no gap however many came", async () => {
    const view = renderEvents()
    await hasRows(100)
    loadMore()
    await hasRows(200)
    served = [...Array.from({ length: 250 }, (_, index) => ({ ...rows[0], event_id: `f${index}`, ingested_at: "2026-10-27T11:00:00Z" })), ...rows]
    await readAgain(view)
    expect(itemIds()).toEqual(served.slice(0, 200).map(({ event_id }) => event_id))
    expect(screen.getByText(/There are older ones./)).toHaveRole("status")
  })

  it("ends at 1,000 rows, and says where the others are", async () => {
    served = Array.from({ length: 1001 }, (_, index) => ({ ...rows[0], event_id: `r${index}` }))
    const view = renderEvents()

    for (let count = 100; count <= 1000; count += 100) {
      await hasRows(count)

      if (count < 1000) loadMore()
    }

    expect(screen.getByText(/The newest 1,000 reports. There are older ones, which this list cannot show. A filter can find them, and the export has them all./)).toHaveRole("status")
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
    served = served.slice(0, 1000)
    await readAgain(view)
    expect(screen.getByText(/All 1,000 reports./)).toHaveRole("status")
  }, 30_000)

  it("asks every 5 seconds for 100 rows, and every 15 for more", async () => {
    vi.useFakeTimers()

    try {
      renderEvents()
      await act(() => vi.advanceTimersByTimeAsync(0))

      const requests = async (ms: number) => {
        const before = calls().length
        await act(() => vi.advanceTimersByTimeAsync(ms))

        return calls().length - before
      }

      expect(await requests(15_000)).toBe(3)
      loadMore()
      // The wait that was already under way is a short one.
      await act(() => vi.advanceTimersByTimeAsync(5_000))
      expect(itemIds()).toHaveLength(200)
      expect(await requests(30_000)).toBe(2)
      expect(asked("limit")).toBe("200")
    } finally {
      await endFakeTimers()
    }
  })

  it("has no empty message and no buttons of the filter before, while the next one is on its way", async () => {
    const answers = new Map([["none", deferred<Response>()], ["some", deferred<Response>()]])
    const list = (events: Event[]) => json({ events, count: events.length, has_more: false, next_cursor: null })
    controller.route("GET", "/v1/events", ({ query }) => answers.get(query.get("q") ?? "")?.promise ?? list(rows.slice(0, 2)))
    renderEvents()
    await hasRows(2)
    typeAndEnter("Search reports", "none")
    await waitFor(() => expect(asked("q")).toBe("none"))
    const table = screen.getByRole("table", { hidden: true })
    expect(table).toHaveAttribute("inert")
    expect(screen.getByText("Loading what matches the filters now…")).toHaveRole("status")
    // J goes to the next row, and none of these can be used.
    fireEvent.keyDown(document.body, { key: "j" })
    expect(window.location.search).toBe("?q=none")
    answers.get("none")!.resolve(list([]))
    await screen.findByText("No reports match these filters")
    typeAndEnter("Search reports", "some")
    await waitFor(() => expect(asked("q")).toBe("some"))
    expect(screen.queryByText("No reports match these filters")).not.toBeInTheDocument()
    expect(screen.getByRole("status", { name: "Loading reports" })).toBeInTheDocument()
    answers.get("some")!.resolve(list(rows.slice(0, 1)))
    await hasRows(1)
    expect(screen.getByRole("table")).not.toHaveAttribute("inert")
  })

  it("says that there were none when an empty list cannot be read again", async () => {
    served = []
    const view = renderEvents()
    await screen.findByText("No reports are stored")
    controller.route("GET", "/v1/events", () => failure(502))
    await act(async () => { await view.mutate()((key) => Array.isArray(key) && key[1] === "list").catch(() => {}) })
    expect(await screen.findByText("No reports when they were last read")).toBeInTheDocument()
    expect(screen.queryByText("No reports are stored")).not.toBeInTheDocument()
    expect(screen.getByText("The reports could not be read again.")).toBeInTheDocument()
  })

  it.each(["first", "last"])("loads more of one filter while another still loads, whose answer comes %s", async (order) => {
    const slow = deferred<Response>()
    const other = deferred<Response>()
    const all = rows.map((row, index) => ({ ...row, source: index % 2 === 0 ? "even" : "odd" }))
    const list = (events: Event[], limit: number) => json({ events: events.slice(0, limit), count: limit, has_more: events.length > limit, next_cursor: null })
    controller.route("GET", "/v1/events", ({ query }) => {
      const limit = Number(query.get("limit"))

      return limit > 100 ? (query.has("source") ? other : slow).promise : list(query.has("source") ? all.filter(({ source }) => source === "even") : all, limit)
    })
    renderEvents()
    await hasRows(100)
    loadMore()
    await waitFor(() => expect(asked("limit")).toBe("200"))
    fireEvent.change(screen.getByRole("combobox", { name: "Detector" }), { target: { value: "even" } })
    await waitFor(() => expect(itemIds()[1]).toBe(all[2].event_id))
    const button = screen.getByRole("button", { name: "Load more" })
    expect(button).not.toHaveAttribute("aria-disabled")
    button.focus()
    fireEvent.click(button)
    await waitFor(() => expect(controller.calls("GET", "/v1/events").filter(({ query }) => query.get("limit") === "200" && query.get("source") === "even")).toHaveLength(1))
    const answers = [() => slow.resolve(list(all, 200)), () => other.resolve(list(all.filter(({ source }) => source === "even"), 200))]

    if (order === "last") answers.reverse()
    answers[0]()
    await settle()

    // The first list has nothing to say here: not that this one is done, and not where the focus goes.
    if (order === "first") {
      await act(() => new Promise((done) => { requestAnimationFrame(done) }))
      expect(button).toHaveAttribute("aria-disabled", "true")
      expect(button).toHaveFocus()
    }

    answers[1]()
    await hasRows(113)
    await waitFor(() => expect(itemButton(all[200].event_id)).toHaveFocus())
  })

  it.each([(id: string) => id, (id: string) => id.toUpperCase()])("opens a UUID deep link that is in no loaded page: %#", async (spell) => {
    renderEvents(`?id=${spell(rows[224].event_id)}`)
    const panel = await details()
    expect(await within(panel).findByRole("heading", { name: rows[224].victim_ip })).toBeInTheDocument()
    expect(calls().some((call) => call.query.get("q") === spell(rows[224].event_id))).toBe(true)
    // The list stays as it is.
    await hasRows(100)
  })

  it("says that a linked report is not there, and never as a failure", async () => {
    renderEvents("?id=00000000-aaaa-0000-0000-000000000000")
    expect(await within(await details()).findByText("There is no report with this ID.")).toBeInTheDocument()
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("does not search for a text that is too long, and keeps the last valid results", async () => {
    renderEvents()
    await hasRows(100)
    const input = typeAndEnter("Search reports", "β".repeat(129))
    await settle()
    expect(calls().some((call) => call.query.has("q"))).toBe(false)
    expect(input).toHaveAttribute("aria-invalid", "true")
    expect(screen.getByRole("alert")).toHaveTextContent("too long")
    expect(itemIds()).toHaveLength(100)
    typeAndEnter("Search reports", "β".repeat(128))
    await screen.findByText("No reports match these filters")
  })

  it("tells an empty search from an empty list, and clears it in one click", async () => {
    renderEvents()
    await hasRows(100)
    typeAndEnter("Search reports", "missing")
    const message = (await screen.findByText("No reports match these filters")).parentElement!
    expect(screen.queryByText("No reports are stored")).not.toBeInTheDocument()
    fireEvent.click(within(message).getByRole("button", { name: "Clear filters" }))
    await hasRows(100)
  })

  it("does not let an older pending filter overwrite a newer filter", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/events", ({ query }) => query.get("q") === "older" ? pending.promise : json({ events: [rows[224]], count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    await hasRows(1)
    typeAndEnter("Search reports", "older")
    await waitFor(() => expect(asked("q")).toBe("older"))
    typeAndEnter("Search reports", "newer")
    await waitFor(() => expect(asked("q")).toBe("newer"))
    pending.resolve(json({ events: [rows[0]], count: 1, has_more: false, next_cursor: null }))
    await settle()
    expect(itemIds()).toEqual([rows[224].event_id])
  })

  it("never shows the rows of the last filter as the answer to one that failed", async () => {
    controller.route("GET", "/v1/events", ({ query }) => query.get("q") === "broken" ? failure(502) : json({ events: [rows[0]], count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    await hasRows(1)
    typeAndEnter("Search reports", "broken")
    expect(await screen.findByRole("alert")).toHaveTextContent("The reports could not be loaded")
    expect(itemIds()).toHaveLength(0)
    expect(screen.queryByText(/No reports/)).not.toBeInTheDocument()
  })

  it("drops a text that was typed and not sent when the filters are cleared", async () => {
    renderEvents("?source=all")
    await hasRows(100)
    const box = screen.getByRole("searchbox", { name: "Search reports" })
    fireEvent.change(box, { target: { value: "2001:db8::7" } })
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await act(() => new Promise((done) => { setTimeout(done, 400) }))
    expect(screen.getByRole("searchbox", { name: "Search reports" })).toHaveValue("")
    expect(window.location.search).toBe("")
    expect(calls().some((call) => call.query.has("q"))).toBe(false)
  })

  it("asks for the time from now on each read, so a report that is too old by now goes", async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 9, 28, 12) })

    try {
      served = [{ ...rows[0], ingested_at: "2026-10-28T11:59:00Z" }, { ...rows[1], ingested_at: "2026-10-27T12:00:02Z" }]
      renderEvents("?since=24h")
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(itemIds()).toEqual([rows[0].event_id, rows[1].event_id])
      expect(screen.getByRole("combobox", { name: "Time" })).toHaveDisplayValue("Last 24 hours")
      const first = Date.parse(asked("start")!)
      await act(() => vi.advanceTimersByTimeAsync(5_000))
      expect(Date.parse(asked("start")!) - first).toBe(5_000)
      expect(itemIds()).toEqual([rows[0].event_id])
    } finally {
      await endFakeTimers()
    }
  })

  it("keeps a long name of a detector on one line, and tells the rows apart for a screen reader", async () => {
    const source = `net\u202eflow-${"x".repeat(240)}`
    served = [{ ...rows[0], source }, { ...rows[1], victim_ip: rows[0].victim_ip, ingested_at: "2026-10-27T09:00:00Z" }]
    renderEvents()
    await hasRows(2)
    const name = screen.getAllByText(source).find((element) => element.tagName === "BDI")!
    expect(name).toHaveClass("truncate")
    expect(name).toHaveAttribute("title", source)
    const names = itemIds().map((id) => itemButton(id ?? "").textContent)
    expect(names[1]).toMatch(/^2001:db8::1, UDP flood, all, .*09:00:00/)
    expect(new Set(names).size).toBe(2)
    fireEvent.click(itemButton(rows[0].event_id))
    expect(within(await details()).getAllByText(source).every((element) => element.tagName === "BDI")).toBe(true)
  })
})

describe("complete event CSV", () => {
  it("walks every matching page beyond 1000 and preserves exact filters", async () => {
    served = Array.from({ length: 1201 }, (_, index) => ({ ...rows[0], event_id: `00000000-0000-0000-0000-${(1201 - index).toString(16).padStart(12, "0")}` }))
    expect(await getAllEvents({ q: "DB8", source: "all", vector: "udp_flood" })).toHaveLength(1201)
    const calls = controller.calls("GET", "/v1/events")
    expect(calls).toHaveLength(2)
    expect(calls[1].query.get("cursor")).toBe("1000")
    expect(calls.every((call) => call.query.get("source") === "all" && call.query.get("q") === "DB8" && call.query.get("vector") === "udp_flood")).toBe(true)
  })

  it("keeps timestamp microseconds when validating descending rows", async () => {
    served = [{ ...rows[224], ingested_at: "2026-10-27T10:00:00.000002Z" }, { ...rows[0], ingested_at: "2026-10-27T10:00:00.000001Z" }]
    expect(await getAllEvents({})).toHaveLength(2)
  })

  it("serializes explicit empty filters for the API to validate", async () => {
    await getEvents({ source: "", vector: "", q: "" })
    expect(Object.fromEntries(controller.calls("GET", "/v1/events")[0].query)).toEqual({ source: "", vector: "", q: "" })
  })

  it.each(["duplicate", "ascending", "repeat", "missing", "empty"])("refuses a %s export continuation", async (kind) => {
    let calls = 0
    controller.route("GET", "/v1/events", () => {
      calls++
      const events = kind === "empty" ? [] : [kind === "ascending" && calls === 1 ? rows[1] : kind === "duplicate" || kind === "ascending" ? rows[0] : rows[Math.min(calls - 1, 224)]]

      return json({ events, count: events.length, has_more: true, next_cursor: kind === "missing" ? null : kind === "repeat" ? "same" : String(calls) })
    })
    await expect(getAllEvents({})).rejects.toThrow("Incomplete event export")
  })

  it("never downloads partial CSV when a later page fails", async () => {
    const original = URL.createObjectURL
    URL.createObjectURL = vi.fn(() => "blob:test")
    controller.route("GET", "/v1/events", ({ query }) => query.has("cursor") ? failure(502) : json({ events: [rows[0]], count: 1, has_more: true, next_cursor: "next" }))

    try {
      renderEvents()
      await hasRows(1)
      fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
      expect((await screen.findAllByText(/No file was downloaded/)).length).toBeGreaterThan(0)
      expect(URL.createObjectURL).not.toHaveBeenCalled()
      await waitFor(() => expect(screen.getByRole("button", { name: "Export CSV" })).toBeEnabled())
    } finally {
      URL.createObjectURL = original
    }
  })
})
