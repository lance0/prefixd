import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import EventsPage from "@/app/(dashboard)/events/page"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { joinRows } from "@/hooks/use-list"
import { getAllEvents, getEvents, type Event } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, typeAndEnter, windowWidth } from "./support/list-page"

const controller = useFakeController()

const rows: Event[] = Array.from({ length: 225 }, (_, index) => ({
  event_id: `00000000-0000-0000-0000-${(225 - index).toString(16).padStart(12, "0")}`,
  external_event_id: null, action: "ban", source: index === 224 ? "All" : "all",
  vector: index === 224 ? "Β_%\\" : "udp_flood", victim_ip: `2001:db8::${index + 1}`,
  event_timestamp: "2026-10-28T00:00:00Z", ingested_at: "2026-10-27T10:00:00Z",
  protocol: 17, bps: 1000, pps: 10, top_dst_ports_json: "[]", confidence: 0.9,
}))

let served = rows
let failedCursor: string | null = null

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  served = rows
  failedCursor = null
  windowWidth(1440)
  controller.route("GET", "/v1/events", ({ query }) => {
    if (failedCursor !== null && query.get("cursor") === failedCursor) return failure(502)
    const q = query.get("q")?.toLowerCase() ?? ""

    const matching = served.filter((row) =>
      (!query.has("source") || row.source === query.get("source")) &&
      (!query.has("vector") || row.vector === query.get("vector")) &&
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
    expect(calls().every((call) => call.query.get("limit") === "100")).toBe(true)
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
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("keeps the rows when older ones fail, and loads them on the next try", async () => {
    failedCursor = "100"
    renderEvents()
    await hasRows(100)
    loadMore()
    expect(await screen.findByRole("alert")).toHaveTextContent("The older reports could not be loaded.")
    expect(itemIds()).toHaveLength(100)
    failedCursor = null
    loadMore()
    await hasRows(200)
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("keeps older rows while the newest are read again, and puts new ones first", async () => {
    const view = renderEvents()
    await hasRows(100)
    loadMore()
    await hasRows(200)
    const late = { ...rows[0], event_id: "ffffffff-0000-0000-0000-000000000000", ingested_at: "2026-10-27T10:00:01Z" }
    served = [late, ...rows]
    await act(async () => { await view.mutate()((key) => Array.isArray(key) && key[1] === "list") })
    expect(itemIds()).toHaveLength(201)
    expect(itemIds().slice(0, 2)).toEqual([late.event_id, rows[0].event_id])
    expect(calls().at(-1)!.query.has("cursor")).toBe(false)
  })

  it("begins again when more came in than one page has, and leaves no gap", async () => {
    const view = renderEvents()
    await hasRows(100)
    loadMore()
    await hasRows(200)
    served = [...Array.from({ length: 150 }, (_, index) => ({ ...rows[0], event_id: `f${index}`, ingested_at: "2026-10-27T11:00:00Z" })), ...rows]
    await act(async () => { await view.mutate()((key) => Array.isArray(key) && key[1] === "list") })
    expect(itemIds()).toEqual(served.slice(0, 100).map(({ event_id }) => event_id))
    expect(screen.getByText(/There are older ones./)).toHaveRole("status")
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
    expect(screen.queryByText("No reports yet")).not.toBeInTheDocument()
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

  it("takes away loaded rows that fall out of the time filter", () => {
    const at = (minute: number) => ({ id: String(minute), at: new Date(Date.UTC(2026, 9, 27, 10, minute)).toISOString() })
    const of = { idOf: (row: { id: string }) => row.id, timeOf: (row: { at: string }) => row.at }
    const known = { rows: [at(9), at(8), at(3), at(2)], next_cursor: "older", has_more: true }
    const page = { rows: [at(10), at(9), at(8)], next_cursor: "after-8", has_more: true }
    expect(joinRows({ ...page, start: at(1).at }, known, of)).toMatchObject({ rows: [at(10), at(9), at(8), at(3), at(2)], next_cursor: "older", has_more: true })
    expect(joinRows({ ...page, start: at(3).at }, known, of)).toMatchObject({ rows: [at(10), at(9), at(8), at(3)], next_cursor: null, has_more: false })
  })

  it("asks for the time from now on each read", async () => {
    renderEvents("?since=24h")
    await screen.findByRole("combobox", { name: "Time" })
    await waitFor(() => expect(calls().some((call) => call.query.has("start"))).toBe(true))
    const start = Date.parse(calls().find((call) => call.query.has("start"))!.query.get("start")!)
    expect(Math.abs(Date.now() - start - 86_400_000)).toBeLessThan(60_000)
    expect(screen.getByRole("combobox", { name: "Time" })).toHaveDisplayValue("Last 24 hours")
  })
})

describe("complete event CSV", () => {
  it("walks every matching page beyond 1000 and preserves exact filters", async () => {
    served = Array.from({ length: 1201 }, (_, index) => ({ ...rows[0], event_id: `00000000-0000-0000-0000-${(1201 - index).toString(16).padStart(12, "0")}` }))
    expect(await getAllEvents({ q: "DB8", source: "all", vector: "udp_flood" })).toHaveLength(1201)
    const calls = controller.calls("GET", "/v1/events")
    expect(calls).toHaveLength(2)
    expect(calls[1].query.get("cursor")).toBe("1000")
    expect(calls.every((call) => call.query.get("source") === "all" && call.query.get("q") === "DB8")).toBe(true)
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
