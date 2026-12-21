import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import { SWRConfig } from "swr"
import { useEffect, type ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { getAllMitigations, type Mitigation } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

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
let failCursor: string | null = null
const pointerApis = ["hasPointerCapture", "releasePointerCapture", "scrollIntoView"] as const
const originals = new Map(pointerApis.map((name) => [name, Object.getOwnPropertyDescriptor(Element.prototype, name)]))

beforeEach(() => {
  served = rows
  failCursor = null
  signIn(controller, "credentials", operatorResponse("operator"))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: ["acme", "older-customer"].map((customer_id) => ({ customer_id })) }))
  controller.route("GET", "/v1/pops", () => json([{ pop: "iad1" }, { pop: "old-pop" }]))
  controller.route("GET", "/v1/mitigations", ({ query }) => {
    if (failCursor !== null && query.get("cursor") === failCursor) return failure(502)
    const q = query.get("q")?.toLowerCase() ?? ""

    const matching = served.filter((row) =>
      (!query.get("customer_id") || row.customer_id === query.get("customer_id")) &&
      (!query.get("pop") || row.pop === query.get("pop")) &&
      [row.victim_ip, row.vector, row.customer_id ?? "", row.mitigation_id].some((value) => value.toLowerCase().includes(q)))

    const start = Number(query.get("cursor") ?? 0)
    const limit = Number(query.get("limit") ?? 100)
    const page = matching.slice(start, start + limit)
    const hasMore = start + page.length < matching.length

    return json({ mitigations: page, count: page.length, next_cursor: hasMore ? String(start + limit) : null, has_more: hasMore })
  })

  for (const name of pointerApis) Object.defineProperty(Element.prototype, name, { configurable: true, value: vi.fn(() => false) })
})

afterEach(() => {
  for (const [name, descriptor] of originals) {
    if (descriptor) Object.defineProperty(Element.prototype, name, descriptor)
    else Reflect.deleteProperty(Element.prototype, name)
  }
})

async function nextPage(page: number) {
  fireEvent.click(screen.getByRole("button", { name: "Next" }))
  await screen.findByText(`Page ${page}`)
}

describe("mitigation row decision", () => {
  const summary = {
    status: "recorded", version: "v1", reason: "udp_flood matched playbook flood_police",
    selection: {
      playbook: "flood_police", step_index: 0, rule_index: null, chunk_index: 0,
      original_vector: "udp_flood", effective_vector: "udp_flood", fallback_reason: null,
    },
  } as const

  it.each([
    [summary, summary.reason],
    [{ status: "unreadable" }, "The stored decision can’t be read."],
    [undefined, "Decision not recorded at admission. Current group: Pending · 1 source · 25% confidence"],
  ] as const)("describes the decision on keyboard focus: %s", async (policy_decision, expected) => {
    // Radix measures the tooltip with ResizeObserver, which jsdom lacks.
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
    onTestFinished(() => { vi.unstubAllGlobals() })
    served = [{ ...rows[0], policy_decision, reason: "Withdrawn by operator", correlation: {
      signal_group_id: "current", derived_confidence: 0.25, source_count: 1, corroboration_met: false,
    } }]
    renderApp(<MitigationsContentLive />)
    const details = await screen.findByRole("button", { name: "View mitigation details" })
    await act(async () => { details.focus() })
    expect(details).toHaveFocus()
    // Mouse users see the hint; the button's label already names the action.
    expect(screen.getByRole("tooltip").textContent).toBe(`${expected}Open details`)
    expect(details).toHaveAccessibleDescription(expected)
    fireEvent.keyDown(details, { key: "Escape" })
    expect(screen.queryByRole("tooltip")).toBeNull()
    expect(details).toHaveFocus()
  })
})

describe("complete mitigation navigation", () => {
  it("reaches rows beyond 100 while rendering only one page, and returns through server cursors", async () => {
    renderApp(productionDedup(<MitigationsContentLive />))
    await screen.findByText("Page 1")

    for (let page = 2; page <= 7; page++) await nextPage(page)
    expect(screen.getByRole("link", { name: "203.0.113.121" })).toBeInTheDocument()
    expect(screen.getAllByRole("row")).toHaveLength(2)
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled()
    fireEvent.click(screen.getByRole("button", { name: "Previous" }))
    await screen.findByText("Page 6")
    expect(screen.getByRole("link", { name: "203.0.113.101" })).toBeInTheDocument()
    expect(controller.calls("GET", "/v1/mitigations").every((call) => call.query.get("limit") === "20")).toBe(true)
  })

  it("searches and filters on the server, with choices outside the current page", async () => {
    renderApp(<MitigationsContentLive />)
    await screen.findByText("Page 1")
    await nextPage(2)
    fireEvent.change(screen.getByRole("textbox", { name: "Search mitigations" }), { target: { value: "older-customer" } })
    expect(await screen.findByRole("link", { name: "203.0.113.121" })).toBeInTheDocument()
    expect(screen.getByText("Page 1")).toBeInTheDocument()
    expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("cursor")).toBeNull()
    expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("q")).toBe("older-customer")
    fireEvent.change(screen.getByRole("textbox", { name: "Search mitigations" }), { target: { value: "" } })
    await screen.findByRole("link", { name: "203.0.113.1" })
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Customer" }), { key: "Enter" })
    fireEvent.click(await screen.findByRole("option", { name: "older-customer" }))
    expect(await screen.findByRole("link", { name: "203.0.113.121" })).toBeInTheDocument()
    expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("customer_id")).toBe("older-customer")
  })

  it("keeps failed continuation separate from empty results and permits retry or previous navigation", async () => {
    failCursor = "20"
    renderApp(<MitigationsContentLive />)
    await screen.findByText("Page 1")
    fireEvent.click(screen.getByRole("button", { name: "Next" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load mitigations")
    expect(screen.queryByText("No mitigations with these statuses")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Previous" })).toBeEnabled()
    failCursor = null
    fireEvent.click(screen.getByRole("button", { name: "Retry mitigations" }))
    await screen.findByRole("link", { name: "203.0.113.21" })
    fireEvent.click(screen.getByRole("button", { name: "Previous" }))
    await screen.findByText("Page 1")
  })

  it("clears hidden selections on navigation and backs up when polling empties the last page", async () => {
    served = rows.slice(0, 21)
    vi.useFakeTimers()

    try {
      renderApp(<MitigationsContentLive />)
      await act(() => vi.advanceTimersByTimeAsync(0))
      fireEvent.click(screen.getByRole("checkbox", { name: "Select mitigation 203.0.113.1" }))
      fireEvent.click(screen.getByRole("button", { name: "Next" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.queryByText("1 selected")).not.toBeInTheDocument()
      served = rows.slice(0, 20)
      await act(() => vi.advanceTimersByTimeAsync(5000))
      await act(() => vi.advanceTimersByTimeAsync(20))
      expect(screen.getByText("Page 1")).toBeInTheDocument()
      expect(screen.getByRole("link", { name: "203.0.113.1" })).toBeInTheDocument()
      expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled()
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(screen.getByRole("button", { name: "Next" })).toBeDisabled()
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("prunes realtime selections by ID while preserving an open bulk confirmation's original scope", async () => {
    served = [rows[0]]
    controller.route("POST", "/v1/mitigations/withdraw", () => failure(500))
    vi.useFakeTimers()

    try {
      renderApp(<MitigationsContentLive />)
      await act(() => vi.advanceTimersByTimeAsync(0))
      fireEvent.click(screen.getByRole("checkbox", { name: "Select all active mitigations on this page" }))
      served = [rows[1]]
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(screen.queryByText("1 selected")).not.toBeInTheDocument()
      expect(screen.getByRole("checkbox", { name: "Select all active mitigations on this page" })).not.toBeChecked()
      served = rows.slice(0, 21)
      await act(() => vi.advanceTimersByTimeAsync(5000))
      fireEvent.click(screen.getByRole("button", { name: "Next" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      fireEvent.click(screen.getByRole("checkbox", { name: "Select mitigation 203.0.113.21" }))
      fireEvent.click(screen.getByRole("button", { name: "Withdraw selected (1)" }))
      served = rows.slice(0, 20)
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(screen.getByRole("alertdialog")).toHaveTextContent("1 FlowSpec rule")
      expect(screen.getByText("Page 2")).toBeInTheDocument()
      fireEvent.change(screen.getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
      fireEvent.click(screen.getByRole("button", { name: "Withdraw 1" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(JSON.parse(controller.calls("POST", "/v1/mitigations/withdraw")[0].body!)).toMatchObject({ mitigation_ids: ["mitigation-21"] })
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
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
      renderApp(<MitigationsContentLive />)
      await screen.findByText("Page 1")
      fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
      await waitFor(() => expect(blobs).toHaveLength(1))
      const [header, withPorts, withoutPorts] = (await blobs[0].text()).split("\n").map((line) => line.split(","))
      expect(header.slice(-2)).toEqual(["dst_ports", "src_ports"])
      expect(withPorts.slice(-2)).toEqual(["53 123 389", "123"])
      expect(withoutPorts.slice(-2)).toEqual(["", ""])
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
      renderApp(<MitigationsContentLive />)
      await screen.findByText("Page 1")
      fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
      expect(await screen.findByRole("alert")).toHaveTextContent("No file was downloaded")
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
  it("keeps rows visible on a rapid Next-Previous revisit under production deduplication", async () => {
    vi.useFakeTimers()

    try {
      renderApp(productionDedup(<MitigationsContentLive />))
      await act(() => vi.advanceTimersByTimeAsync(0))
      fireEvent.click(screen.getByRole("button", { name: "Next" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.getByRole("link", { name: "203.0.113.21" })).toBeInTheDocument()
      fireEvent.click(screen.getByRole("button", { name: "Previous" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.getByRole("link", { name: "203.0.113.1" })).toBeInTheDocument()
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("keeps the current page live across StrictMode replay and rapid revisits", async () => {
    const events: string[] = []
    renderApp(productionDedup(<><MitigationsContentLive /><ReplayProbe events={events} /></>), { reactStrictMode: true })
    await screen.findByRole("link", { name: "203.0.113.1" })
    expect(events.slice(0, 3)).toEqual(["setup", "cleanup", "setup"])
    await nextPage(2)
    fireEvent.click(screen.getByRole("button", { name: "Previous" }))
    await screen.findByRole("link", { name: "203.0.113.1" })
    expect(screen.queryByText("No mitigations with these statuses")).not.toBeInTheDocument()
  })

  it("loads a remounted identical key while its original request is still pending", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => pending.promise)
    const view = renderApp(productionDedup(<MitigationsContentLive />))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
    view.rerender(productionDedup(<p>Details</p>))
    view.rerender(productionDedup(<MitigationsContentLive />))
    await settle()
    pending.resolve(json({ mitigations: [rows[0]], count: 1, next_cursor: null, has_more: false }))
    await screen.findByRole("link", { name: "203.0.113.1" })
  })

  it("loads a pending first request across StrictMode replay without waiting for polling", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/mitigations", () => pending.promise)
    const events: string[] = []
    renderApp(productionDedup(<><MitigationsContentLive /><ReplayProbe events={events} /></>), { reactStrictMode: true })
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
    expect(events.slice(0, 3)).toEqual(["setup", "cleanup", "setup"])
    pending.resolve(json({ mitigations: [rows[0]], count: 1, next_cursor: null, has_more: false }))
    await screen.findByRole("link", { name: "203.0.113.1" })
  })

  it("excludes empty configured customer IDs before rendering Radix choices", async () => {
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [{ customer_id: "" }, { customer_id: "acme" }] }))
    renderApp(<MitigationsContentLive />)
    await screen.findByText("Page 1")
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Customer" }), { key: "Enter" })
    expect(await screen.findByRole("option", { name: "acme" })).toBeInTheDocument()
    expect(screen.getAllByRole("option")).toHaveLength(2)
  })

  it("retains the last valid results when a multibyte draft exceeds the API byte limit", async () => {
    renderApp(<MitigationsContentLive />)
    await screen.findByRole("link", { name: "203.0.113.1" })
    const reads = controller.calls("GET", "/v1/mitigations").length
    fireEvent.change(screen.getByRole("textbox", { name: "Search mitigations" }), { target: { value: "β".repeat(129) } })
    await settle()
    expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(reads)
    expect(screen.getByRole("link", { name: "203.0.113.1" })).toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "Search mitigations" })).toHaveValue("β".repeat(129))
    expect(screen.getByRole("textbox", { name: "Search mitigations" })).toHaveAttribute("aria-invalid", "true")
    expect(screen.getByRole("alert")).toHaveTextContent("256 UTF-8 bytes")
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeDisabled()
    fireEvent.change(screen.getByRole("textbox", { name: "Search mitigations" }), { target: { value: "β".repeat(128) } })
    await screen.findByText("No matching mitigations")
    expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("q")).toBe("β".repeat(128))
    fireEvent.change(screen.getByRole("textbox", { name: "Search mitigations" }), { target: { value: "203.0.113.121" } })
    await screen.findByRole("link", { name: "203.0.113.121" })
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("searches a valid deep link beyond the old row cap on the first request", async () => {
    renderApp(<MitigationsContentLive initialSearch="203.0.113.121" />)
    await screen.findByRole("link", { name: "203.0.113.121" })
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("q")).toBe("203.0.113.121")
  })

  it("opens with no status filter from a status=all link", async () => {
    renderApp(<MitigationsContentLive />, { url: "/mitigations?status=all" })
    await screen.findByRole("link", { name: "203.0.113.1" })
    expect(controller.calls("GET", "/v1/mitigations")[0].query.get("status")).toBeNull()
    expect(screen.getByRole("button", { name: "active" })).toHaveAttribute("aria-pressed", "false")
  })

  it.each(["β".repeat(129), "x".repeat(257), "bad\0query"])("does not submit an invalid deep-link search (%#)", async (query) => {
    renderApp(<MitigationsContentLive initialSearch={query} />)
    await screen.findByRole("link", { name: "203.0.113.1" })
    expect(controller.calls("GET", "/v1/mitigations").every((call) => call.query.get("q") === null)).toBe(true)
    expect(screen.getByRole("textbox", { name: "Search mitigations" })).toHaveValue(query)
    expect(screen.getByRole("alert")).toHaveTextContent("256 UTF-8 bytes")
    expect(screen.getByRole("button", { name: "Export CSV" })).toBeDisabled()
  })

  it("omits empty and reserved lowercase all POP choices while preserving exact identifiers", async () => {
    controller.route("GET", "/v1/pops", () => json([{ pop: "" }, { pop: "all" }, { pop: "All" }, { pop: "iad1" }]))
    renderApp(<MitigationsContentLive />)
    await screen.findByText("Page 1")
    fireEvent.keyDown(screen.getByRole("combobox", { name: "POP" }), { key: "Enter" })
    expect(await screen.findByRole("option", { name: "All POPs" })).toBeInTheDocument()
    expect(screen.getByRole("option", { name: "All" })).toBeInTheDocument()
    expect(screen.getByRole("option", { name: "iad1" })).toBeInTheDocument()
    expect(screen.queryByRole("option", { name: "" })).not.toBeInTheDocument()
    expect(screen.queryByRole("option", { name: "all" })).not.toBeInTheDocument()
    expect(screen.getAllByRole("option")).toHaveLength(3)
  })

  it.each(["Customer", "POP"])("can select an actual All %s identifier without selecting the all-items sentinel", async (filter) => {
    served = rows.map((row, index) => index === 120 ? { ...row, customer_id: "All", pop: "All" } : row)
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [{ customer_id: "All" }, { customer_id: "acme" }] }))
    controller.route("GET", "/v1/pops", () => json([{ pop: "All" }, { pop: "iad1" }]))
    renderApp(<MitigationsContentLive />)
    await screen.findByText("Page 1")
    fireEvent.keyDown(screen.getByRole("combobox", { name: filter }), { key: "Enter" })
    fireEvent.click(await screen.findByRole("option", { name: "All" }))
    await settle()
    expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get(filter === "Customer" ? "customer_id" : "pop")).toBe("All")
    expect(screen.getByRole("link", { name: "203.0.113.121" })).toBeInTheDocument()
  })
})
