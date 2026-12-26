import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { deferred, failure, json, renderApp, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds } from "./support/list-page"
import { correlationTools, sampleGroups, setupCorrelation } from "./support/correlation"

const controller = useFakeController()

setupCorrelation(controller)

const { serveGroups, show } = correlationTools(controller)

describe("GroupsTab", () => {
  it("renders filterable group list", async () => {
    serveGroups(sampleGroups)

    await show(<GroupsTab />, "/v1/signal-groups")

    // Table with data
    expect(screen.getByText("203.0.113.10")).toBeInTheDocument()
    expect(screen.getByText("198.51.100.25")).toBeInTheDocument()
    expect(screen.getByText("88%")).toBeInTheDocument()
    expect(screen.getByText("45%")).toBeInTheDocument()
  })

  it.each([
    [0, "0%", "text-warning"],
    [0.499, "50%", "text-warning"],
    [0.5, "50%", "text-foreground"],
    [0.799, "80%", "text-foreground"],
    [1, "100%", "text-foreground"],
    [null, "Unavailable", "text-muted-foreground"],
    [1.5, "Invalid", "text-muted-foreground"],
  ])("classifies confidence %s before rounding its label", async (confidence, label, color) => {
    serveGroups([{ ...sampleGroups[0], derived_confidence: confidence }])
    await show(<GroupsTab />, "/v1/signal-groups")
    expect(screen.getByText(label)).toHaveClass(color)
  })

  it("lists every attack at first, also one that has its rule, and says when there is none", async () => {
    serveGroups([])

    await show(<GroupsTab />, "/v1/signal-groups")

    expect(screen.getByText("No attack is listed")).toBeInTheDocument()
    expect(controller.calls("GET", "/v1/signal-groups").some(({ query }) => query.get("limit") === "100" && !query.has("status"))).toBe(true)
    expect(screen.getByRole("link", { name: "Show all reports" })).toHaveAttribute("href", "/events")
  })

  it("counts the reports of open attacks that made no rule, also without a group, and says when that is not known", async () => {
    serveGroups([])
    const attack = { state: "open", coverage: "none", rules_refused: 1, rules_live: 0, rules: [], closes_at: "2026-12-01T18:00:00Z" }
    const held = { victim_ip: "203.0.113.9", vector: "udp_flood", pop: "iad1", action: "ban", outcome: "guardrail_rejected", attack }
    controller.route("GET", "/v1/events", () => json({ events: [{ ...held, event_id: "a" }, { ...held, event_id: "b" }], count: 2, next_cursor: null, has_more: false }))
    const { unmount, mutate } = renderApp(<GroupsTab />, { url: "/correlation/groups" })
    expect(await screen.findByRole("link", { name: "2 reports of open attacks have no rule of their own." })).toHaveAttribute("href", "/events?attack=none,unknown")
    expect(controller.calls("GET", "/v1/events")[0].query.get("attack")).toBe("none,unknown,covered")
    controller.route("GET", "/v1/events", () => json({ events: [{ ...held, event_id: "c", attack: { ...attack, state: "unknown", coverage: "unknown" } }], count: 1, next_cursor: null, has_more: false }))
    await act(async () => { await mutate()(["events", "held"]) })
    expect(await screen.findByRole("link", { name: "1 report of an open attack has no known rule of its own." })).toBeInTheDocument()
    unmount()
    controller.route("GET", "/v1/events", () => failure(500))
    renderApp(<GroupsTab />, { url: "/correlation/groups" })
    expect(await screen.findByText(/could not all be read/)).toBeInTheDocument()
  })

  it("still opens a link to those that wait for reports", async () => {
    serveGroups(sampleGroups)
    renderApp(<GroupsTab />, { url: "/correlation/groups?status=open" })
    await waitFor(() => expect(controller.calls("GET", "/v1/signal-groups").some(({ query }) => query.get("limit") === "100" && query.get("status") === "open")).toBe(true))
    expect(screen.getByRole("combobox", { name: "Status" })).toHaveDisplayValue("Waits for reports")
  })

  it("takes the filters of an old link and asks the server with them", async () => {
    serveGroups(sampleGroups)
    renderApp(<GroupsTab />, { url: "/correlation/groups?status=expired&vector=syn_flood" })
    await waitFor(() => expect(controller.calls("GET", "/v1/signal-groups").some(({ query }) => query.get("status") === "expired" && query.get("vector") === "syn_flood")).toBe(true))
    expect(screen.getByRole("combobox", { name: "Status" })).toHaveDisplayValue("No new rule")
  })

  it("renders loading skeletons", async () => {
    serveGroups("pending")

    const { container } = await show(<GroupsTab />, "/v1/signal-groups")

    const skeletons = container.querySelectorAll("[data-slot='skeleton']")
    expect(skeletons.length).toBeGreaterThan(0)
  })

  it("renders error state", async () => {
    serveGroups(failure(500, "fail"))

    await show(<GroupsTab />, "/v1/signal-groups")

    expect(screen.getByRole("alert")).toHaveTextContent("The attacks could not be loaded")
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument()
    expect(screen.queryByText("No attack is listed")).not.toBeInTheDocument()
  })

  it("shows Load More button when has_more is true", async () => {
    serveGroups(sampleGroups, true)

    await show(<GroupsTab />, "/v1/signal-groups")

    expect(screen.getByText("Load more")).toBeInTheDocument()
  })

  it("reads every loaded attack again, since an older one can have ended", async () => {
    let ended = false

    const groups = () => Array.from({ length: 150 }, (_, index) => ({
      ...sampleGroups[0], group_id: `grp-${index}`, created_at: new Date(Date.UTC(2026, 9, 22) - index * 60_000).toISOString(), status: ended && index === 149 ? "resolved" : "open",
    }))

    controller.route("GET", "/v1/signal-groups", ({ query }) => {
      const at = Number(query.get("cursor") ?? 0)
      const page = groups().slice(at, at + Number(query.get("limit") ?? 100))
      const hasMore = at + page.length < 150

      return json({ groups: page, count: page.length, has_more: hasMore, next_cursor: hasMore ? String(at + page.length) : null })
    })
    vi.useFakeTimers()

    try {
      renderApp(<GroupsTab />, { url: "/correlation/groups?status=all" })
      await act(() => vi.advanceTimersByTimeAsync(0))
      fireEvent.click(screen.getByRole("button", { name: "Load more" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(itemButton("grp-149").closest("tr")).toHaveTextContent("No new rule yet")
      ended = true
      await act(() => vi.advanceTimersByTimeAsync(15_000))
      expect(itemIds()).toHaveLength(150)
      expect(itemButton("grp-149").closest("tr")).toHaveTextContent("Rule added")
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("does not keep an attack that new ones push behind the last row, since its state is not read again", async () => {
    let more = 0

    controller.route("GET", "/v1/signal-groups", ({ query }) => {
      const all = Array.from({ length: 250 + more }, (_, index) => ({ ...sampleGroups[0], group_id: `grp-${index - more}`, created_at: new Date(Date.UTC(2026, 9, 22) - (index - more) * 60_000).toISOString() }))
      const at = Number(query.get("cursor") ?? 0)
      const page = all.slice(at, at + Number(query.get("limit") ?? 100))
      const hasMore = at + page.length < all.length

      return json({ groups: page, count: page.length, has_more: hasMore, next_cursor: hasMore ? String(at + page.length) : null })
    })
    const { mutate } = renderApp(<GroupsTab />, { url: "/correlation/groups" })
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toHaveLength(200))
    more = 30
    await act(async () => { await mutate()((key) => Array.isArray(key) && key[1] === "list") })
    expect(itemIds()).toHaveLength(200)
    expect(itemIds().at(-1)).toBe("grp-169")
    expect(screen.getByRole("button", { name: "Load more" })).toBeEnabled()
  })

  it("asks for every attack for an old link with vector=all", async () => {
    serveGroups(sampleGroups)
    renderApp(<GroupsTab />, { url: "/correlation/groups?status=all&vector=all" })
    await waitFor(() => expect(itemIds()).toHaveLength(2))
    expect(controller.calls("GET", "/v1/signal-groups").some(({ query }) => query.has("vector"))).toBe(false)
  })

  it("loads more while the same list is being read again, and the older answer changes nothing", async () => {
    const all = Array.from({ length: 250 }, (_, index) => ({ ...sampleGroups[0], group_id: `grp-${index}`, created_at: new Date(Date.UTC(2026, 9, 22) - index * 60_000).toISOString() }))
    const slow = deferred<Response>()
    const answer = (limit: number) => json({ groups: all.slice(0, limit), count: limit, next_cursor: "older", has_more: true })
    let isSlow = false
    controller.route("GET", "/v1/signal-groups", ({ query }) => (isSlow && query.get("limit") === "100" ? slow.promise : answer(Number(query.get("limit")))))
    vi.useFakeTimers()

    try {
      renderApp(<GroupsTab />, { url: "/correlation/groups" })
      await act(() => vi.advanceTimersByTimeAsync(0))
      isSlow = true
      const reads = () => controller.calls("GET", "/v1/signal-groups").filter(({ query }) => query.get("limit") === "100").length
      const before = reads()
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(reads()).toBe(before + 1)
      fireEvent.click(screen.getByRole("button", { name: "Load more" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(itemIds()).toHaveLength(200)
      slow.resolve(answer(100))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(itemIds()).toHaveLength(200)
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("does not say how many are open when that could not be read", async () => {
    let isBroken = false
    controller.route("GET", "/v1/signal-groups", ({ query }) => (isBroken && query.get("limit") === "1000" ? failure(500) : json({ groups: sampleGroups, count: 2, next_cursor: null, has_more: false })))
    const { mutate } = renderApp(<GroupsTab />, { url: "/correlation/groups" })
    expect(await screen.findByText(/2 wait for more reports\./)).toBeInTheDocument()
    isBroken = true
    await act(async () => { await mutate()(() => true).catch(() => {}) })
    expect(await screen.findByText(/How many wait for more reports is not known\./)).toBeInTheDocument()
    expect(screen.queryByText(/2 wait for more reports/)).not.toBeInTheDocument()
  })
})
