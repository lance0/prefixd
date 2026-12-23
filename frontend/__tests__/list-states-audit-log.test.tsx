import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import type { AuditEntry } from "@/lib/api"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { deferred, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, typeAndEnter, windowWidth } from "./support/list-page"
import { choose } from "./support/native-select"

const controller = useFakeController()

const base = { schema_version: 1, target_type: "mitigation", victim_ip: "203.0.113.10" }

const entries: AuditEntry[] = [
  { ...base, audit_id: "a4", timestamp: "2026-10-22T12:00:04Z", actor_type: "operator", actor_id: "alice", action: "withdraw", target_id: "rule-1", details: { reason: "customer asked", operation_id: "op-1", previous_expires_at: "2026-10-22T13:00:00Z", ended_at: "2026-10-22T12:00:04Z" } },
  { ...base, audit_id: "a3", timestamp: "2026-10-22T12:00:03Z", actor_type: "detector", actor_id: "fastnetmon", action: "reject", target_type: "event", target_id: "event-9", details: { victim_ip: "203.0.113.10", reason: "IP 203.0.113.10 is safelisted", stored: false } },
  { ...base, audit_id: "a2", timestamp: "2026-10-22T12:00:02Z", actor_type: "operator", actor_id: "alice", action: "operator.create", target_type: "operator", target_id: "id-7", details: { username: "bob", role: "viewer" }, victim_ip: null },
  { ...base, audit_id: "a1", timestamp: "2026-10-22T12:00:01Z", actor_type: "system", actor_id: null, action: "brand_new.thing", target_type: null, target_id: null, details: {}, victim_ip: null },
]

const calls = () => controller.calls("GET", "/v1/audit").filter(({ query }) => !query.has("include_actions"))
const asked = () => Object.fromEntries(calls().at(-1)!.query)

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  windowWidth(1440)
  controller.route("GET", "/v1/audit", ({ query }) => json({ entries, count: 4, next_cursor: null, has_more: false, ...(query.has("include_actions") ? { actions: ["create", "reject", "withdraw"] } : null) }))
})

describe("Changes", () => {
  it("shows the readable coded error and never the raw body or extra fields", async () => {
    controller.route("GET", "/v1/audit", () => json({
      code: "storage_unavailable",
      error: "The database could not complete the request; check the current state before retrying.",
      details: { reason: "submitted value 203.0.113.10" },
      echo: "submitted value 203.0.113.10",
    }, 503))
    renderApp(<AuditLogContentLive />)
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("The database could not complete the request")
    expect(alert).toHaveTextContent("before retrying. No recorded change is lost.")
    expect(alert).not.toHaveTextContent("submitted value")
    expect(alert).not.toHaveTextContent('"code"')

    cleanup()

    controller.route("GET", "/v1/audit", () => new Response("submitted value 203.0.113.10", { status: 503 }))
    renderApp(<AuditLogContentLive />)
    const uncoded = await screen.findByRole("alert")
    expect(uncoded).toHaveTextContent("API error 503")
    expect(uncoded).not.toHaveTextContent("submitted value")
  })

  it("lets the server filter, by every filter of the page", async () => {
    renderApp(<AuditLogContentLive />, { url: "/audit-log" })
    await waitFor(() => expect(itemIds()).toHaveLength(4))
    expect(asked()).toEqual({ limit: "100" })
    await choose(screen.getByRole("combobox", { name: "Change" }), "Report refused")
    await waitFor(() => expect(asked()).toEqual({ limit: "100", action: "reject" }))
    await choose(screen.getByRole("combobox", { name: "By" }), "Detectors")
    await waitFor(() => expect(asked()).toEqual({ limit: "100", action: "reject", actor_type: "detector" }))
    typeAndEnter("Search changes", "203.0.113.10")
    await waitFor(() => expect(asked()).toEqual({ limit: "100", action: "reject", actor_type: "detector", q: "203.0.113.10" }))
    await choose(screen.getByRole("combobox", { name: "Time" }), "Last hour")
    await waitFor(() => expect(Object.keys(asked())).toContain("start"))
    expect(window.location.search).toBe("?action=reject&actor_type=detector&q=203.0.113.10&since=1h")
    // The rows are the server's answer, whatever they say.
    expect(itemIds()).toHaveLength(4)
  })

  it("takes the filters of a link, and shows each so that it can be removed", async () => {
    renderApp(<AuditLogContentLive />, { url: "/audit-log?actor_id=alice&operation_id=op-1&victim_ip=203.0.113.10&target_type=mitigation&target_id=rule-1" })
    await waitFor(() => expect(asked()).toEqual({ limit: "100", actor_id: "alice", operation_id: "op-1", victim_ip: "203.0.113.10", target_type: "mitigation", target_id: "rule-1" }))
    const chips = ["By alice", "Address 203.0.113.10", "Operation op-1", "Kind of target mitigation", "Target rule-1"]
    for (const chip of chips) expect(screen.getByRole("button", { name: `Remove the filter ${chip}` })).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Remove the filter By alice" }))
    await waitFor(() => expect(asked()).toEqual({ limit: "100", operation_id: "op-1", victim_ip: "203.0.113.10", target_type: "mitigation", target_id: "rule-1" }))
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await waitFor(() => expect(asked()).toEqual({ limit: "100" }))
  })

  it("asks once for the names of all actions, and offers them in words", async () => {
    renderApp(<AuditLogContentLive />, { url: "/audit-log?action=long_gone" })
    await waitFor(() => expect(within(screen.getByRole("combobox", { name: "Change" })).getAllByRole("option").map(({ textContent }) => textContent)).toEqual(["All changes", "Report refused", "Rule added", "Rule withdrawn", "Long gone"]))
    expect(controller.calls("GET", "/v1/audit").filter(({ query }) => query.has("include_actions"))).toHaveLength(1)
  })

  it("says that the filter has only some of the actions, and reads them again", async () => {
    let isBroken = true
    controller.route("GET", "/v1/audit", ({ query }) => (query.has("include_actions") && isBroken ? json({ error: "no" }, 500) : json({ entries, count: 4, next_cursor: null, has_more: false, ...(query.has("include_actions") ? { actions: ["create", "reject", "withdraw"] } : null) })))
    renderApp(<AuditLogContentLive />, { url: "/audit-log" })
    const note = await screen.findByText("The kinds of change could not be read, so the filter has only those in the list.")
    const options = () => within(screen.getByRole("combobox", { name: "Change" })).getAllByRole<HTMLOptionElement>("option")
    await waitFor(() => expect(options().map(({ textContent }) => textContent)).toContain("Account added"))
    expect(options().at(-1)).toHaveTextContent("The others could not be read")
    expect(options().at(-1)).toBeDisabled()
    isBroken = false
    fireEvent.click(within(note).getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(options().map(({ textContent }) => textContent)).toEqual(["All changes", "Report refused", "Rule added", "Rule withdrawn"]))
    expect(screen.queryByText(/the filter has only those/)).not.toBeInTheDocument()
  })

  function liveList(older: () => Response | Promise<Response>) {
    let first = entries.slice(0, 2)
    controller.route("GET", "/v1/audit", ({ query }) => query.has("cursor")
      ? older()
      : json({ entries: first, count: 2, next_cursor: `a1.${first[1].audit_id}`, has_more: true }))
    const app = renderApp(<AuditLogContentLive />, { url: "/audit-log?since=1h" })

    return async () => {
      first = [{ ...entries[0], audit_id: "a5" }, entries[0]]
      await act(async () => { await app.mutate()((key) => Array.isArray(key) && key[0] === "audit" && key[1] === "list") })
    }
  }

  it("shows new entries automatically before Load more", async () => {
    const refresh = liveList(() => json({ entries: entries.slice(1), next_cursor: null, has_more: false }))
    await waitFor(() => expect(itemIds()).toEqual(["a4", "a3"]))
    await refresh()
    expect(itemIds()).toEqual(["a5", "a4"])
    expect(screen.queryByRole("button", { name: "Show latest changes" })).not.toBeInTheDocument()
  })

  it("keeps the cursor and the reader's place when newer changes arrive after Load more", async () => {
    const refresh = liveList(() => json({ entries: entries.slice(1), count: 3, next_cursor: null, has_more: false }))
    const more = await screen.findByRole("button", { name: "Load more" })
    const initial = asked()
    more.focus()
    fireEvent.click(more)
    await waitFor(() => expect(asked()).toEqual({ ...initial, cursor: "a1.a3" }))
    await waitFor(() => expect(itemIds()).toEqual(["a4", "a3", "a2", "a1"]))
    await waitFor(() => expect(itemButton("a2")).toHaveFocus())
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument()
    await refresh()
    expect(itemIds()).toEqual(["a4", "a3", "a2", "a1"])
    fireEvent.click(screen.getByRole("button", { name: "Show latest changes" }))
    expect(itemIds()).toEqual(["a5", "a4"])
  })

  it("appends to the original page when a refresh lands during Load more", async () => {
    const older = deferred<Response>()
    const refresh = liveList(() => older.promise)
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }))
    await waitFor(() => expect(asked().cursor).toBe("a1.a3"))
    await refresh()
    expect(itemIds()).toEqual(["a4", "a3"])
    older.resolve(json({ entries: entries.slice(2), count: 2, next_cursor: null, has_more: false }))
    await waitFor(() => expect(itemIds()).toEqual(["a4", "a3", "a2", "a1"]))
    fireEvent.click(screen.getByRole("button", { name: "Show latest changes" }))
    expect(itemIds()).toEqual(["a5", "a4"])
  })

  it("keeps the first page live when Load more fails", async () => {
    const refresh = liveList(() => json({ error: "unavailable" }, 503))
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }))
    await screen.findByRole("alert")
    await refresh()
    expect(itemIds()).toEqual(["a5", "a4"])
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(asked().cursor).toBe("a1.a4"))
  })

  it("keeps loaded changes on failure and retries the same cursor", async () => {
    let failed = true
    controller.route("GET", "/v1/audit", ({ query }) => {
      if (!query.has("cursor")) return json({ entries: entries.slice(0, 2), count: 2, next_cursor: "a1.retry", has_more: true })
      return failed ? json({ error: "unavailable" }, 503) : json({ entries: entries.slice(2), count: 2, next_cursor: null, has_more: false })
    })
    renderApp(<AuditLogContentLive />, { url: "/audit-log" })
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("The older changes could not be loaded")
    expect(itemIds()).toEqual(["a4", "a3"])
    failed = false
    fireEvent.click(screen.getByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toEqual(["a4", "a3", "a2", "a1"]))
    expect(calls().slice(-2).map(({ query }) => query.get("cursor"))).toEqual(["a1.retry", "a1.retry"])
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
  })

  it("starts a changed filter at its first page without the old rows", async () => {
    controller.route("GET", "/v1/audit", ({ query }) => {
      const filtered = query.has("q")
      const more = !filtered && !query.has("cursor")
      const rows = filtered ? [entries[3]] : more ? [entries[0]] : [entries[1]]
      return json({ entries: rows, count: 1, next_cursor: more ? "a1.next" : null, has_more: more })
    })
    renderApp(<AuditLogContentLive />, { url: "/audit-log" })
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }))
    await waitFor(() => expect(itemIds()).toEqual(["a4", "a3"]))
    typeAndEnter("Search changes", "a1")
    await waitFor(() => expect(itemIds()).toEqual(["a1"]))
    expect(asked()).toEqual({ limit: "100", q: "a1" })
  })

  it("identifies leftover route cleanup in the list and details", async () => {
    const cleanup = { ...entries[0], actor_type: "system", actor_id: "reconciler", details: {
      operation_id: null, prefix: "203.0.113.10/32", next_hop: "192.0.2.66", owner: "prefixd.pop.example",
    } }
    controller.route("GET", "/v1/audit", () => json({ entries: [cleanup], count: 1, next_cursor: null, has_more: false }))
    renderApp(<AuditLogContentLive />, { url: "/audit-log" })
    await waitFor(() => expect(itemButton("a4")).toHaveAccessibleName(/^Leftover route removed/))
    fireEvent.click(itemButton("a4"))
    const panel = screen.getByRole("complementary", { name: "Details" })
    expect(panel).toHaveTextContent("No one requested a withdrawal.")
    expect(panel).not.toHaveTextContent("Rule withdrawn")
  })

  it("asks every 15 seconds", async () => {
    vi.useFakeTimers()

    try {
      renderApp(<AuditLogContentLive />, { url: "/audit-log" })
      await act(() => vi.advanceTimersByTimeAsync(0))
      const before = calls().length
      await act(() => vi.advanceTimersByTimeAsync(30_000))
      expect(calls()).toHaveLength(before + 2)
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it("has every recorded fact in the details, with links to what they are about", async () => {
    renderApp(<AuditLogContentLive />, { url: "/audit-log" })
    await waitFor(() => itemButton("a4"))
    const details = () => within(screen.getByRole("complementary", { name: "Details" }))
    fireEvent.click(itemButton("a4"))
    expect(details().getByRole("heading", { name: "Rule withdrawn" })).toBeInTheDocument()
    expect(details().getByText("customer asked")).toBeInTheDocument()
    expect(details().getByRole("link", { name: "rule-1" })).toHaveAttribute("href", "/mitigations/rule-1")
    expect(details().getByRole("link", { name: "All changes by alice" })).toHaveAttribute("href", "/audit-log?actor_id=alice")
    expect(details().getByRole("link", { name: "All changes of this operation" })).toHaveAttribute("href", "/audit-log?operation_id=op-1")
    expect(details().getByRole("link", { name: "History of this address" })).toHaveAttribute("href", "/ip-history?ip=203.0.113.10")
    expect(details().getByText(/"previous_expires_at": "2026-10-22T13:00:00Z"/)).toBeInTheDocument()

    // A report that was refused before it was stored has no page.
    fireEvent.click(itemButton("a3"))
    expect(details().getByText("event-9")).toBeInTheDocument()
    expect(details().queryByRole("link", { name: "event-9" })).not.toBeInTheDocument()

    fireEvent.click(itemButton("a2"))
    expect(details().getByRole("heading", { name: "Account added" }).parentElement).toHaveTextContent("bob")
    fireEvent.click(itemButton("a1"))
    expect(details().getByRole("heading", { name: "Brand new thing" })).toBeInTheDocument()
  })

  it("exports everything that matches, not only the loaded rows", async () => {
    controller.route("GET", "/v1/audit", ({ query }) => {
      const at = Number(query.get("cursor") ?? 0)

      return json({ entries: entries.slice(at, at + 2), count: 2, next_cursor: at === 0 ? "2" : null, has_more: at === 0 })
    })
    const createObjectURL = vi.fn<(blob: Blob) => string>(() => "blob:test")
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }))
    renderApp(<AuditLogContentLive />, { url: "/audit-log?actor_type=operator" })
    await waitFor(() => expect(itemIds()).toHaveLength(2))
    fireEvent.click(screen.getByRole("button", { name: "Export CSV" }))
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled())
    expect(asked()).toEqual({ limit: "1000", cursor: "2", actor_type: "operator" })
  })
})
