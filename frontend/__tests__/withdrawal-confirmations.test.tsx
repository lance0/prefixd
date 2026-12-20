import { Suspense } from "react"
import { act, fireEvent, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import type { BulkWithdrawResponse, Mitigation } from "@/lib/api"
import { deferred, json, operatorResponse, renderApp, settle, signIn, timeoutWithTestClock, useFakeController, type ApiHandler } from "./support/fake-controller"

const controller = useFakeController()

/** Flush UI timers without letting slow wall-clock execution trigger a 5 s SWR poll. */
async function waitFor<T>(read: () => T): Promise<T> {
  // Advance 20 ms per wait, never once per assertion retry: a missing
  // mutation refresh must not become a successful background poll.
  await act(() => vi.advanceTimersByTimeAsync(20))

  return vi.waitFor(async () => {
    await act(() => vi.advanceTimersByTimeAsync(0))

    return read()
  }, { interval: 0 })
}

const createdAt = new Date(Date.now() - 60_000).toISOString()

const targets: Mitigation[] = [10, 11].map((suffix) => ({
  mitigation_id: `00000000-0000-4000-8000-0000000000${suffix}`,
  scope_hash: `scope-${suffix}`,
  status: "active",
  customer_id: null,
  service_id: null,
  pop: "test-pop",
  victim_ip: `203.0.113.${suffix}`,
  vector: "udp_flood",
  action_type: "discard",
  rate_bps: null,
  dst_prefix: `203.0.113.${suffix}/32`,
  protocol: 17,
  dst_ports: [53],
  created_at: createdAt,
  updated_at: createdAt,
  expires_at: new Date(Date.now() + 600_000).toISOString(),
  withdrawn_at: null,
  triggering_event_id: "event-1",
  last_event_id: "event-1",
  reason: "test mitigation",
  acknowledged_at: null,
  acknowledged_by: null,
}))

const sourceOnly: Mitigation = {
  ...targets[0],
  victim_ip: "any",
  dst_prefix: "",
  src_prefix: "198.51.100.0/24",
  vpn_scope: {
    name: "TRANSIT",
    identity: { family: "ipv4", rd: "64500:40" },
    route_targets: ["64500:777"],
  },
}

const detailPath = `/v1/mitigations/${targets[0].mitigation_id}`

function makeTarget(id: string, victim: string, overrides: Partial<Mitigation> = {}): Mitigation {
  return {
    ...targets[0],
    mitigation_id: id,
    scope_hash: `scope-${id}`,
    victim_ip: victim,
    dst_prefix: `${victim}/32`,
    expires_at: new Date(Date.now() + 630_000).toISOString(),
    ...overrides,
  }
}

function rowFor(list: HTMLElement, id: string): HTMLElement {
  const row = list.querySelector(`[data-mitigation-id="${id}"]`)

  if (!(row instanceof HTMLElement)) throw new Error(`missing row for ${id}`)

  return row
}

/** Serves the mitigations an operator sees: the list and the first target's detail. */
function serveMitigations(list: Mitigation[], detail: Mitigation) {
  controller.route("GET", "/v1/mitigations", () => json({ mitigations: list, count: list.length, next_cursor: null, has_more: false }))
  controller.route("GET", detailPath, () => json(detail))
}

/** Serves the withdrawn state once `refresh` lets the next read answer. */
function serveWithdrawnAfter(refresh: Promise<void>) {
  controller.route("GET", "/v1/mitigations", () => refresh.then(() => json({ mitigations: [], count: 0, next_cursor: null, has_more: false })))
  controller.route("GET", detailPath, () => refresh.then(() => json({ ...targets[0], status: "withdrawn" })))
}

/** Answers single withdrawals in order: each handler serves one request; the last repeats. */
function withdrawals(...handlers: ApiHandler[]) {
  controller.route("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`, (request) => (handlers.length > 1 ? handlers.shift()! : handlers[0])(request))
}

function bulkWithdrawals(...handlers: ApiHandler[]) {
  controller.route("POST", "/v1/mitigations/withdraw", (request) => (handlers.length > 1 ? handlers.shift()! : handlers[0])(request))
}

const completed = () => new Response("", { status: 200 })

function bodies(method: string, path: string) {
  return controller.calls(method, path).map((request) => JSON.parse(request.body ?? ""))
}

const readPath = (view: "list" | "detail") => view === "list" ? "/v1/mitigations" : detailPath

/** Reads of the view's mitigation data since it first loaded. */
function refreshes(view: "list" | "detail") {
  return controller.calls("GET", readPath(view)).length - 1
}

async function renderView(view: "list" | "detail") {
  const params = Promise.resolve({ id: targets[0].mitigation_id })

  const content = view === "list" ? <MitigationsContentLive /> : (
    <Suspense fallback={<p>Loading...</p>}>
      <MitigationDetailPage params={params} />
    </Suspense>
  )

  await act(async () => {
    renderApp(content, { url: view === "list" ? "/mitigations" : `/mitigations/${targets[0].mitigation_id}` })
  })
  await waitFor(() => expect(controller.calls("GET", readPath(view))).toHaveLength(1))
  await settle()
}

async function openSingle(view: "list" | "detail") {
  const trigger = view === "list"
    ? (await waitFor(() => screen.getAllByRole("button", { name: "Withdraw mitigation" })))[0]
    : await waitFor(() => screen.getByRole("button", { name: "Withdraw" }))

  act(() => trigger.focus())
  fireEvent.click(trigger)
  const dialog = await waitFor(() => screen.getByRole("alertdialog", { name: "Withdraw mitigation" }))

  return { trigger, dialog }
}

async function openBulk(count = 2) {
  fireEvent.click(screen.getByRole("checkbox", { name: "Select all active mitigations on this page" }))
  const trigger = screen.getByRole("button", { name: `Withdraw selected (${count})` })
  act(() => trigger.focus())
  fireEvent.click(trigger)
  const dialog = await waitFor(() => screen.getByRole("alertdialog", { name: "Withdraw selected mitigations" }))

  return { trigger, dialog }
}

function bulkSuccess(ids: string[]): BulkWithdrawResponse {
  return {
    withdrawn: ids.length,
    failed: 0,
    results: ids.map((mitigation_id) => ({ mitigation_id, status: "withdrawn" })),
  }
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({
    media,
    matches: true,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  })))
  vi.stubGlobal("ResizeObserver", class {
    observe = vi.fn()
    unobserve = vi.fn()
    disconnect = vi.fn()
  })
  signIn(controller, "credentials", operatorResponse("operator"))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: createdAt }))
  serveMitigations(targets, targets[0])
})

afterEach(async () => {
  // Radix defers focus-scope cleanup until after the tree unmounts.
  await act(() => vi.advanceTimersByTimeAsync(0))
  vi.clearAllTimers()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

// Full-page integration budget on throttled runners; see CONTRIBUTING.md.
describe.each(["list", "detail"] as const)("%s single withdrawal confirmation", { timeout: 10_000 }, (view) => {
  it("stays open while pending, blocks duplicates and dismissal, then closes on local completion", async () => {
    const pending = deferred<void>()
    withdrawals(() => pending.promise.then(() => completed()))
    await renderView(view)
    const { dialog } = await openSingle(view)
    expect(dialog).toHaveTextContent("Router convergence and traffic filtering are not verified here")
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "attack resolved" } })
    const submit = within(dialog).getByRole("button", { name: "Withdraw" })
    fireEvent.click(submit)
    fireEvent.click(submit)
    await waitFor(() => expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1))
    expect(dialog).toBeVisible()
    expect(submit).toBeDisabled()
    expect(reason).toBeDisabled()
    const cancel = within(dialog).getByRole("button", { name: "Cancel" })
    expect(cancel).toBeDisabled()
    expect(within(dialog).getByRole("status")).toHaveTextContent("Waiting for local withdrawal completion")
    fireEvent.click(cancel)
    fireEvent.keyDown(dialog, { key: "Escape" })
    expect(dialog).toBeVisible()
    await act(async () => pending.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    const stableTarget = view === "list"
      ? screen.getByPlaceholderText("Search IP, vector or ID…")
      : screen.getByRole("link", { name: targets[0].victim_ip })

    await waitFor(() => expect(stableTarget).toHaveFocus())
    await waitFor(() => expect(refreshes(view)).toBe(1))
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1)
  })

  it("times out a pending withdrawal as unknown, re-enables the dialog and closes on retry", async () => {
    const timeout = timeoutWithTestClock()

    try {
      const pending = deferred<void>()
      withdrawals(() => pending.promise.then(() => completed()), completed)
      await renderView(view)
      const { dialog } = await openSingle(view)
      const reason = within(dialog).getByLabelText("Withdrawal reason")
      fireEvent.change(reason, { target: { value: "attack resolved" } })
      fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }))
      await act(async () => {})
      expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1)
      expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(60_000 - 1))
      expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
      expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(1))
      const alert = await waitFor(() => within(dialog).getByRole("alert"))
      expect(alert).toHaveTextContent("No response arrived from the controller. The outcome is unknown for 1 target in this attempt.")
      expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
      expect(reason).toBeEnabled()
      expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeEnabled()
      const submit = within(dialog).getByRole("button", { name: "Withdraw" })
      expect(submit).toBeEnabled()
      fireEvent.click(submit)
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(2)
    } finally {
      timeout.mockRestore()
    }
  })

  it("reports an unreadable 200 response as an unknown outcome and keeps the dialog open", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView(view)
    const { dialog } = await openSingle(view)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }))
    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("No response arrived from the controller. The outcome is unknown for 1 target in this attempt.")
    expect(alert).not.toHaveTextContent(/unexpected|json|failed|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeEnabled()
    expect(reason).toBeEnabled()
  })

  it("announces rejection and preserves the reason for a retry", async () => {
    const pending = deferred<void>()
    withdrawals(() => pending.promise.then(() => completed()), completed)
    await renderView(view)
    const { dialog } = await openSingle(view)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "false positive" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }))
    await act(async () => pending.reject(new Error("API error 400: Speaker reply lost")))
    expect(dialog).toBeVisible()
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Speaker reply lost")
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Cleanup may still be pending")
    expect(reason).toHaveValue("false positive")
    expect(reason).toBeEnabled()
    expect(refreshes(view)).toBe(0)
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toEqual([
      { reason: "false positive" },
      { reason: "false positive" },
    ])
  })

  it.each(["Cancel", "Escape"])("allows explicit %s before submission and restores focus", async (action) => {
    await renderView(view)
    const { trigger, dialog } = await openSingle(view)
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus())
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "cancelled reason" } })

    if (action === "Cancel") fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))
    else fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(trigger).toHaveFocus())
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toEqual([])
    const reopened = await openSingle(view)
    expect(within(reopened.dialog).getByLabelText("Withdrawal reason")).toHaveValue("")
  })

  it("restores focus to a stable control when completion removes the opener", async () => {
    const pending = deferred<void>()
    withdrawals(() => pending.promise.then(() => completed()))
    await renderView(view)
    const { trigger, dialog } = await openSingle(view)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack ended" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }))
    serveWithdrawnAfter(Promise.resolve())
    await act(async () => pending.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(trigger).not.toBeInTheDocument()

    const fallback = view === "list"
      ? screen.getByPlaceholderText("Search IP, vector or ID…")
      : screen.getByRole("link", { name: targets[0].victim_ip })

    await waitFor(() => expect(fallback).toHaveFocus())
  })

  it("keeps focus stable when refreshed data removes the opener after closure", async () => {
    const pending = deferred<void>()
    const refresh = deferred<void>()
    withdrawals(() => pending.promise.then(() => completed()))
    await renderView(view)
    serveWithdrawnAfter(refresh.promise)
    const { trigger, dialog } = await openSingle(view)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack ended" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw" }))
    await act(async () => pending.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(trigger).toBeInTheDocument()
    await waitFor(() => expect(refreshes(view)).toBe(1))

    const stableTarget = view === "list"
      ? screen.getByPlaceholderText("Search IP, vector or ID…")
      : screen.getByRole("link", { name: targets[0].victim_ip })

    await waitFor(() => expect([trigger, stableTarget]).toContain(document.activeElement))
    await act(async () => refresh.resolve())
    await waitFor(() => expect(trigger).not.toBeInTheDocument())
    await waitFor(() => expect(stableTarget).toHaveFocus())
  })
})

describe.each(["list", "detail"] as const)("source-only %s confirmation", { timeout: 10_000 }, (view) => {
  it("names the VPN scope and source, and hides the destination-only report action", async () => {
    serveMitigations([sourceOnly], sourceOnly)
    await renderView(view)
    const { dialog } = await openSingle(view)

    expect(within(dialog).getByText("TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")).toBeVisible()
    expect(within(dialog).getByText("198.51.100.0/24")).toBeVisible()
    expect(dialog).toHaveTextContent("(discard).")

    if (view === "detail") {
      expect(screen.queryByRole("button", { name: "Report" })).not.toBeInTheDocument()
    }
  })
})

describe("bulk withdrawal confirmation", { timeout: 10_000 }, () => {
  it("labels the bulk withdrawal trigger with the selected count", async () => {
    await renderView("list")
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole("checkbox", { name: "Select mitigation 203.0.113.10" }))
    expect(screen.getByRole("button", { name: "Withdraw selected (1)" })).toBeVisible()

    fireEvent.click(screen.getByRole("checkbox", { name: "Select mitigation 203.0.113.11" }))
    expect(screen.getByRole("button", { name: "Withdraw selected (2)" })).toBeVisible()
  })

  it("lists each target with scope, action and expiry, keeps the list keyboard-scrollable, and restores focus", async () => {
    const plain = makeTarget("dialog-plain", "203.0.113.20", {
      action_type: "discard",
      expires_at: new Date(Date.now() + 630_000).toISOString(),
    })

    const scoped = makeTarget("dialog-scoped", "203.0.113.30", {
      action_type: "mark",
      dscp: 26,
      expires_at: new Date(Date.now() + 1_830_000).toISOString(),
      vpn_scope: sourceOnly.vpn_scope,
    })

    serveMitigations([plain, scoped], plain)
    await renderView("list")
    const { trigger, dialog } = await openBulk(2)
    expect(dialog.contains(document.activeElement)).toBe(true)
    expect(dialog).toHaveTextContent("Request withdrawal of 2 FlowSpec rules")
    expect(dialog).toHaveTextContent("Router convergence and traffic filtering are not verified here")

    const list = within(dialog).getByRole("list", { name: "Selected mitigations" })
    expect(list).toHaveAttribute("tabindex", "0")
    expect(list.className).toContain("overflow-y-auto")
    expect(list).toHaveTextContent("203.0.113.20/32")
    expect(list).toHaveTextContent("Scope: Global")
    expect(list).toHaveTextContent("discard")
    expect(list).toHaveTextContent("Expires 10m")
    expect(list).toHaveTextContent("203.0.113.30/32")
    expect(list).toHaveTextContent("Scope: TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")
    expect(list).toHaveTextContent("mark DSCP 26")
    expect(list).toHaveTextContent("Expires 30m")
    expect(within(dialog).getByRole("button", { name: "Withdraw 2" })).toBeVisible()

    act(() => list.focus())
    expect(list).toHaveFocus()
    fireEvent.keyDown(list, { key: "PageDown" })
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(trigger).toHaveFocus())
  })

  it("keeps the count visible and the confirm button reachable with a long target list", async () => {
    const many = Array.from({ length: 12 }, (_, index) =>
      makeTarget(`long-${index}`, `203.0.113.${30 + index}`)
    )

    serveMitigations(many, many[0])
    await renderView("list")
    const { dialog } = await openBulk(12)

    expect(dialog).toHaveTextContent("Request withdrawal of 12 FlowSpec rules")
    const list = within(dialog).getByRole("list", { name: "Selected mitigations" })
    expect(list).toHaveAttribute("tabindex", "0")
    expect(list.className).toContain("overflow-y-auto")
    expect(within(dialog).getByRole("button", { name: "Withdraw 12" })).toBeVisible()
    expect(dialog.className).toContain("overflow-hidden")
  })

  it("keeps the opened snapshot and marks changed or ended rows after a refresh", async () => {
    const first = makeTarget("snapshot-first", "203.0.113.40", {
      action_type: "discard",
      expires_at: new Date(Date.now() + 630_000).toISOString(),
    })

    const second = makeTarget("snapshot-second", "203.0.113.41", {
      action_type: "discard",
      expires_at: new Date(Date.now() + 630_000).toISOString(),
    })

    let live: Mitigation[] = [first, second]
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: live, count: live.length, next_cursor: null, has_more: false }))
    controller.route("GET", detailPath, () => json(first))
    await renderView("list")
    const { dialog } = await openBulk(2)
    const list = within(dialog).getByRole("list", { name: "Selected mitigations" })
    expect(list).not.toHaveTextContent(/Changed while this dialog was open|Ended while this dialog was open/)
    expect(list).not.toHaveTextContent("Ended or no longer listed while this dialog was open")

    live = [
      {
        ...first,
        action_type: "mark",
        dscp: 26,
        vpn_scope: sourceOnly.vpn_scope,
        expires_at: new Date(Date.now() + 1_230_000).toISOString(),
      },
      { ...second, status: "expired" },
    ]
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => {
      expect(list).toHaveTextContent("Changed while this dialog was open")
      expect(list).toHaveTextContent("Ended while this dialog was open: status is now expired")
    })

    const firstRow = list.querySelector(`[data-mitigation-id="${first.mitigation_id}"]`)

    if (!(firstRow instanceof HTMLElement)) throw new Error("changed target row is missing")

    expect(firstRow).toHaveTextContent("203.0.113.40/32")
    expect(firstRow).toHaveTextContent("Scope: Global")
    expect(firstRow).toHaveTextContent("discard")
    expect(firstRow).toHaveTextContent("Expires 10m")
    expect(firstRow).toHaveTextContent("action is now mark DSCP 26")
    expect(firstRow).toHaveTextContent("scope is now TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")
    expect(firstRow).toHaveTextContent("expiry is now")

    const secondRow = list.querySelector(`[data-mitigation-id="${second.mitigation_id}"]`)

    if (!(secondRow instanceof HTMLElement)) throw new Error("ended target row is missing")

    expect(secondRow).toHaveTextContent("203.0.113.41/32")
    expect(secondRow).toHaveTextContent("discard")
    expect(secondRow).toHaveTextContent("Ended while this dialog was open: status is now expired")
  })

  it("shows exact police rates when a refresh changes the rate but not its rounded label", async () => {
    const original = makeTarget("policed", "203.0.113.42", { action_type: "police", rate_bps: 1_000_000 })
    serveMitigations([original], original)
    await renderView("list")
    const { dialog } = await openBulk(1)
    const row = rowFor(within(dialog).getByRole("list", { name: "Selected mitigations" }), original.mitigation_id)
    expect(row).toHaveTextContent("1 Mbps")
    expect(within(row).queryByRole("status")).not.toBeInTheDocument()

    serveMitigations([{ ...original, rate_bps: 1_040_000 }], original)
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(within(row).getByRole("status")).toHaveTextContent("rate changed from 1,000,000 bps to 1,040,000 bps"))
  })

  it("shows no bulk withdrawal controls to a read-only user", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    await renderView("list")

    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Withdraw mitigation" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Mitigate now" })).not.toBeInTheDocument()
  })

  it.each([502, 504])("treats HTTP %i as an outcome unknown and does not label it failed or withdrawn", async (status) => {
    bulkWithdrawals(() => new Response("gateway error", { status }))
    await renderView("list")
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))

    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent(/outcome is unknown/i)
    expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Outcome unknown")
    expect(results).not.toHaveTextContent(/Failed:|Completed locally|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeVisible()
  })

  it("keeps the results live region mounted before results arrive", async () => {
    bulkWithdrawals(() => json({
      withdrawn: 1,
      failed: 1,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "withdrawn" },
        { mitigation_id: targets[1].mitigation_id, status: "error", error: "speaker withdrawal failed" },
      ],
    }))
    await renderView("list")
    const { dialog } = await openBulk()
    const liveRegion = dialog.querySelector('[aria-live="polite"]')

    expect(liveRegion).not.toBeNull()

    if (!(liveRegion instanceof HTMLElement)) throw new Error("results live region is missing")

    expect(liveRegion).not.toHaveTextContent("Withdrawal results")
    expect(within(dialog).queryByRole("list", { name: "Withdrawal results" })).not.toBeInTheDocument()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(within(dialog).getByRole("list", { name: "Withdrawal results" })).toBeInTheDocument())
    expect(liveRegion).toHaveTextContent("Withdrawal results")
    expect(liveRegion).toHaveTextContent("Failed: speaker withdrawal failed")
  })

  it("does not mark a withdrawn row ended after a refresh while noting a changed failed row", async () => {
    const first = makeTarget("partial-first", "203.0.113.50", {
      action_type: "discard",
      expires_at: new Date(Date.now() + 630_000).toISOString(),
    })

    const second = makeTarget("partial-second", "203.0.113.51", {
      action_type: "discard",
      expires_at: new Date(Date.now() + 630_000).toISOString(),
    })

    let live: Mitigation[] = [first, second]
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: live, count: live.length, next_cursor: null, has_more: false }))
    controller.route("GET", detailPath, () => json(first))
    bulkWithdrawals(() => json({
      withdrawn: 1,
      failed: 1,
      results: [
        { mitigation_id: first.mitigation_id, status: "withdrawn" },
        { mitigation_id: second.mitigation_id, status: "error", error: "speaker withdrawal failed" },
      ],
    }))
    await renderView("list")
    const { dialog } = await openBulk(2)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Retry failed (1)" })).toBeVisible())
    const list = within(dialog).getByRole("list", { name: "Selected mitigations" })

    live = [{
      ...second,
      action_type: "mark",
      dscp: 26,
      expires_at: new Date(Date.now() + 1_230_000).toISOString(),
    }]
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(rowFor(list, second.mitigation_id)).toHaveTextContent("Changed while this dialog was open"))

    const withdrawnRow = rowFor(list, first.mitigation_id)
    expect(withdrawnRow).toHaveTextContent("203.0.113.50/32")
    expect(withdrawnRow).toHaveTextContent("discard")
    expect(withdrawnRow).not.toHaveTextContent(/Ended or no longer listed|Ended while this dialog was open|Changed while this dialog was open/)
    expect(rowFor(list, second.mitigation_id)).toHaveTextContent("action is now mark DSCP 26")
  })

  it("times out a pending bulk withdrawal as unknown and retries only the unknown targets", async () => {
    const timeout = timeoutWithTestClock()

    try {
      const pending = deferred<Response>()
      bulkWithdrawals(() => pending.promise, () => json(bulkSuccess(targets.map((target) => target.mitigation_id))))
      await renderView("list")
      const { dialog } = await openBulk()
      fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
      fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
      await act(async () => {})
      expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(1)
      expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(66_000 - 1))
      expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
      expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(1))
      const alert = await waitFor(() => within(dialog).getByRole("alert"))
      expect(alert).toHaveTextContent("No response arrived from the controller. The outcome is unknown for 2 targets in this attempt.")
      expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
      const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
      expect(results).toHaveTextContent("Outcome unknown")
      expect(results).not.toHaveTextContent(/Failed:|Completed locally|withdrawn/i)
      expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeEnabled()
      fireEvent.click(within(dialog).getByRole("button", { name: "Retry unknown (2)" }))
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(2)
    } finally {
      timeout.mockRestore()
    }
  })

  it.each([["empty", ""], ["empty object", "{}"]])("reports an incomplete %s bulk response as unknown for every target", async (_label, body) => {
    bulkWithdrawals(() => new Response(body, { status: 200 }))
    await renderView("list")
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))

    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent(/outcome is unknown/i)
    expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Outcome unknown")
    expect(results).not.toHaveTextContent(/Failed:|Completed locally|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeVisible()
  })

  it("reports an unknown outcome when the controller gives no response and does not label it failed or withdrawn", async () => {
    bulkWithdrawals(() => Promise.reject(new Error("connection reset")))
    await renderView("list")
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))

    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent(/outcome is unknown/i)
    expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Outcome unknown")
    expect(results).not.toHaveTextContent(/Failed:|Completed locally|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeVisible()
  })

  it("settles an unknown batch without crediting an already inactive target", async () => {
    bulkWithdrawals(
      () => new Response("timeout", { status: 504 }),
      () => json({
        withdrawn: 1, failed: 1,
        results: [
          { mitigation_id: targets[0].mitigation_id, status: "error", error: "not active" },
          { mitigation_id: targets[1].mitigation_id, status: "withdrawn" },
        ],
      }),
    )
    await renderView("list")
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    fireEvent.click(await waitFor(() => within(dialog).getByRole("button", { name: "Retry unknown (2)" })))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(screen.getByRole("status", { name: "Bulk withdrawal summary" })).toHaveTextContent("1 completed locally, 1 no longer active.")
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()
  })

  it("excludes inactive targets from the failed retry and the selection", async () => {
    bulkWithdrawals(() => json({
      withdrawn: 0, failed: 2,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "error", error: "not active" },
        { mitigation_id: targets[1].mitigation_id, status: "error", error: "withdrawal failed" },
      ],
    }), () => json(bulkSuccess([targets[1].mitigation_id])))
    await renderView("list")
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    const results = await waitFor(() => within(dialog).getByRole("list", { name: "Withdrawal results" }))
    expect(within(results).getAllByRole("listitem")[0]).toHaveTextContent("No longer active")
    expect(within(dialog).getByRole("alert")).toHaveTextContent("0 completed locally, 1 failed")
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry failed (1)" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")[1].mitigation_ids).toEqual([targets[1].mitigation_id])
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()
  })

  it("keeps the page status mounted across completion and clears it on the next batch", async () => {
    bulkWithdrawals(() => json(bulkSuccess(targets.map((target) => target.mitigation_id))))
    await renderView("list")
    const summary = screen.getByRole("status", { name: "Bulk withdrawal summary" })
    expect(summary).toBeEmptyDOMElement()
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(summary).toBeVisible()
    expect(summary).toHaveTextContent(/^2 completed locally\.$/)
    const next = await openBulk()
    expect(summary).toBeEmptyDOMElement()
    expect(within(next.dialog).getByLabelText("Withdrawal reason")).toHaveValue("")
    expect(within(next.dialog).getByLabelText("Withdrawal reason")).not.toHaveAttribute("readonly")
  })

  it("limits a lost retry response to this attempt without discounting earlier completions", async () => {
    const third = makeTarget("00000000-0000-4000-8000-000000000012", "203.0.113.12")
    serveMitigations([...targets, third], targets[0])
    bulkWithdrawals(() => json({
      withdrawn: 1, failed: 1,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "withdrawn" },
        { mitigation_id: targets[1].mitigation_id, status: "error", error: "withdrawal failed" },
      ],
    }), () => Promise.reject(new Error("connection reset")))
    await renderView("list")
    const { dialog } = await openBulk(3)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 3" }))
    fireEvent.click(await waitFor(() => within(dialog).getByRole("button", { name: "Retry failed (1)" })))
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeVisible())
    const alert = within(dialog).getByRole("alert")
    expect(alert).toHaveTextContent("outcome is unknown for 1 target in this attempt")
    expect(alert).not.toHaveTextContent("nothing is confirmed")
    expect(within(dialog).getByRole("list", { name: "Withdrawal results" })).toHaveTextContent("Completed locally")
  })

  it("preserves partial results and reason, retries only failures, and blocks duplicate pending requests", async () => {
    const pending = deferred<BulkWithdrawResponse>()
    bulkWithdrawals(() => pending.promise.then(json), () => json(bulkSuccess([targets[1].mitigation_id])))
    await renderView("list")
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    const submit = within(dialog).getByRole("button", { name: "Withdraw 2" })
    fireEvent.click(submit)
    fireEvent.click(submit)
    await waitFor(() => expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(1))
    expect(dialog).toBeVisible()
    expect(submit).toBeDisabled()
    expect(reason).toBeDisabled()
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeDisabled()
    fireEvent.keyDown(dialog, { key: "Escape" })
    expect(dialog).toBeVisible()
    await act(async () => pending.resolve({
      withdrawn: 1,
      failed: 1,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "withdrawn" },
        { mitigation_id: targets[1].mitigation_id, status: "error", error: "speaker withdrawal failed" },
      ],
    }))
    expect(dialog).toBeVisible()
    expect(reason).toHaveValue("incident resolved")
    expect(reason).toHaveAttribute("readonly")
    fireEvent.change(reason, { target: { value: "different reason" } })
    expect(within(dialog).getByRole("alert")).toHaveTextContent("1 completed locally, 1 failed")
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("Completed locally")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Failed: speaker withdrawal failed")
    expect(results.parentElement).toHaveAttribute("aria-live", "polite")
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry failed (1)" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([
      { mitigation_ids: targets.map((target) => target.mitigation_id), reason: "incident resolved" },
      { mitigation_ids: [targets[1].mitigation_id], reason: "incident resolved" },
    ])
    await waitFor(() => expect(refreshes("list")).toBe(2))
    await waitFor(() => expect(screen.getByPlaceholderText("Search IP, vector or ID…")).toHaveFocus())
  })

  it.each([400, 500])("keeps the selection and allows a reason correction after HTTP %i", async (status) => {
    bulkWithdrawals(() => new Response("Request failed", { status }), () => json(bulkSuccess(targets.map((target) => target.mitigation_id))))
    await renderView("list")
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "retry whole request" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    expect(await waitFor(() => within(dialog).getByRole("alert"))).toHaveTextContent("Request failed")
    expect(reason).toHaveValue("retry whole request")
    expect(reason).not.toHaveAttribute("readonly")
    fireEvent.change(reason, { target: { value: "corrected reason" } })
    expect(refreshes("list")).toBe(0)
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([
      { mitigation_ids: targets.map((target) => target.mitigation_id), reason: "retry whole request" },
      { mitigation_ids: targets.map((target) => target.mitigation_id), reason: "corrected reason" },
    ])
  })

  it.each(["Cancel", "Escape"])("allows explicit %s and returns focus without submitting", async (action) => {
    await renderView("list")
    const { trigger, dialog } = await openBulk()
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus())

    if (action === "Cancel") fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))
    else fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(trigger).toHaveFocus())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([])
  })
})
