import { Suspense } from "react"
import { act, fireEvent, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { RulesView } from "@/components/dashboard/rules-view"
import { getMitigation, type BulkWithdrawResponse, type Mitigation } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, timeoutWithTestClock, useFakeController, type ApiHandler } from "./support/fake-controller"
import { itemButton, itemIds } from "./support/list-page"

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
  withdrawal_pending: null,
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

const completed = () => json({ ...targets[0], status: "withdrawn", withdrawn_at: new Date().toISOString() })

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

  const content = view === "list" ? <RulesView /> : (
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

const listRow = ({ mitigation_id }: Mitigation) => itemButton(mitigation_id).closest("tr")!
const panel = () => within(screen.getByRole("complementary", { name: "Details" }))

async function openSingle(view: "list" | "detail") {
  if (view === "list" && !screen.queryByRole("complementary", { name: "Details" })) {
    await waitFor(() => expect(itemIds()).toContain(targets[0].mitigation_id))
    fireEvent.click(itemButton(targets[0].mitigation_id))
  }

  const trigger = await waitFor(() => screen.getByRole("button", { name: "Withdraw" }))

  act(() => trigger.focus())
  fireEvent.click(trigger)
  const dialog = await waitFor(() => screen.getByRole("alertdialog", { name: /^Withdraw the rule for / }))

  return { trigger, dialog }
}

async function openBulk(count = 2) {
  fireEvent.click(screen.getByRole("checkbox", { name: "Select all active rules in the list" }))
  const trigger = screen.getByRole("button", { name: `Withdraw selected (${count})` })
  act(() => trigger.focus())
  fireEvent.click(trigger)
  const dialog = await waitFor(() => screen.getByRole("alertdialog", { name: /^Withdraw (the selected rule|\d+ rules)\?$/ }))

  return { trigger, dialog }
}

function bulkSuccess(ids: string[]): BulkWithdrawResponse {
  return {
    withdrawn: ids.length,
    pending: 0,
    failed: 0,
    unknown: 0,
    results: ids.map((mitigation_id) => ({ mitigation_id, status: "withdrawn" })),
  }
}

function bulkFailure(ids: string[], code = "storage_unavailable", error = "withdrawal failed"): BulkWithdrawResponse {
  return {
    withdrawn: 0,
    pending: 0,
    failed: ids.length,
    unknown: 0,
    results: ids.map((mitigation_id) => ({ mitigation_id, status: "not_saved", code, error })),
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
    const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })
    fireEvent.click(submit)
    fireEvent.click(submit)
    await waitFor(() => expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1))
    expect(dialog).toBeVisible()
    // Not `disabled`: the button keeps the focus while the request runs.
    expect(submit).toHaveAttribute("aria-disabled", "true")
    expect(reason).toBeDisabled()
    const cancel = within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })
    expect(cancel).toBeDisabled()
    expect(within(dialog).getByRole("status")).toHaveTextContent("Waiting for local withdrawal completion")
    fireEvent.click(cancel)
    fireEvent.keyDown(dialog, { key: "Escape" })
    expect(dialog).toBeVisible()
    await act(async () => pending.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    const stableTarget = view === "list"
      ? screen.getByRole("button", { name: "Close details" })
      : screen.getByRole("link", { name: targets[0].victim_ip })

    await waitFor(() => expect(stableTarget).toHaveFocus())
    await waitFor(() => expect(refreshes(view)).toBe(1))
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1)
  })

  it("times out a pending withdrawal as unknown, blocks retry until a fresh read decides, then retries", async () => {
    const timeout = timeoutWithTestClock()

    try {
      const pending = deferred<void>()
      withdrawals(() => pending.promise.then(() => completed()), () => completed())
      await renderView(view)
      const freshRead = deferred<void>()
      controller.route("GET", detailPath, () => freshRead.promise.then(() => json(targets[0])))

      const { dialog } = await openSingle(view)
      const reason = within(dialog).getByLabelText("Withdrawal reason")
      fireEvent.change(reason, { target: { value: "attack resolved" } })
      fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
      await act(async () => {})
      expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1)
      expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(60_000 - 1))
      expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
      expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(1))
      const alert = await waitFor(() => within(dialog).getByRole("alert"))
      expect(alert).toHaveTextContent("No response arrived from the controller. The outcome is unknown for 1 target in this attempt.")
      expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
      expect(alert).toHaveTextContent("Checking the current withdrawal state")
      expect(reason).toBeEnabled()
      expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeEnabled()
      const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })
      expect(submit).toBeDisabled()
      fireEvent.click(submit)
      expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1)

      await act(async () => freshRead.resolve())
      await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("The rule is still active and no withdrawal is pending."))
      expect(submit).toBeEnabled()
      fireEvent.click(submit)
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(2)
    } finally {
      timeout.mockRestore()
    }
  })

  it.each([
    ["an unreadable 200 response", () => new Response("{not-json", { status: 200 })],
    ["not_saved with an unknown code", () => json({ code: "future_refusal", error: "request rejected", withdrawal: "not_saved" }, 409)],
    ["not_saved with a mismatched status", () => json({ code: "storage_unavailable", error: "request rejected", withdrawal: "not_saved" }, 409)],
  ] as const)("reports %s as unknown and keeps retry disabled while the state is unread", async (_label, answer) => {
    withdrawals(answer)
    await renderView(view)
    const freshRead = deferred<void>()
    controller.route("GET", detailPath, () => freshRead.promise.then(() => failure(500, "unavailable")))

    const { dialog } = await openSingle(view)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("No response arrived from the controller. The outcome is unknown for 1 target in this attempt.")
    expect(alert).not.toHaveTextContent(/unexpected|json|failed|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()
    expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeEnabled()
    expect(reason).toBeEnabled()

    await act(async () => freshRead.resolve())
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Withdrawal state unknown: the controller could not be read."))
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()
  })

  it("announces a not-saved rejection and preserves the reason for a retry", async () => {
    withdrawals(
      () => json({ error: "Speaker reply lost", code: "validation_failed", withdrawal: "not_saved" }, 400),
      () => completed(),
    )
    await renderView(view)
    const { dialog } = await openSingle(view)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "false positive" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("Speaker reply lost")
    expect(alert).toHaveTextContent("This attempt saved no withdrawal and sent no delete")
    expect(reason).toHaveValue("false positive")
    expect(reason).toBeEnabled()
    expect(refreshes(view)).toBe(0)
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toEqual([
      { reason: "false positive" },
      { reason: "false positive" },
    ])
  })

  it.each(["Cancel", "Escape"])("allows explicit %s before submission and restores focus", async (action) => {
    await renderView(view)
    const { trigger, dialog } = await openSingle(view)
    await waitFor(() => expect(within(dialog).getByLabelText("Withdrawal reason")).toHaveFocus())
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "cancelled reason" } })

    if (action === "Cancel") fireEvent.click(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ }))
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
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    serveWithdrawnAfter(Promise.resolve())
    await act(async () => pending.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(trigger).not.toBeInTheDocument()

    const fallback = view === "list"
      ? screen.getByRole("button", { name: "Close details" })
      : screen.getByRole("link", { name: targets[0].victim_ip })

    await waitFor(() => expect(fallback).toHaveFocus())
  })

  it("removes the completed opener immediately and keeps focus stable across a refresh", async () => {
    const pending = deferred<void>()
    const refresh = deferred<void>()
    withdrawals(() => pending.promise.then(() => completed()))
    await renderView(view)
    serveWithdrawnAfter(refresh.promise)
    const { trigger, dialog } = await openSingle(view)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack ended" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await act(async () => pending.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    const stableTarget = view === "list"
      ? screen.getByRole("button", { name: "Close details" })
      : screen.getByRole("link", { name: targets[0].victim_ip })

    await waitFor(() => expect(trigger).not.toBeInTheDocument())
    await waitFor(() => expect(stableTarget).toHaveFocus())
    await waitFor(() => expect(refreshes(view)).toBe(1))
    await act(async () => refresh.resolve())
    await waitFor(() => expect(stableTarget).toBeInTheDocument())
    expect(trigger).not.toBeInTheDocument()
  })
})

describe("pending and unknown withdrawal outcomes", { timeout: 10_000 }, () => {
  const pendingMeta = {
    requested_at: new Date().toISOString(),
    operation_id: "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
    actor: "alice",
    reason: "alice: false positive",
  }

  const pendingResponse = (id: string, status: "active" | "escalated" = "active") => ({
    mitigation_id: id,
    status,
    withdrawal: "pending",
    ...pendingMeta,
  })

  it.each(["list", "detail"] as const)("closes on 202 and shows the PR 639 pending state without actions on the %s even when refresh fails", async (view) => {
    withdrawals(() => json(pendingResponse(targets[0].mitigation_id), 202))
    await renderView(view)
    controller.route("GET", "/v1/mitigations", () => failure(500, "unavailable"))
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    const { dialog } = await openSingle(view)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    if (view === "list") {
      const row = listRow(targets[0])

      expect(panel().getByText(/Withdrawal pending since/)).toBeInTheDocument()
      expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
      expect(within(row).queryByRole("checkbox")).not.toBeInTheDocument()
      expect(screen.getByRole("region", { name: "Active rules" })).toHaveTextContent("The active rules could not be read again.")

      const other = listRow(targets[1])

      expect(within(other).getByRole("checkbox")).toBeEnabled()
    } else {
      const card = screen.getByRole("region", { name: "Removal" })
      expect(within(card).getByText(pendingMeta.operation_id)).toBeInTheDocument()
      expect(within(card).getByText("alice")).toBeInTheDocument()
      expect(within(card).getByText("alice: false positive")).toBeInTheDocument()
      expect(screen.getAllByText(/Withdrawal pending since/).length).toBeGreaterThan(0)
      expect(screen.queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
    }
  })

  it("marks only the unknown target as withdrawal state unknown when its recheck fails and leaves other rows actionable", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    const { dialog } = await openSingle("list")
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Withdrawal state unknown: the controller could not be read."))
    fireEvent.click(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    const row = listRow(targets[0])

    expect(panel().getByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
    expect(within(row).queryByRole("checkbox")).not.toBeInTheDocument()
    const other = listRow(targets[1])

    expect(within(other).getByRole("checkbox", { name: `Select the rule for ${targets[1].victim_ip}` })).toBeEnabled()
    expect(within(other).queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("does not use a poll started before the POST to decide an unknown withdrawal", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    const { dialog } = await openSingle("list")
    const stale = deferred<void>()
    controller.route("GET", detailPath, () => stale.promise.then(() => json(targets[0])))
    const before = controller.calls("GET", detailPath).length
    const poll = getMitigation(targets[0].mitigation_id)
    await waitFor(() => expect(controller.calls("GET", detailPath)).toHaveLength(before + 1))
    controller.route("GET", detailPath, () => json({ ...targets[0], withdrawal_pending: pendingMeta }))
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))

    try {
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      expect(screen.getByText(/Withdrawal pending since/)).toBeInTheDocument()
    } finally {
      stale.resolve()
      await poll
    }
  })

  it.each(["list", "detail"] as const)("revalidates the %s from a fresh GET while a GET started before the POST is held", async (view) => {
    withdrawals(() => json(pendingResponse(targets[0].mitigation_id), 202))
    await renderView(view)
    const older = deferred<Response>()
    const pendingRow: Mitigation = { ...targets[0], withdrawal_pending: pendingMeta }
    let reads = 0
    controller.route("GET", readPath(view), () => {
      reads++

      if (reads === 1) return older.promise

      return json(view === "list"
        ? { mitigations: [pendingRow, targets[1]], count: 2, next_cursor: null, has_more: false }
        : pendingRow)
    })
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(reads).toBe(1))

    try {
      const { dialog } = await openSingle(view)

      if (view === "list") controller.route("GET", detailPath, () => json(pendingRow))
      fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
      fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      await waitFor(() => expect(reads).toBe(2))
    } finally {
      older.resolve(json(view === "list"
        ? { mitigations: targets, count: 2, next_cursor: null, has_more: false }
        : targets[0]))
      await settle()
    }

    if (view === "list") {
      expect(within(listRow(targets[0])).queryByRole("checkbox")).not.toBeInTheDocument()
      expect(panel().getByText(/Withdrawal pending since/)).toBeInTheDocument()
      expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
    } else {
      expect(screen.getByRole("region", { name: "Removal" })).toBeInTheDocument()
      expect(screen.queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
    }
  })

  it.each(["pending", "expired"] as const)("submits only the remaining active target when another becomes %s", async (state) => {
    bulkWithdrawals(() => json(bulkSuccess([targets[1].mitigation_id])))
    await renderView("list")
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })

    const changed: Mitigation = state === "pending"
      ? { ...targets[0], withdrawal_pending: pendingMeta }
      : { ...targets[0], status: "expired" }

    serveMitigations([changed, targets[1]], changed)
    await act(() => vi.advanceTimersByTimeAsync(5000))
    const submit = within(dialog).getByRole("button", { name: "Withdraw 1" })
    expect(submit).toBeEnabled()
    fireEvent.click(submit)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([
      { mitigation_ids: [targets[1].mitigation_id], reason: "resolved" },
    ])
  })

  it.each(["pending", "expired"] as const)("records the submitted target as not saved when another becomes %s before a whole-request not-saved answer", async (state) => {
    bulkWithdrawals(
      () => json({ error: "request rejected", code: "validation_failed", withdrawal: "not_saved" }, 400),
      () => json(bulkSuccess([targets[1].mitigation_id])),
    )
    await renderView("list")
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "resolved" } })

    const changed: Mitigation = state === "pending"
      ? { ...targets[0], withdrawal_pending: pendingMeta }
      : { ...targets[0], status: "expired" }

    serveMitigations([changed, targets[1]], changed)
    await act(() => vi.advanceTimersByTimeAsync(5000))
    const submit = within(dialog).getByRole("button", { name: "Withdraw 1" })
    expect(submit).toBeEnabled()
    fireEvent.click(submit)

    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent(state === "pending" ? "1 pending, 1 not saved" : "1 no longer active, 1 not saved")
    expect(alert).toHaveTextContent("Retry the rules that were not saved.")
    expect(reason).toHaveAttribute("readonly")
    expect(within(dialog).getByRole("list", { name: "Withdrawal results" })).toHaveTextContent("Not saved: request rejected")
    const retry = within(dialog).getByRole("button", { name: "Retry failed (1)" })
    expect(retry).toBeEnabled()
    fireEvent.click(retry)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([
      { mitigation_ids: [targets[1].mitigation_id], reason: "resolved" },
      { mitigation_ids: [targets[1].mitigation_id], reason: "resolved" },
    ])
    expect(screen.getByRole("status", { name: "Bulk withdrawal summary" })).toHaveTextContent(
      state === "pending" ? "1 completed locally, 1 pending." : "1 completed locally, 1 no longer active.",
    )
  })

  it("resolves an unknown single outcome to pending when the fresh read reports a durable request", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    const freshRead = deferred<void>()
    const pendingRow: Mitigation = { ...targets[0], withdrawal_pending: pendingMeta }
    controller.route("GET", detailPath, () => freshRead.promise.then(() => json(pendingRow)))
    const { dialog } = await openSingle("list")
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Checking the current withdrawal state"))

    await act(async () => freshRead.resolve())
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    expect(within(listRow(targets[0])).queryByRole("checkbox")).not.toBeInTheDocument()
    expect(panel().getByText(/Withdrawal pending since/)).toBeInTheDocument()
    expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
  })

  it("closes a pending bulk withdrawal with a pending count and keeps actions hidden after refresh failure", async () => {
    bulkWithdrawals(() => json({
      withdrawn: 0,
      pending: 2,
      failed: 0,
      unknown: 0,
      results: targets.map((target) => ({
        mitigation_id: target.mitigation_id,
        status: "pending",
        mitigation_status: "active",
        ...pendingMeta,
      })),
    }))
    await renderView("list")
    controller.route("GET", "/v1/mitigations", () => failure(500, "unavailable"))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(screen.getByRole("status", { name: "Bulk withdrawal summary" })).toHaveTextContent("0 completed locally, 2 pending.")

    for (const target of targets) {
      const row = listRow(target)
      fireEvent.click(itemButton(target.mitigation_id))

      expect(panel().getByText(/Withdrawal pending since/)).toBeInTheDocument()
      expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
      expect(within(row).queryByRole("checkbox")).not.toBeInTheDocument()
    }
  })

  it("keeps a not-saved bulk target retryable when a different unknown target's recheck fails", async () => {
    bulkWithdrawals(
      () => json({
        withdrawn: 0,
        pending: 0,
        failed: 1,
        unknown: 1,
        results: [
          { mitigation_id: targets[0].mitigation_id, status: "unknown", error: "commit answer lost", code: "withdrawal_unknown" },
          { mitigation_id: targets[1].mitigation_id, status: "not_saved", code: "storage_unavailable", error: "speaker down" },
        ],
      }),
      () => json(bulkSuccess([targets[1].mitigation_id])),
    )
    await renderView("list")
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("1 not saved. Withdrawal state unknown for 1 target; refresh before retrying.")
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("Outcome unknown — withdrawal state unknown.")
    expect(results).toHaveTextContent("Not saved: speaker down")
    const retry = within(dialog).getByRole("button", { name: "Retry failed (1)" })
    expect(retry).toBeEnabled()
    expect(within(dialog).queryByRole("button", { name: "Retry unknown (1)" })).not.toBeInTheDocument()
    fireEvent.click(retry)
    await waitFor(() => expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(2))
    expect(bodies("POST", "/v1/mitigations/withdraw")[1].mitigation_ids).toEqual([targets[1].mitigation_id])
    expect(within(dialog).getByRole("list", { name: "Withdrawal results" })).toHaveTextContent("Completed locally")
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Withdrawal state unknown for 1 target")
    fireEvent.click(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
  })

  it("does not resend a failed bulk target that becomes pending after the dialog opened", async () => {
    bulkWithdrawals(
      () => json(bulkFailure([targets[0].mitigation_id, targets[1].mitigation_id], "storage_unavailable", "speaker down")),
      () => json(bulkSuccess([targets[1].mitigation_id])),
    )
    await renderView("list")
    const pendingRow: Mitigation = { ...targets[0], withdrawal_pending: pendingMeta }
    controller.route("GET", "/v1/mitigations", () => json({
      mitigations: [pendingRow, targets[1]],
      count: 2,
      next_cursor: null,
      has_more: false,
    }))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    const readsBefore = controller.calls("GET", "/v1/mitigations").length
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    const retry = await waitFor(() => within(dialog).getByRole("button", { name: "Retry failed (2)" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/mitigations").length).toBeGreaterThan(readsBefore))
    await waitFor(() => expect(within(dialog).getByText(/Changed while this dialog was open: a withdrawal is pending/)).toBeInTheDocument())
    fireEvent.click(retry)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")[1].mitigation_ids).toEqual([targets[1].mitigation_id])
    expect(screen.getByRole("status", { name: "Bulk withdrawal summary" })).toHaveTextContent("1 completed locally, 1 pending.")
  })

  it("keeps a completed single withdrawal non-actionable when the refresh fails", async () => {
    withdrawals(() => completed())
    await renderView("list")
    controller.route("GET", "/v1/mitigations", () => failure(500, "unavailable"))
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    const { dialog } = await openSingle("list")
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

    const row = listRow(targets[0])

    expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
    expect(within(row).queryByRole("checkbox")).not.toBeInTheDocument()
    expect(screen.getByRole("region", { name: "Active rules" })).toHaveTextContent("The active rules could not be read again.")
  })

  it.each(["list", "detail"] as const)("blocks an open confirmation after not_saved when a poll shows a pending withdrawal on the %s", async (view) => {
    withdrawals(() => json({ error: "not saved", code: "storage_unavailable", withdrawal: "not_saved" }, 503))
    await renderView(view)
    const pendingRow: Mitigation = { ...targets[0], withdrawal_pending: pendingMeta }

    if (view === "list") {
      controller.route("GET", "/v1/mitigations", () => json({
        mitigations: [pendingRow, targets[1]],
        count: 2,
        next_cursor: null,
        has_more: false,
      }))
    }

    const { dialog } = await openSingle(view)
    controller.route("GET", detailPath, () => json(pendingRow))
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })
    fireEvent.click(submit)
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("not saved"))
    expect(submit).toBeEnabled()

    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("A withdrawal is already pending for this rule."))
    expect(submit).toBeDisabled()
    fireEvent.click(submit)
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toHaveLength(1)
  })
})

describe("withdrawal recovery by ID", { timeout: 10_000 }, () => {
  const recoveryPending = {
    requested_at: new Date().toISOString(),
    operation_id: "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
    actor: "alice",
    reason: "alice: false positive",
  }

  it.each(["list", "detail"] as const)("recovers after a failed read-back on the %s when a later by-ID read decides", async (view) => {
    withdrawals(() => new Response("{not-json", { status: 200 }), () => completed())
    await renderView(view)
    let failRead = true
    controller.route("GET", detailPath, () => failRead ? failure(500, "unavailable") : json(targets[0]))
    const { dialog } = await openSingle(view)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "false positive" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Withdrawal state unknown: the controller could not be read."))
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()

    failRead = false
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("The rule is still active and no withdrawal is pending."))
    expect(reason).toHaveValue("false positive")
    const retry = within(dialog).getByRole("button", { name: "Withdraw rule" })
    expect(retry).toBeEnabled()
    fireEvent.click(retry)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toEqual([
      { reason: "false positive" },
      { reason: "false positive" },
    ])
  })

  it("checks by ID instead of treating a missing list row as completion", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    const freshRead = deferred<void>()
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [targets[1]], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", detailPath, () => freshRead.promise.then(() => json(targets[0])))
    const { dialog } = await openSingle("list")
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Checking the current withdrawal state"))

    await act(() => vi.advanceTimersByTimeAsync(5000))
    expect(itemIds()).toEqual([targets[1].mitigation_id])
    expect(dialog).toBeVisible()
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()

    await act(async () => freshRead.resolve())
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("The rule is still active and no withdrawal is pending."))
    expect(dialog).toBeVisible()
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeEnabled()
  })

  it("keeps the single confirmation actionable when its row leaves the current page", async () => {
    withdrawals(() => completed())
    await renderView("list")
    const { dialog } = await openSingle("list")
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "attack resolved" } })
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [targets[1]], count: 1, next_cursor: null, has_more: false }))
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(itemIds()).toEqual([targets[1].mitigation_id]))

    expect(within(dialog).queryByText("This rule is no longer active.")).not.toBeInTheDocument()
    const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })
    expect(submit).toBeEnabled()
    fireEvent.click(submit)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", `/v1/mitigations/${targets[0].mitigation_id}/withdraw`)).toEqual([{ reason: "attack resolved" }])
  })

  it("does not close an unknown withdrawal on a malformed by-ID result", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    const { dialog } = await openSingle("list")
    controller.route("GET", detailPath, () => json({ mitigation_id: targets[0].mitigation_id }))
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("the controller could not be read"))
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()
  })

  it("keeps the dialog blocked on an explicit unknown by-ID read and closes on a later terminal read", async () => {
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    const unknownRow: Mitigation = { ...targets[0] }
    delete unknownRow.withdrawal_pending
    let fresh: Mitigation = unknownRow
    controller.route("GET", "/v1/mitigations", () => json({
      mitigations: [fresh, targets[1]],
      count: 2,
      next_cursor: null,
      has_more: false,
    }))
    const { dialog } = await openSingle("list")
    controller.route("GET", detailPath, () => json(fresh))
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent(
      "Withdrawal state unknown: the controller did not report whether a withdrawal is pending.",
    ))
    expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()

    fresh = { ...targets[0], status: "expired", withdrawal_pending: null }
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(within(listRow(targets[0])).queryByRole("checkbox")).not.toBeInTheDocument()
    expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
  })

  it("ignores a stale recovery read after the dialog is closed and another target is opened", async () => {
    const firstRead = deferred<Response>()
    withdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    controller.route("GET", "/v1/mitigations", () => firstRead.promise.then(() => json({
      mitigations: [targets[0], targets[1]],
      count: 2,
      next_cursor: null,
      has_more: false,
    })))
    controller.route("GET", detailPath, () => firstRead.promise)
    const first = await openSingle("list")
    fireEvent.change(within(first.dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    fireEvent.click(within(first.dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(first.dialog).getByRole("alert")).toHaveTextContent("Checking the current withdrawal state"))
    fireEvent.click(within(first.dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument())

    fireEvent.click(itemButton(targets[1].mitigation_id))
    const second = await openSingle("list")
    expect(second.dialog).toHaveTextContent(targets[1].victim_ip)
    await act(async () => firstRead.resolve(json({ ...targets[0], status: "withdrawn" })))
    await waitFor(() => expect(screen.getByRole("alertdialog")).toHaveTextContent(targets[1].victim_ip))
    expect(within(second.dialog).getByRole("button", { name: "Withdraw rule" })).toBeDisabled()
  })

  it("rechecks bulk unknown targets by ID, isolates a failed read and resolves on a later read", async () => {
    bulkWithdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => json(targets[1]))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("Withdrawal state unknown for 1 target; refresh before retrying.")
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("Outcome unknown — withdrawal state unknown.")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Outcome unknown — the rule is still active and no withdrawal is pending.")
    const retry = within(dialog).getByRole("button", { name: "Retry unknown (1)" })
    expect(retry).toBeEnabled()

    controller.route("GET", detailPath, () => json(targets[0]))
    await act(() => vi.advanceTimersByTimeAsync(5000))
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeEnabled())
    expect(within(dialog).getByRole("alert")).toHaveTextContent("2 targets are still active with no withdrawal pending")
    const updated = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(within(updated).getAllByRole("listitem")[0]).toHaveTextContent("Outcome unknown — the rule is still active and no withdrawal is pending.")
  })

  it("settles bulk unknown targets to pending and terminal from by-ID reads", async () => {
    bulkWithdrawals(() => new Response("{not-json", { status: 200 }))
    await renderView("list")
    const pendingRow: Mitigation = { ...targets[0], withdrawal_pending: recoveryPending }
    const withdrawnRow: Mitigation = { ...targets[1], status: "withdrawn", withdrawal_pending: null }
    controller.route("GET", detailPath, () => json(pendingRow))
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => json(withdrawnRow))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(screen.getByRole("status", { name: "Bulk withdrawal summary" })).toHaveTextContent("1 completed locally, 1 pending.")
  })
})

describe.each(["list", "detail"] as const)("source-only %s confirmation", { timeout: 10_000 }, (view) => {
  it("names the VPN scope and source, and hides the destination-only report action", async () => {
    serveMitigations([sourceOnly], sourceOnly)
    await renderView(view)
    const { dialog } = await openSingle(view)

    expect(within(dialog).getByText("TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")).toBeVisible()
    expect(dialog).toHaveAccessibleName("Withdraw the rule for traffic from 198.51.100.0/24?")
    expect(dialog).toHaveTextContent(/Drop .* from 198\.51\.100\.0\/24 to any destination in VPN TRANSIT/)

    if (view === "detail") {
      expect(screen.queryByRole("button", { name: "Report" })).not.toBeInTheDocument()
    }
  })
})

describe("bulk withdrawal confirmation", { timeout: 10_000 }, () => {
  it("labels the bulk withdrawal trigger with the selected count", async () => {
    await renderView("list")
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole("checkbox", { name: "Select the rule for 203.0.113.10" }))
    expect(screen.getByRole("button", { name: "Withdraw selected (1)" })).toBeVisible()

    fireEvent.click(screen.getByRole("checkbox", { name: "Select the rule for 203.0.113.11" }))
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
    expect(dialog).toHaveTextContent("Withdraw 2 rules?")
    expect(dialog).toHaveTextContent("Router convergence and traffic filtering are not verified here")

    const list = within(dialog).getByRole("list", { name: "Selected rules" })
    expect(list).toHaveAttribute("tabindex", "0")
    expect(list.className).toContain("overflow-y-auto")
    expect(list).toHaveTextContent("203.0.113.20/32")
    expect(list).toHaveTextContent("Scope: Global")
    expect(list).toHaveTextContent("Drop")
    expect(list).toHaveTextContent("Expires 10m")
    expect(list).toHaveTextContent("203.0.113.30/32")
    expect(list).toHaveTextContent("Scope: TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")
    expect(list).toHaveTextContent("Mark DSCP 26")
    expect(list).toHaveTextContent("Expires 30m")
    expect(within(dialog).getByRole("button", { name: "Withdraw 2" })).toBeVisible()

    act(() => list.focus())
    expect(list).toHaveFocus()
    fireEvent.keyDown(list, { key: "PageDown" })
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(trigger).toHaveFocus())
  })

  it.each([
    ["all", [], "A new report can add a rule for these addresses again. To prevent that, an admin can first protect the addresses or pause automation."],
    ["some", ["203.0.113.10/32"], "A new report can add a rule for some of these addresses again."],
    ["none", ["203.0.113.0/24"], null],
  ])("says that new reports can add rules again for %s of the addresses", async (_, prefixes, sentence) => {
    const owned = targets.map((rule) => ({ ...rule, customer_id: "cust_a" }))
    serveMitigations(owned, owned[0])
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", pop: "test-pop", bgp_sessions: {}, gobgp: { status: "connected" }, automation: { state: "active" } }))
    controller.route("GET", "/v1/safelist", () => json(prefixes.map((prefix) => ({ prefix, reason: null, added_by: "alice", added_at: createdAt, expires_at: null }))))
    await renderView("list")
    const { dialog } = await openBulk(2)
    await waitFor(() => expect(controller.calls("GET", "/v1/safelist")).not.toHaveLength(0))
    await settle()

    if (sentence) expect(dialog).toHaveTextContent(sentence)
    else expect(dialog).not.toHaveTextContent("A new report")
  })

  it("keeps the count visible and the confirm button reachable with a long target list", async () => {
    const many = Array.from({ length: 12 }, (_, index) =>
      makeTarget(`long-${index}`, `203.0.113.${30 + index}`)
    )

    serveMitigations(many, many[0])
    await renderView("list")
    const { dialog } = await openBulk(12)

    expect(dialog).toHaveTextContent("Withdraw 12 rules?")
    const list = within(dialog).getByRole("list", { name: "Selected rules" })
    expect(list).toHaveAttribute("tabindex", "0")
    expect(list.className).toContain("overflow-y-auto")
    expect(within(dialog).getByRole("button", { name: "Withdraw 12" })).toBeVisible()
    expect(dialog.className).toContain("overflow-y-auto")
    expect(dialog.querySelector('[data-slot="alert-dialog-footer"]')?.className).toContain("sticky")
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
    const list = within(dialog).getByRole("list", { name: "Selected rules" })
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
    expect(firstRow).toHaveTextContent("Drop")
    expect(firstRow).toHaveTextContent("Expires 10m")
    expect(firstRow).toHaveTextContent("action is now Mark DSCP 26")
    expect(firstRow).toHaveTextContent("scope is now TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")
    expect(firstRow).toHaveTextContent("expiry is now")

    const secondRow = list.querySelector(`[data-mitigation-id="${second.mitigation_id}"]`)

    if (!(secondRow instanceof HTMLElement)) throw new Error("ended target row is missing")

    expect(secondRow).toHaveTextContent("203.0.113.41/32")
    expect(secondRow).toHaveTextContent("Drop")
    expect(secondRow).toHaveTextContent("Ended while this dialog was open: status is now expired")
  })

  it("shows exact police rates when a refresh changes the rate but not its rounded label", async () => {
    const original = makeTarget("policed", "203.0.113.42", { action_type: "police", rate_bps: 1_000_000 })
    serveMitigations([original], original)
    await renderView("list")
    const { dialog } = await openBulk(1)
    const row = rowFor(within(dialog).getByRole("list", { name: "Selected rules" }), original.mitigation_id)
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
    fireEvent.click(itemButton(targets[0].mitigation_id))
    expect(panel().queryByRole("button", { name: "Withdraw" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Add a custom rule" })).not.toBeInTheDocument()
  })

  it.each([502, 504])("treats HTTP %i as an outcome unknown and does not label it failed or withdrawn", async (status) => {
    const freshRead = deferred<void>()
    bulkWithdrawals(() => new Response("gateway error", { status }))
    await renderView("list")
    controller.route("GET", detailPath, () => freshRead.promise.then(() => json(targets[0])))
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => freshRead.promise.then(() => json(targets[1])))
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
    expect(results).not.toHaveTextContent(/Not saved:|Completed locally|withdrawn/i)
    const retry = within(dialog).getByRole("button", { name: "Retry unknown (2)" })
    expect(retry).toBeDisabled()
    await act(async () => freshRead.resolve())
    await waitFor(() => expect(retry).toBeEnabled())
  })

  it("keeps the results live region mounted before results arrive", async () => {
    bulkWithdrawals(() => json({
      withdrawn: 1,
      pending: 0,
      failed: 1,
      unknown: 0,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "withdrawn" },
        { mitigation_id: targets[1].mitigation_id, status: "not_saved", code: "storage_unavailable", error: "speaker withdrawal failed" },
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
    expect(liveRegion).toHaveTextContent("Not saved: speaker withdrawal failed")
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
      pending: 0,
      failed: 1,
      unknown: 0,
      results: [
        { mitigation_id: first.mitigation_id, status: "withdrawn" },
        { mitigation_id: second.mitigation_id, status: "not_saved", code: "storage_unavailable", error: "speaker withdrawal failed" },
      ],
    }))
    await renderView("list")
    const { dialog } = await openBulk(2)
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Retry failed (1)" })).toBeVisible())
    const list = within(dialog).getByRole("list", { name: "Selected rules" })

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
    expect(withdrawnRow).toHaveTextContent("Drop")
    expect(withdrawnRow).not.toHaveTextContent(/Ended or no longer listed|Ended while this dialog was open|Changed while this dialog was open/)
    expect(rowFor(list, second.mitigation_id)).toHaveTextContent("action is now Mark DSCP 26")
  })

  it("times out a pending bulk withdrawal as unknown, blocks retry until a fresh read decides, and retries only the unknown targets", async () => {
    const timeout = timeoutWithTestClock()

    try {
      const pending = deferred<Response>()
      bulkWithdrawals(() => pending.promise, () => json(bulkSuccess(targets.map((target) => target.mitigation_id))))
      await renderView("list")
      const freshRead = deferred<void>()
      controller.route("GET", detailPath, () => freshRead.promise.then(() => json(targets[0])))
      controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => freshRead.promise.then(() => json(targets[1])))
      const { dialog } = await openBulk()
      fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
      fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
      await act(async () => {})
      expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(1)
      expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(66_000 - 1))
      expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
      expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(1))
      const alert = await waitFor(() => within(dialog).getByRole("alert"))
      expect(alert).toHaveTextContent("No response arrived from the controller. The outcome is unknown for 2 targets in this attempt.")
      expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
      const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
      expect(results).toHaveTextContent("Outcome unknown")
      expect(results).not.toHaveTextContent(/Not saved:|Completed locally|withdrawn/i)
      expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeEnabled()
      const retry = within(dialog).getByRole("button", { name: "Retry unknown (2)" })
      expect(retry).toBeDisabled()
      fireEvent.click(retry)
      expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(1)

      await act(async () => freshRead.resolve())
      await waitFor(() => expect(retry).toBeEnabled())
      fireEvent.click(retry)
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
      expect(bodies("POST", "/v1/mitigations/withdraw")).toHaveLength(2)
    } finally {
      timeout.mockRestore()
    }
  })

  it.each([["empty", ""], ["empty object", "{}"]])("reports an incomplete %s bulk response as unknown and states the state is unknown when the read also fails", async (_label, body) => {
    bulkWithdrawals(() => new Response(body, { status: 200 }))
    await renderView("list")
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => failure(500, "unavailable"))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))

    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("Withdrawal state unknown for 2 targets; refresh before retrying.")
    expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Outcome unknown — withdrawal state unknown.")
    expect(results).not.toHaveTextContent(/Not saved:|Completed locally|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeDisabled()
  })

  it("reports an unknown outcome when the controller gives no response and does not label it failed or withdrawn", async () => {
    bulkWithdrawals(() => Promise.reject(new Error("connection reset")))
    await renderView("list")
    controller.route("GET", detailPath, () => failure(500, "unavailable"))
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => failure(500, "unavailable"))
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "incident resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))

    const alert = await waitFor(() => within(dialog).getByRole("alert"))
    expect(alert).toHaveTextContent("Withdrawal state unknown for 2 targets; refresh before retrying.")
    expect(alert).not.toHaveTextContent(/failed|withdrawn/i)
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Outcome unknown — withdrawal state unknown.")
    expect(results).not.toHaveTextContent(/Not saved:|Completed locally|withdrawn/i)
    expect(within(dialog).getByRole("button", { name: "Retry unknown (2)" })).toBeDisabled()
  })

  it("settles an unknown batch without crediting an already inactive target", async () => {
    bulkWithdrawals(
      () => new Response("timeout", { status: 504 }),
      () => json({
        withdrawn: 1,
        pending: 0,
        failed: 1,
        unknown: 0,
        results: [
          { mitigation_id: targets[0].mitigation_id, status: "not_saved", code: "mitigation_not_active", error: "not active" },
          { mitigation_id: targets[1].mitigation_id, status: "withdrawn" },
        ],
      }),
    )
    await renderView("list")
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => json(targets[1]))
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    const retry = await waitFor(() => within(dialog).getByRole("button", { name: "Retry unknown (2)" }))
    await waitFor(() => expect(retry).toBeEnabled())
    fireEvent.click(retry)
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(screen.getByRole("status", { name: "Bulk withdrawal summary" })).toHaveTextContent("1 completed locally, 1 no longer active.")
    expect(screen.queryByRole("button", { name: /Withdraw selected/ })).not.toBeInTheDocument()
  })

  it("excludes inactive targets from the failed retry and the selection", async () => {
    bulkWithdrawals(() => json({
      withdrawn: 0,
      pending: 0,
      failed: 2,
      unknown: 0,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "not_saved", code: "mitigation_not_active", error: "not active" },
        { mitigation_id: targets[1].mitigation_id, status: "not_saved", code: "storage_unavailable", error: "withdrawal failed" },
      ],
    }), () => json(bulkSuccess([targets[1].mitigation_id])))
    await renderView("list")
    const { dialog } = await openBulk()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    const results = await waitFor(() => within(dialog).getByRole("list", { name: "Withdrawal results" }))
    expect(within(results).getAllByRole("listitem")[0]).toHaveTextContent("No longer active")
    expect(within(dialog).getByRole("alert")).toHaveTextContent("1 no longer active, 1 not saved")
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
    await waitFor(() => expect(screen.getByRole("checkbox", { name: "Select all active rules in the list" })).toBeInTheDocument())
    const next = await openBulk()
    expect(summary).toBeEmptyDOMElement()
    expect(within(next.dialog).getByLabelText("Withdrawal reason")).toHaveValue("")
    expect(within(next.dialog).getByLabelText("Withdrawal reason")).not.toHaveAttribute("readonly")
  })

  it("limits a lost retry response to this attempt without discounting earlier completions", async () => {
    const third = makeTarget("00000000-0000-4000-8000-000000000012", "203.0.113.12")
    serveMitigations([...targets, third], targets[0])
    bulkWithdrawals(() => json({
      withdrawn: 1,
      pending: 0,
      failed: 1,
      unknown: 0,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "withdrawn" },
        { mitigation_id: targets[1].mitigation_id, status: "not_saved", code: "storage_unavailable", error: "withdrawal failed" },
      ],
    }), () => Promise.reject(new Error("connection reset")))
    await renderView("list")
    controller.route("GET", `/v1/mitigations/${targets[1].mitigation_id}`, () => json(targets[1]))
    controller.route("GET", `/v1/mitigations/${third.mitigation_id}`, () => json(third))
    const { dialog } = await openBulk(3)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "resolved" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 3" }))
    fireEvent.click(await waitFor(() => within(dialog).getByRole("button", { name: "Retry failed (1)" })))
    const retryUnknown = await waitFor(() => within(dialog).getByRole("button", { name: "Retry unknown (2)" }))
    await waitFor(() => expect(retryUnknown).toBeEnabled())
    const alert = within(dialog).getByRole("alert")
    expect(alert).toHaveTextContent("2 targets are still active with no withdrawal pending")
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
    // Not `disabled`: the button keeps the focus while the request runs.
    expect(submit).toHaveAttribute("aria-disabled", "true")
    expect(reason).toBeDisabled()
    expect(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ })).toBeDisabled()
    fireEvent.keyDown(dialog, { key: "Escape" })
    expect(dialog).toBeVisible()
    await act(async () => pending.resolve({
      withdrawn: 1,
      pending: 0,
      failed: 1,
      unknown: 0,
      results: [
        { mitigation_id: targets[0].mitigation_id, status: "withdrawn" },
        { mitigation_id: targets[1].mitigation_id, status: "not_saved", code: "storage_unavailable", error: "speaker withdrawal failed" },
      ],
    }))
    expect(dialog).toBeVisible()
    expect(reason).toHaveValue("incident resolved")
    expect(reason).toHaveAttribute("readonly")
    fireEvent.change(reason, { target: { value: "different reason" } })
    expect(within(dialog).getByRole("alert")).toHaveTextContent("1 completed locally, 1 not saved")
    const results = within(dialog).getByRole("list", { name: "Withdrawal results" })
    expect(results).toHaveTextContent("203.0.113.10/32")
    expect(results).toHaveTextContent("Completed locally")
    expect(results).toHaveTextContent("203.0.113.11/32")
    expect(results).toHaveTextContent("Not saved: speaker withdrawal failed")
    expect(results.parentElement).toHaveAttribute("aria-live", "polite")
    fireEvent.click(within(dialog).getByRole("button", { name: "Retry failed (1)" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([
      { mitigation_ids: targets.map((target) => target.mitigation_id), reason: "incident resolved" },
      { mitigation_ids: [targets[1].mitigation_id], reason: "incident resolved" },
    ])
    await waitFor(() => expect(refreshes("list")).toBe(2))
    await waitFor(() => expect(screen.getByRole("heading", { name: "Rules" })).toHaveFocus())
  })

  it.each([400, 500])("keeps the selection and allows a reason correction after HTTP %i", async (status) => {
    bulkWithdrawals(
      () => json({ error: "Request failed", code: status === 400 ? "validation_failed" : "internal_error", withdrawal: "not_saved" }, status),
      () => json(bulkSuccess(targets.map((target) => target.mitigation_id))),
    )
    await renderView("list")
    const { dialog } = await openBulk()
    const reason = within(dialog).getByLabelText("Withdrawal reason")
    fireEvent.change(reason, { target: { value: "retry whole request" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw 2" }))
    expect(await waitFor(() => within(dialog).getByRole("alert"))).toHaveTextContent("Request failed")
    expect(reason).toHaveValue("retry whole request")
    expect(reason).not.toHaveAttribute("readonly")
    expect(within(dialog).queryByRole("list", { name: "Withdrawal results" })).not.toBeInTheDocument()
    expect(within(dialog).getByRole("button", { name: "Withdraw 2" })).toBeEnabled()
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
    await waitFor(() => expect(within(dialog).getByLabelText("Withdrawal reason")).toHaveFocus())

    if (action === "Cancel") fireEvent.click(within(dialog).getByRole("button", { name: /^(Keep rules?|Close)$/ }))
    else fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(trigger).toHaveFocus())
    expect(bodies("POST", "/v1/mitigations/withdraw")).toEqual([])
  })
})
