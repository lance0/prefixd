import { act, screen, waitFor, within } from "@testing-library/react"
import { Suspense } from "react"
import { describe, expect, it, vi } from "vitest"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import type { Mitigation } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController, type AppHandles } from "./support/fake-controller"

const controller = useFakeController()

const pending: Mitigation = {
  mitigation_id: "mit-1",
  scope_hash: "scope-1",
  status: "active",
  customer_id: "acme",
  service_id: null,
  pop: "iad1",
  victim_ip: "203.0.113.20",
  vector: "udp_flood",
  action_type: "discard",
  rate_bps: null,
  dst_prefix: "203.0.113.20/32",
  protocol: 17,
  dst_ports: [53],
  created_at: "2026-11-14T10:00:00Z",
  updated_at: "2026-11-14T10:00:00Z",
  expires_at: "2026-11-14T10:05:00Z",
  withdrawn_at: null,
  triggering_event_id: "event-1",
  last_event_id: "event-1",
  reason: "flood",
  acknowledged_at: null,
  acknowledged_by: null,
  withdrawal_pending: {
    requested_at: "2026-11-14T10:02:00Z",
    operation_id: "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
    actor: "alice",
    reason: "alice: false positive",
  },
}

const completed: Mitigation = { ...pending, status: "expired", withdrawal_pending: null }
const absent: Mitigation = { ...pending }

delete absent.withdrawal_pending

function routeList(rows: Mitigation[] | Response) {
  signIn(controller, "credentials", operatorResponse("operator"))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/pops", () => json([]))
  controller.route("GET", "/v1/mitigations", () => rows instanceof Response ? rows : json({
    mitigations: rows,
    count: rows.length,
    next_cursor: null,
    has_more: false,
  }))
}

async function renderList(rows: Mitigation[] | Response) {
  routeList(rows)
  renderApp(<MitigationsContentLive />, { url: "/mitigations" })
}

async function renderDetail(row: Mitigation | Response, options: { viewer?: boolean; siblings?: Mitigation[]; onReady?: (view: AppHandles) => void } = {}) {
  signIn(controller, options.viewer ? "credentials" : "none", options.viewer ? operatorResponse("viewer") : null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/mitigations/mit-1", () => row instanceof Response ? row : json(row))
  const siblings = options.siblings ?? []
  controller.route("GET", "/v1/mitigations", () => json({
    mitigations: siblings,
    count: siblings.length,
    next_cursor: null,
    has_more: false,
  }))
  await act(async () => {
    const view = renderApp(
      <Suspense fallback={null}>
        <MitigationDetailPage params={Promise.resolve({ id: "mit-1" })} />
      </Suspense>,
      { url: "/mitigations/mit-1" },
    )

    options.onReady?.(view)
  })
  await waitFor(() => expect(controller.calls("GET", "/v1/mitigations/mit-1")).toHaveLength(1))
  await settle()
  await settle()
}

describe("pending withdrawal state", () => {
  it("shows the pending time on the list without doubling the actor", async () => {
    await renderList([pending])

    expect(await screen.findByText(/Withdrawal pending since/)).toBeInTheDocument()
    expect(screen.getByText("Withdrawal pending since", { exact: false }).querySelector("time")).toHaveAttribute(
      "dateTime",
      pending.withdrawal_pending!.requested_at,
    )
    expect(screen.getByTitle("alice: false positive")).toBeInTheDocument()
    expect(screen.queryByTitle(/alice: alice/)).not.toBeInTheDocument()
  })

  it("makes the withdrawing dashboard filter exclusive from active", async () => {
    await renderList([pending])

    const active = await screen.findByRole("button", { name: "active" })
    const withdrawing = screen.getByRole("button", { name: "withdrawing" })
    expect(active).toHaveAttribute("aria-pressed", "true")
    expect(withdrawing).toHaveAttribute("aria-pressed", "false")
    await act(async () => {
      withdrawing.focus()
      withdrawing.click()
    })
    await waitFor(() => {
      expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("status")).toBe("withdrawing")
    })
    expect(withdrawing).toHaveAttribute("aria-pressed", "true")
    expect(active).toHaveAttribute("aria-pressed", "false")
    await act(async () => active.click())
    await waitFor(() => {
      expect(controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("status")).toBe("active")
    })
    expect(withdrawing).toHaveAttribute("aria-pressed", "false")
    expect(active).toHaveAttribute("aria-pressed", "true")
  })

  it("shows no retry state on the list with none", async () => {
    await renderList([completed])

    expect(await screen.findByText(completed.victim_ip)).toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
    expect(screen.queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("treats an absent withdrawal_pending field as unknown on the list", async () => {
    await renderList([absent])

    expect(await screen.findByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })

  it("shows an error, not none, on the list when the ledger read fails", async () => {
    await renderList(failure(500, "withdrawal ledger unavailable"))

    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load mitigations")
    expect(screen.queryByText("No mitigations with these statuses")).not.toBeInTheDocument()
    expect(screen.queryByText("No mitigations yet")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })

  it("shows the recorded request on the detail page with pending", async () => {
    await renderDetail(pending)

    const card = await screen.findByTestId("withdrawal-pending-card")
    expect(within(card).getByText(/Withdrawal pending since/)).toBeInTheDocument()
    expect(within(card).getByText(/The rule may still be active on the router until the deletion is confirmed\./)).toBeInTheDocument()
    expect(within(card).getByText("alice")).toBeInTheDocument()
    expect(within(card).getByText("alice: false positive")).toBeInTheDocument()
    expect(within(card).getByText(pending.withdrawal_pending!.operation_id)).toBeInTheDocument()
    expect(card.querySelector("time")).toHaveAttribute("dateTime", pending.withdrawal_pending!.requested_at)
  })

  it("shows the operator-role note when the card lacks actor and reason", async () => {
    const viewerPending: Mitigation = {
      ...pending,
      withdrawal_pending: {
        requested_at: pending.withdrawal_pending!.requested_at,
        operation_id: pending.withdrawal_pending!.operation_id,
      },
    }

    await renderDetail(viewerPending, { viewer: true })

    const card = await screen.findByTestId("withdrawal-pending-card")
    expect(within(card).getByText(/Withdrawal pending since/)).toBeInTheDocument()
    expect(within(card).getByText("Actor and reason require the operator role.")).toBeInTheDocument()
    expect(within(card).getByText(pending.withdrawal_pending!.operation_id)).toBeInTheDocument()
    expect(within(card).queryByText("alice")).not.toBeInTheDocument()
    expect(within(card).queryByText("alice: false positive")).not.toBeInTheDocument()
  })

  it("shows the pending pill on sibling rules from the same event", async () => {
    const sibling: Mitigation = {
      ...pending,
      mitigation_id: "mit-2",
      dst_prefix: "203.0.113.21/32",
      victim_ip: "203.0.113.21",
    }

    await renderDetail(pending, { siblings: [sibling] })

    const siblings = await screen.findByTestId("sibling-rules")
    expect(within(siblings).getByText(/Withdrawal pending since/)).toBeInTheDocument()
  })

  it("shows no retry state on the detail page with none", async () => {
    await renderDetail(completed)

    expect(await screen.findByRole("heading", { level: 1, name: completed.victim_ip })).toBeInTheDocument()
    expect(screen.queryByTestId("withdrawal-pending-card")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
    expect(screen.queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("treats an absent withdrawal_pending field as unknown on the detail page", async () => {
    await renderDetail(absent)

    expect(await screen.findByRole("heading", { level: 1, name: absent.victim_ip })).toBeInTheDocument()
    expect(screen.getByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(screen.queryByTestId("withdrawal-pending-card")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })

  it("shows the last successful time when a refresh fails for both queries", async () => {
    const sibling: Mitigation = {
      ...pending,
      mitigation_id: "mit-2",
      dst_prefix: "203.0.113.21/32",
      victim_ip: "203.0.113.21",
    }

    const loadedAt = new Date("2026-11-14T10:06:00Z").getTime()
    const now = vi.spyOn(Date, "now").mockReturnValue(loadedAt)

    try {
      let mutate: AppHandles["mutate"] | null = null
      await renderDetail(pending, { siblings: [sibling], onReady: (view) => { mutate = view.mutate } })
      now.mockReturnValue(loadedAt + 60_000)
      controller.route("GET", "/v1/mitigations/mit-1", () => failure(500, "controller unavailable"))
      controller.route("GET", "/v1/mitigations", () => failure(500, "controller unavailable"))
      await act(async () => {
        await mutate!()(() => true).catch(() => {})
      })

      const notices = await screen.findAllByText(/Could not refresh\. Showing the state from/)
      expect(notices).toHaveLength(2)

      for (const notice of notices) {
        expect(notice).toHaveAttribute("role", "alert")
        expect(notice.querySelector("time")).toHaveAttribute("dateTime", new Date(loadedAt).toISOString())
      }
    } finally {
      now.mockRestore()
    }
  })

  it("shows an error, not none, on the detail page when the ledger read fails", async () => {
    await renderDetail(failure(500, "withdrawal ledger unavailable"))

    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load this mitigation")
    expect(screen.queryByTestId("withdrawal-pending-card")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })
})
