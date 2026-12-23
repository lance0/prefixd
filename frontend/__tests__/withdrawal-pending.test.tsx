import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { Suspense } from "react"
import { describe, expect, it } from "vitest"
import { NowProvider } from "@/components/dashboard/now-provider"
import { RulesView } from "@/components/dashboard/rules-view"
import { WebSocketProvider } from "@/components/websocket-provider"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import type { Mitigation } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController, type AppHandles } from "./support/fake-controller"
import { itemButton, itemIds } from "./support/list-page"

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
  renderApp(<WebSocketProvider><NowProvider><RulesView /></NowProvider></WebSocketProvider>, { url: "/mitigations" })
}

async function openRule() {
  await waitFor(() => expect(itemIds()).toEqual(["mit-1"]))
  fireEvent.click(itemButton("mit-1"))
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
      <WebSocketProvider><NowProvider><Suspense fallback={null}>
        <MitigationDetailPage params={Promise.resolve({ id: "mit-1" })} />
      </Suspense></NowProvider></WebSocketProvider>,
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
    await openRule()

    expect(itemButton("mit-1").closest("tr")).toHaveTextContent("Not removed")
    expect(await screen.findByText(/Withdrawal pending since/)).toBeInTheDocument()
    expect(screen.getByText("Withdrawal pending since", { exact: false }).querySelector("time")).toHaveAttribute(
      "dateTime",
      pending.withdrawal_pending!.requested_at,
    )
    expect(screen.getByTitle("alice: false positive")).toBeInTheDocument()
    expect(screen.queryByTitle(/alice: alice/)).not.toBeInTheDocument()
  })

  it("shows no retry state on the list with none", async () => {
    await renderList([completed])

    await openRule()
    expect(itemButton("mit-1").closest("tr")).toHaveTextContent("Ended")
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
    expect(screen.queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("treats an absent withdrawal_pending field as unknown on the list", async () => {
    await renderList([absent])

    await openRule()
    expect(itemButton("mit-1").closest("tr")).toHaveTextContent("Not confirmed")
    expect(await screen.findByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })

  it("shows an error, not none, on the list when the ledger read fails", async () => {
    await renderList(failure(500, "withdrawal ledger unavailable"))

    expect(await screen.findByRole("alert")).toHaveTextContent("The active rules could not be loaded")
    expect(screen.queryByText(/^No active rules/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })

  it("shows the recorded request on the detail page with pending", async () => {
    await renderDetail(pending)

    const card = await screen.findByRole("region", { name: "Removal" })
    expect(within(card).getByText(/^Requested/)).toBeInTheDocument()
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

    const card = await screen.findByRole("region", { name: "Removal" })
    expect(within(card).getByText(/^Requested/)).toBeInTheDocument()
    expect(within(card).getByText("Who asked for it and why needs the operator role.")).toBeInTheDocument()
    expect(within(card).getByText(pending.withdrawal_pending!.operation_id)).toBeInTheDocument()
    expect(within(card).queryByText("alice")).not.toBeInTheDocument()
    expect(within(card).queryByText("alice: false positive")).not.toBeInTheDocument()
  })

  it("says on the other rules of the same report that one is still being removed", async () => {
    const sibling: Mitigation = {
      ...pending,
      mitigation_id: "mit-2",
      dst_prefix: "203.0.113.21/32",
      victim_ip: "203.0.113.21",
    }

    await renderDetail(pending, { siblings: [sibling] })

    const siblings = await screen.findByRole("region", { name: "Other rules from the same report" })
    expect(siblings).toHaveTextContent("Not removed")
  })

  it("shows no retry state on the detail page with none", async () => {
    await renderDetail(completed)

    expect(await screen.findByRole("heading", { level: 1, name: completed.victim_ip })).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Removal" })).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
    expect(screen.queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("treats an absent withdrawal_pending field as unknown on the detail page", async () => {
    await renderDetail(absent)

    expect(await screen.findByRole("heading", { level: 1, name: absent.victim_ip })).toBeInTheDocument()
    expect(screen.getByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Removal" })).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })

  it("warns when a refresh fails for both the detail and sibling queries", async () => {
    const sibling: Mitigation = {
      ...pending,
      mitigation_id: "mit-2",
      dst_prefix: "203.0.113.21/32",
      victim_ip: "203.0.113.21",
    }

    let mutate: AppHandles["mutate"] | null = null
    await renderDetail(pending, { siblings: [sibling], onReady: (view) => { mutate = view.mutate } })
    controller.route("GET", "/v1/mitigations/mit-1", () => failure(500, "controller unavailable"))
    controller.route("GET", "/v1/mitigations", () => failure(500, "controller unavailable"))
    await act(async () => {
      await mutate!()(() => true).catch(() => {})
    })

    for (const title of ["This rule could not be read again.", "The other rules could not be read again."]) {
      expect((await screen.findByText(title)).closest("[role]")).toHaveAttribute("role", "status")
    }
  })

  it("shows an error, not none, on the detail page when the ledger read fails", async () => {
    await renderDetail(failure(500, "withdrawal ledger unavailable"))

    expect(await screen.findByRole("alert")).toHaveTextContent("This rule could not be loaded")
    expect(screen.queryByRole("region", { name: "Removal" })).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal pending since/)).not.toBeInTheDocument()
  })
})
