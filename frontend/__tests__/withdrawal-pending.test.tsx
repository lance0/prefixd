import { act, screen, waitFor, within } from "@testing-library/react"
import { Suspense } from "react"
import { describe, expect, it } from "vitest"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import type { Mitigation } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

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
    reason: "false positive",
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

async function renderDetail(row: Mitigation | Response) {
  signIn(controller, "none", null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/mitigations/mit-1", () => row instanceof Response ? row : json(row))
  await act(async () => {
    renderApp(
      <Suspense fallback={null}>
        <MitigationDetailPage params={Promise.resolve({ id: "mit-1" })} />
      </Suspense>,
      { url: "/mitigations/mit-1" },
    )
  })
  await waitFor(() => expect(controller.calls("GET", "/v1/mitigations/mit-1")).toHaveLength(1))
  await settle()
  await settle()
}

describe("pending withdrawal state", () => {
  it("shows the retrying time on the list with pending", async () => {
    await renderList([pending])

    expect(await screen.findByText(/Withdrawal retrying since/)).toBeInTheDocument()
    expect(screen.getByText("Withdrawal retrying since", { exact: false }).querySelector("time")).toHaveAttribute(
      "dateTime",
      pending.withdrawal_pending!.requested_at,
    )
  })

  it("filters the list by withdrawing through a keyboard button", async () => {
    await renderList([pending])

    const filter = await screen.findByRole("button", { name: "withdrawing" })
    expect(filter).toHaveAttribute("aria-pressed", "false")
    await act(async () => {
      filter.focus()
      filter.click()
    })
    await waitFor(() => {
      const status = controller.calls("GET", "/v1/mitigations").at(-1)?.query.get("status")
      expect(status?.split(",")).toContain("withdrawing")
    })
    expect(filter).toHaveAttribute("aria-pressed", "true")
  })

  it("shows no retry state on the list with none", async () => {
    await renderList([completed])

    expect(await screen.findByText(completed.victim_ip)).toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal retrying since/)).not.toBeInTheDocument()
    expect(screen.queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("treats an absent withdrawal_pending field as unknown on the list", async () => {
    await renderList([absent])

    expect(await screen.findByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal retrying since/)).not.toBeInTheDocument()
  })

  it("shows an error, not none, on the list when the ledger read fails", async () => {
    await renderList(failure(500, "withdrawal ledger unavailable"))

    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load mitigations")
    expect(screen.queryByText("No mitigations with these statuses")).not.toBeInTheDocument()
    expect(screen.queryByText("No mitigations yet")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal retrying since/)).not.toBeInTheDocument()
  })

  it("shows the recorded request on the detail page with pending", async () => {
    await renderDetail(pending)

    const card = await screen.findByTestId("withdrawal-pending-card")
    expect(within(card).getByText(/Withdrawal retrying since/)).toBeInTheDocument()
    expect(within(card).getByText("alice")).toBeInTheDocument()
    expect(within(card).getByText("false positive")).toBeInTheDocument()
    expect(within(card).getByText(pending.withdrawal_pending!.operation_id)).toBeInTheDocument()
    expect(card.querySelector("time")).toHaveAttribute("dateTime", pending.withdrawal_pending!.requested_at)
  })

  it("shows no retry state on the detail page with none", async () => {
    await renderDetail(completed)

    expect(await screen.findByRole("heading", { level: 1, name: completed.victim_ip })).toBeInTheDocument()
    expect(screen.queryByTestId("withdrawal-pending-card")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal retrying since/)).not.toBeInTheDocument()
    expect(screen.queryByText("Withdrawal state unknown")).not.toBeInTheDocument()
  })

  it("treats an absent withdrawal_pending field as unknown on the detail page", async () => {
    await renderDetail(absent)

    expect(await screen.findByRole("heading", { level: 1, name: absent.victim_ip })).toBeInTheDocument()
    expect(screen.getByText("Withdrawal state unknown")).toBeInTheDocument()
    expect(screen.queryByTestId("withdrawal-pending-card")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal retrying since/)).not.toBeInTheDocument()
  })

  it("shows an error, not none, on the detail page when the ledger read fails", async () => {
    await renderDetail(failure(500, "withdrawal ledger unavailable"))

    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load this mitigation")
    expect(screen.queryByTestId("withdrawal-pending-card")).not.toBeInTheDocument()
    expect(screen.queryByText(/Withdrawal retrying since/)).not.toBeInTheDocument()
  })
})
