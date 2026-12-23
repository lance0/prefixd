import { act, screen, waitFor, within } from "@testing-library/react"
import { Suspense } from "react"
import { describe, expect, it } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import type { Mitigation } from "@/lib/api"
import { deferred, failure, json, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const base: Mitigation = {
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
}

async function renderDetail(siblings: Mitigation[] | Response | Promise<Response>) {
  signIn(controller, "none", null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/mitigations/mit-1", () => json(base))
  controller.route("GET", "/v1/mitigations", () => siblings instanceof Promise
    ? siblings
    : siblings instanceof Response
      ? siblings
      : json({ mitigations: siblings, count: siblings.length, next_cursor: null, has_more: false }))

  let handles: ReturnType<typeof renderApp>
  await act(async () => {
    handles = renderApp(
      <Suspense fallback={null}>
        <MitigationDetailPage params={Promise.resolve({ id: "mit-1" })} />
      </Suspense>,
      { url: "/mitigations/mit-1" },
    )
  })
  await waitFor(() => expect(controller.calls("GET", "/v1/mitigations/mit-1")).toHaveLength(1))
  await waitFor(() => expect(controller.calls("GET", "/v1/mitigations")).toHaveLength(1))
  await settle()
  await settle()

  return handles!
}

describe("other rules from the same report", () => {
  it("shows an error card with no list when the first lookup fails", async () => {
    await renderDetail(failure(500, "controller unavailable"))

    const card = await screen.findByRole("region", { name: "Other rules from the same report" })
    const alert = within(card).getByRole("alert")
    expect(alert).toHaveTextContent("The other rules could not be loaded")
    expect(within(card).queryByRole("list")).not.toBeInTheDocument()
    expect(within(card).queryByText(/Each rule is withdrawn on its own/)).not.toBeInTheDocument()
    expect(within(card).queryByText(/none/i)).not.toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1, name: base.victim_ip })).toBeInTheDocument()
  })

  it("keeps the sibling list and footnote when a later refresh fails", async () => {
    const sibling = { ...base, mitigation_id: "mit-2", dst_ports: [80] }
    await renderDetail([sibling])
    const card = await screen.findByRole("region", { name: "Other rules from the same report" })
    expect(within(card).getByRole("link", { name: "UDP dst 80" })).toBeInTheDocument()

    controller.route("GET", "/v1/mitigations", () => failure(502, "controller unavailable"))
    await act(async () => {
      window.dispatchEvent(new Event("focus"))
    })

    const refreshed = screen.getByRole("region", { name: "Other rules from the same report" })
    expect(await within(refreshed).findByText("The other rules could not be read again.")).toBeInTheDocument()
    expect(within(refreshed).getByRole("link", { name: "UDP dst 80" })).toBeInTheDocument()
    expect(within(refreshed).getByText("Each rule is withdrawn on its own.")).toBeInTheDocument()
  })

  it("shows only the refresh notice after an empty success followed by a refresh failure", async () => {
    await renderDetail([])
    expect(screen.queryByRole("region", { name: "Other rules from the same report" })).not.toBeInTheDocument()

    controller.route("GET", "/v1/mitigations", () => failure(502, "controller unavailable"))
    await act(async () => {
      window.dispatchEvent(new Event("focus"))
    })

    const card = await screen.findByRole("region", { name: "Other rules from the same report" })
    expect(await within(card).findByText("The other rules could not be read again.")).toBeInTheDocument()
    expect(within(card).queryByRole("list")).not.toBeInTheDocument()
    expect(within(card).queryByText("Each rule is withdrawn on its own.")).not.toBeInTheDocument()
  })

  it("stays hidden while loading and after an empty successful lookup", async () => {
    const response = deferred<Response>()
    await renderDetail(response.promise)

    expect(screen.queryByRole("region", { name: "Other rules from the same report" })).not.toBeInTheDocument()

    await act(async () => {
      response.resolve(json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
    })
    await settle()
    await settle()

    expect(screen.getByRole("heading", { level: 1, name: base.victim_ip })).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "Other rules from the same report" })).not.toBeInTheDocument()
    expect(screen.queryByText("The other rules could not be loaded")).not.toBeInTheDocument()
  })
})
