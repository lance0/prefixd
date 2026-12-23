import { describe, it, expect } from "vitest"
import { screen, act, within, waitFor, fireEvent } from "@testing-library/react"
import { Suspense } from "react"
import type { AuditEntry, Mitigation } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"

const controller = useFakeController()

const id = "mit-001-aaaa-bbbb-cccc"
const created = new Date(Date.now() - 600_000).toISOString()
const firstExpiry = new Date(Date.now() - 480_000).toISOString()
const extendedAt = new Date(Date.now() - 300_000).toISOString()
const expiry = new Date(Date.now() + 900_000).toISOString()

// Extended once: updated_at differs from created_at, which the old timeline described as "Rule set to police".
const mitigation: Mitigation = {
  mitigation_id: id,
  scope_hash: "abc123",
  status: "active",
  customer_id: "cust_acme",
  service_id: "svc_dns",
  pop: "iad1",
  victim_ip: "203.0.113.10",
  vector: "udp_flood",
  action_type: "police",
  rate_bps: 5000000,
  dst_prefix: "203.0.113.10/32",
  protocol: 17,
  dst_ports: [53],
  created_at: created,
  updated_at: extendedAt,
  expires_at: expiry,
  withdrawn_at: null,
  withdrawal_pending: null,
  triggering_event_id: "evt-001",
  last_event_id: "evt-001",
  reason: "UDP flood detected",
  acknowledged_at: null,
  acknowledged_by: null,
  correlation: null,
}

function entry(action: string, timestamp: string, actor: Pick<AuditEntry, "actor_type" | "actor_id">, details: AuditEntry["details"]): AuditEntry {
  return { audit_id: `${action}-id`, timestamp, schema_version: 1, ...actor, action, target_type: "mitigation", target_id: id, details }
}

// Newest first, as the API returns them.
const entries: AuditEntry[] = [
  entry("extend", extendedAt, { actor_type: "operator", actor_id: "alice" }, {
    reason: "attack still ongoing",
    previous_expires_at: firstExpiry,
    expires_at: expiry,
    ttl_seconds: 1200,
  }),
  entry("create", created, { actor_type: "detector", actor_id: "fastnetmon" }, {
    reason: "UDP flood detected",
    expires_at: firstExpiry,
    event_id: "evt-001",
  }),
]

const mitigationPath = `/v1/mitigations/${id}`

function serve(audit: () => Response, auth: "none" | "viewer" = "none") {
  if (auth === "none") signIn(controller, "none", null)
  else signIn(controller, "credentials", operatorResponse("viewer"))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: new Date().toISOString() }))
  controller.route("GET", mitigationPath, () => json(mitigation))
  controller.route("GET", "/v1/audit", audit)
}

async function renderPage() {
  return (await renderPageWithApp()).timeline
}

async function renderPageWithApp() {
  let app!: ReturnType<typeof renderApp>
  await act(async () => {
    app = renderApp(
      <Suspense fallback={<div>Loading suspense...</div>}>
        <MitigationDetailPage params={Promise.resolve({ id })} />
      </Suspense>,
      { url: `/mitigations/${id}` },
    )
  })
  await waitFor(() => expect(controller.calls("GET", mitigationPath)).toHaveLength(1))
  await settle()
  await settle()

  return { app, timeline: screen.getByRole("region", { name: "What happened" }) }
}

const steps = (timeline: HTMLElement) => within(timeline).getAllByRole("listitem").map((step) => step.querySelector("p > span")?.textContent)

describe("Mitigation timeline", () => {
  it("lists this mitigation's audit entries with actor, reason and old and new expiry", async () => {
    serve(() => json({ entries, count: entries.length, next_cursor: null, has_more: false }))
    const timeline = await renderPage()

    await waitFor(() => expect(within(timeline).getByText("Rule extended")).toBeInTheDocument())
    const [request] = controller.calls("GET", "/v1/audit")
    expect(request.query.get("target_type")).toBe("mitigation")
    expect(request.query.get("target_id")).toBe(id)

    const steps = within(timeline).getAllByRole("listitem")
    // Oldest first; the create entry stands in for the record's own Created step.
    expect(steps.map((step) => step.querySelector("p > span")?.textContent)).toEqual(["Rule added", "Rule extended", "Ends"])

    const extension = within(steps[1])
    expect(extension.getByText("alice")).toBeInTheDocument()
    expect(extension.getByText("attack still ongoing")).toBeInTheDocument()
    const times = steps[1].querySelectorAll("div > p > time")
    expect([...times].map((time) => time.getAttribute("dateTime"))).toEqual([firstExpiry, expiry])

    const creation = within(steps[0])
    expect(creation.getByText("fastnetmon")).toBeInTheDocument()
    expect(creation.getByRole("link", { name: "evt-001".slice(0, 8) })).toHaveAttribute("href", "/events?id=evt-001")

    // The extension is no longer described as a rule change.
    expect(within(timeline).queryByText(/Rule set to/)).not.toBeInTheDocument()
  })

  it.each([
    ["withdraw", null, false],
    ["withdraw", 4999, false],
    ["withdraw", 5000, true],
    ["expire", 90_000, true],
  ] as const)("shows the request for %s with a gap of %s ms only after five seconds", async (action, gap, delayed) => {
    const ended = "2026-10-22T12:00:00Z"
    const requested = gap === null ? undefined : new Date(Date.parse(ended) - gap).toISOString()
    const change = entry(action, "2026-10-22T12:00:02Z", { actor_type: "operator", actor_id: "alice" },
      { ...(requested ? { requested_at: requested } : null), ended_at: ended, operation_id: "op-1" })
    serve(() => json({ entries: [change], count: 1, next_cursor: null, has_more: false }))
    const timeline = await renderPage()
    const step = (await within(timeline).findByText("op-1")).closest("li")!
    expect(step).toHaveTextContent("alice")
    expect(step.querySelector(`time[datetime="${ended}"]`)).toBeInTheDocument()
    if (delayed) {
      expect(step).toHaveTextContent(/Requested .* by alice/)
      expect(step.querySelector(`time[datetime="${requested}"]`)).toBeInTheDocument()
    } else {
      expect(step).not.toHaveTextContent("Requested")
    }
  })

  it("names both actions of an escalation", async () => {
    const change = entry("escalate", extendedAt, { actor_type: "system", actor_id: null }, { from_action: "police", to_action: "discard" })
    serve(() => json({ entries: [change], count: 1, next_cursor: null, has_more: false }))
    expect(steps(await renderPage())).toContain("Escalated from limit to drop")
  })

  it("shows the operation ID and ended lifetime of a withdrawal", async () => {
    const withdrawnAt = new Date(Date.now() - 60_000).toISOString()

    const withdrawal = entry("withdraw", withdrawnAt, { actor_type: "system", actor_id: "safelist" }, {
      reason: "safelisted after admission",
      operation_id: "op-1234-5678",
      previous_expires_at: expiry,
      ended_at: withdrawnAt,
    })

    signIn(controller, "none", null)
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: new Date().toISOString() }))
    controller.route("GET", mitigationPath, () => json({ ...mitigation, status: "withdrawn", withdrawn_at: withdrawnAt }))

    controller.route("GET", "/v1/audit", () => json({ entries: [withdrawal, ...entries], count: 3, next_cursor: null, has_more: false }))
    const timeline = await renderPage()

    await waitFor(() => expect(within(timeline).getByText("op-1234-5678")).toBeInTheDocument())
    const steps = within(timeline).getAllByRole("listitem")
    // The audit entry replaces the record's Withdrawn step rather than repeating it.
    expect(steps.map((step) => step.querySelector("p > span")?.textContent)).toEqual(["Rule added", "Rule extended", "Rule withdrawn"])
    expect(within(steps[2]).getByText("safelisted after admission")).toBeInTheDocument()
    expect([...steps[2].querySelectorAll("div > p > time")].map((time) => time.getAttribute("dateTime"))).toEqual([expiry, withdrawnAt])
  })

  it("keeps the record's timeline and shows the error when the audit fails to load", async () => {
    let fail = true
    serve(() => fail ? failure(500, "audit unavailable") : json({ entries, count: entries.length, next_cursor: null, has_more: false }))
    const timeline = await renderPage()

    const alert = await within(timeline).findByRole("alert")
    expect(alert).toHaveTextContent("The changes could not be loaded")
    // The timeline is still there, from the mitigation record.
    const steps = within(timeline).getAllByRole("listitem")
    expect(steps.map((step) => step.querySelector("p > span")?.textContent)).toEqual(["Rule added", "Ends"])
    expect(within(timeline).queryByText(/Rule set to/)).not.toBeInTheDocument()

    fail = false
    await act(async () => { fireEvent.click(within(alert).getByRole("button", { name: "Retry" })) })
    await waitFor(() => expect(within(timeline).getByText("Rule extended")).toBeInTheDocument())
    expect(within(timeline).queryByRole("alert")).not.toBeInTheDocument()
  })

  it("keeps the API's full-precision order instead of re-sorting truncated timestamps", async () => {
    // Same millisecond, different microseconds; the API returns the later entry first.
    const later = { ...entry("extend", "2026-11-15T10:00:00.123900Z", { actor_type: "operator", actor_id: "bob" }, { reason: "second" }), audit_id: "a-later" }
    const earlier = { ...entry("extend", "2026-11-15T10:00:00.123100Z", { actor_type: "operator", actor_id: "alice" }, { reason: "first" }), audit_id: "z-earlier" }

    serve(() => json({ entries: [later, earlier], count: 2, next_cursor: null, has_more: false }))
    const timeline = await renderPage()

    await waitFor(() => expect(within(timeline).getByText("second")).toBeInTheDocument())
    const reasons = within(timeline).getAllByText(/^(first|second)$/).map((node) => node.textContent)
    expect(reasons).toEqual(["first", "second"])
  })

  it("does not let an orphan cleanup entry stand in for the lifetime's end", async () => {
    const withdrawnAt = new Date(Date.now() - 120_000).toISOString()
    // A reconciler cleanup after the fact carries no operation ID and does not end the lifetime.
    const cleanup = entry("withdraw", new Date(Date.now() - 30_000).toISOString(), { actor_type: "system", actor_id: "reconciler" }, {
      reason: "orphaned after downtime", operation_id: null, prefix: "203.0.113.10/32", next_hop: "192.0.2.66", owner: "prefixd.pop.example",
    })

    signIn(controller, "none", null)
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: new Date().toISOString() }))
    controller.route("GET", mitigationPath, () => json({ ...mitigation, status: "expired", withdrawn_at: withdrawnAt }))
    controller.route("GET", "/v1/audit", () => json({ entries: [cleanup], count: 1, next_cursor: null, has_more: false }))
    const timeline = await renderPage()

    expect(timeline).toHaveTextContent("prefixd removed its own route for 203.0.113.10/32 via 192.0.2.66. No one requested a withdrawal.")
    expect(steps(timeline)).toEqual(["Rule added", "Leftover route removed", "Rule expired"])
    const expiredStep = within(timeline).getAllByRole("listitem")[2]
    expect(expiredStep.querySelector("time")?.getAttribute("dateTime")).toBe(withdrawnAt)
  })

  it("shows a refresh failure after a successful load and keeps the loaded entries", async () => {
    let fail = false
    serve(() => fail ? failure(500, "audit unavailable") : json({ entries, count: entries.length, next_cursor: null, has_more: false }))
    const { app, timeline } = await renderPageWithApp()

    await waitFor(() => expect(within(timeline).getByText("Rule extended")).toBeInTheDocument())
    fail = true
    await act(async () => { await app.mutate()((key) => Array.isArray(key) && key[0] === "audit") })
    await settle()

    expect(await within(timeline).findByText("The changes could not be read again.")).toBeInTheDocument()
    expect(within(timeline).getByText("Rule extended")).toBeInTheDocument()
  })

  it("shows the withdrawal's actor and reason right after withdrawing from the detail page", async () => {
    const withdrawnAt = new Date(Date.now() - 1_000).toISOString()
    let withdrawn = false

    const withdrawal = entry("withdraw", withdrawnAt, { actor_type: "operator", actor_id: "alice" }, {
      reason: "attack resolved",
      operation_id: "op-withdraw-1",
      previous_expires_at: expiry,
      ended_at: withdrawnAt,
    })

    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: new Date().toISOString() }))
    controller.route("GET", mitigationPath, () => json(withdrawn ? { ...mitigation, status: "withdrawn", withdrawn_at: withdrawnAt } : mitigation))
    controller.route("GET", "/v1/audit", () => json(withdrawn
      ? { entries: [withdrawal, ...entries], count: 3, next_cursor: null, has_more: false }
      : { entries, count: entries.length, next_cursor: null, has_more: false }))
    controller.route("POST", `${mitigationPath}/withdraw`, () => {
      withdrawn = true

      return json({ ...mitigation, status: "withdrawn", withdrawn_at: withdrawnAt })
    })
    const timeline = await renderPage()
    await waitFor(() => expect(within(timeline).getByText("Rule extended")).toBeInTheDocument())
    const auditReads = controller.calls("GET", "/v1/audit").length

    fireEvent.click(screen.getByRole("button", { name: "Withdraw" }))
    const dialog = await screen.findByRole("alertdialog", { name: /^Withdraw the rule for / })
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "attack resolved" } })
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" })) })

    // No reload and well inside the 5 s refresh interval: the withdrawal itself revalidates the timeline.
    await waitFor(() => expect(within(timeline).getByText("op-withdraw-1")).toBeInTheDocument())
    expect(controller.calls("GET", "/v1/audit").length).toBeGreaterThan(auditReads)
    expect(steps(timeline)).toEqual(["Rule added", "Rule extended", "Rule withdrawn"])
    const step = within(within(timeline).getAllByRole("listitem")[2])
    expect(step.getByText("alice")).toBeInTheDocument()
    expect(step.getByText("attack resolved")).toBeInTheDocument()
  })

  it("does not request the audit for a viewer and keeps the record's timeline", async () => {
    serve(() => json({ entries, count: entries.length, next_cursor: null, has_more: false }), "viewer")
    const timeline = await renderPage()

    await waitFor(() => expect(within(timeline).getByText(/needs the operator role/)).toBeInTheDocument())
    expect(controller.calls("GET", "/v1/audit")).toHaveLength(0)
    expect(within(timeline).queryByRole("alert")).not.toBeInTheDocument()
    expect(within(timeline).getAllByRole("listitem").map((step) => step.querySelector("p > span")?.textContent)).toEqual(["Rule added", "Ends"])
  })
})
