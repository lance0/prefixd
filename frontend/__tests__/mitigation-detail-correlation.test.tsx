import { describe, it, expect } from "vitest"
import { screen, act, within, waitFor, fireEvent } from "@testing-library/react"
import { Suspense } from "react"
import type { Mitigation } from "@/lib/api"
import { failure, json, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"

const controller = useFakeController()

// ─── Sample Data ────────────────────────────────────────

const baseMitigation: Mitigation = {
  mitigation_id: "mit-001-aaaa-bbbb-cccc",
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
  created_at: new Date(Date.now() - 120000).toISOString(),
  updated_at: new Date(Date.now() - 120000).toISOString(),
  expires_at: new Date(Date.now() + 180000).toISOString(),
  withdrawn_at: null,
  withdrawal_pending: null,
  triggering_event_id: "evt-001",
  last_event_id: "evt-001",
  reason: "UDP flood detected",
  acknowledged_at: null,
  acknowledged_by: null,
}

const correlation = {
    signal_group_id: "sg-001-aaaa-bbbb-cccc-dddd",
    derived_confidence: 0.88,
    source_count: 2,
    corroboration_met: true,
    contributing_sources: ["fastnetmon", "alertmanager"],
}

const correlatedMitigation: Mitigation = { ...baseMitigation, correlation }

const nonCorrelatedMitigation: Mitigation = {
  ...baseMitigation,
  correlation: null,
}

// ─── Helper ─────────────────────────────────────────────

const mitigationPath = "/v1/mitigations/mit-001-aaaa-bbbb-cccc"

/** Serves the rule; auth is disabled so every action is permitted. */
function serve(mitigation: Mitigation | Response) {
  signIn(controller, "none", null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: new Date().toISOString() }))
  controller.route("GET", mitigationPath, () => mitigation instanceof Response ? mitigation : json(mitigation))
}

async function renderPage() {
  let result!: ReturnType<typeof renderApp>
  await act(async () => {
    result = renderApp(
      <Suspense fallback={<div>Loading suspense...</div>}>
        <MitigationDetailPage params={Promise.resolve({ id: "mit-001-aaaa-bbbb-cccc" })} />
      </Suspense>,
      { url: "/mitigations/mit-001" },
    )
  })
  await waitFor(() => expect(controller.calls("GET", mitigationPath)).toHaveLength(1))
  await settle()
  await settle()

  return result
}

// ─── Tests ──────────────────────────────────────────────

const selection = {
  playbook: "flood_police", step_index: 0, rule_index: 2, chunk_index: 0,
  original_vector: "udp_amplification", effective_vector: "udp_flood", fallback_reason: "no_reflector_ports",
} as const

const recorded = {
  status: "recorded", version: "v1", selection,
  reason: "udp_amplification fell back to udp_flood: no reflector source ports",
} as const

const snapshot = {
  status: "recorded" as const, signal_group_id: "admission-group", gate_playbook: "amplification_gate",
  min_sources: 3, confidence_threshold: 0.7, derived_confidence: 0.5, source_count: 10,
  contributing_sources: ["dns", "edge", "flow", "core", "wan", "transit", "peer", "monitor"],
  explanation: "Group already corroborated at admission.",
}

const why = () => screen.getByRole("region", { name: "Why it was added" })

const groupReads = () => controller.requests.filter((request) => request.path.startsWith("/v1/signal-groups"))

describe("why a rule was added", () => {
  it("shows what was recorded then, not the reason or the attack of now", async () => {
    serve({ ...correlatedMitigation, policy_decision: { ...recorded, correlation: snapshot } })
    await renderPage()

    expect(why()).toHaveTextContent(recorded.reason)
    // Counted from one, as on the page of the playbook.
    expect(why()).toHaveTextContent("Step1, rule 3Of the playbook flood_police")
    expect(why()).toHaveTextContent("FallbackNo reflector source ports")
    expect(why()).toHaveTextContent("Needed3 detectors and 70% confidenceSet for amplification_gate")
    expect(within(why()).getByRole("meter", { name: "Confidence" })).toHaveAttribute("aria-valuenow", "50")
    expect(why()).toHaveTextContent(snapshot.explanation)
    expect(why()).toHaveTextContent(`${snapshot.contributing_sources.join(", ")} and 2 more`)
    expect(why()).not.toHaveTextContent("fastnetmon")
    expect(why()).not.toHaveTextContent(baseMitigation.reason)
    expect(within(why()).getByRole("link", { name: "The attack, with its reports" })).toHaveAttribute("href", "/correlation/groups/admission-group")
    // The attack has its own page, so nothing of it is read here.
    expect(groupReads()).toEqual([])
  })

  it("tells the first rule of a step from a step with one action", async () => {
    serve({ ...baseMitigation, policy_decision: {
      ...recorded, selection: { ...selection, rule_index: 0 },
      correlation: { ...snapshot, gate_playbook: null, source_count: 8 },
    } })
    await renderPage()
    expect(why()).toHaveTextContent("As set for all detectors")
    expect(why()).toHaveTextContent("Step1, rule 1")
    expect(why()).not.toHaveTextContent("more")
  })

  it("does not take the attack of now for the decision when correlation was off", async () => {
    serve({ ...correlatedMitigation, policy_decision: {
      ...recorded, selection: { ...selection, rule_index: null, fallback_reason: "no_matching_playbook" },
      correlation: { status: "disabled" },
    } })
    await renderPage()
    expect(why()).toHaveTextContent("Correlation was off, so no second detector was needed.")
    expect(why()).toHaveTextContent("Step1Of the playbook")
    expect(why()).toHaveTextContent("No playbook for the reported attack")
    expect(screen.queryByRole("meter")).toBeNull()
    expect(within(why()).queryByRole("link")).toBeNull()
  })

  it("never puts the attack of now in place of a decision that cannot be read", async () => {
    serve({ ...correlatedMitigation, policy_decision: { status: "unreadable" } })
    await renderPage()
    expect(why()).toHaveTextContent("The stored decision can’t be read.")
    expect(why()).not.toHaveTextContent("The attack now")
    expect(screen.queryByRole("meter")).toBeNull()
    expect(within(why()).queryByRole("link")).toBeNull()
  })

  it("names the state of the attack as the one of now for a rule from before decisions were recorded", async () => {
    serve(correlatedMitigation)
    await renderPage()
    expect(why()).toHaveTextContent("The decision was not recorded when it was added. The attack now: 2 detectors, 88% confidence, which is enough.")
    expect(within(why()).getByRole("link", { name: "The attack, with its reports" })).toHaveAttribute("href", "/correlation/groups/sg-001-aaaa-bbbb-cccc-dddd")
  })

  it("says when that attack has too little", async () => {
    serve({ ...baseMitigation, correlation: { ...correlation, derived_confidence: 0.45, source_count: 1, corroboration_met: false } })
    await renderPage()
    expect(why()).toHaveTextContent("The attack now: 1 detector, 45% confidence, which is not enough.")
  })

  it.each([nonCorrelatedMitigation, baseMitigation])("infers nothing without a decision and without an attack", async (row) => {
    serve(row)
    await renderPage()
    expect(why()).toHaveTextContent(/^Why it was addedThe decision was not recorded when it was added\.$/)
    expect(groupReads()).toEqual([])
  })

  it("says a rule a person added was added by hand, with its reason, and names no attack", async () => {
    serve({ ...nonCorrelatedMitigation, vector: "unknown", policy_decision: null, reason: "Manual dashboard drill", action_type: "discard", rate_bps: null })
    await renderPage()
    expect(why()).toHaveTextContent(/^Why it was addedAdded by hand\. Manual dashboard drill$/)
    expect(screen.queryByText("Unknown attack")).not.toBeInTheDocument()
    expect(document.body).toHaveTextContent(/Added by hand · Location iad1/)
    expect(screen.getByText("Attack").parentElement).toHaveTextContent("Added by hand")
    expect(document.body).not.toHaveTextContent(/For the report|First report|Last report/)
  })

  it("does not give the withdrawal reason as the reason a rule was added", async () => {
    serve({ ...nonCorrelatedMitigation, vector: "unknown", policy_decision: null, status: "withdrawn", withdrawn_at: "2026-02-18T10:20:00Z", reason: "Attack is over", action_type: "discard", rate_bps: null })
    await renderPage()
    expect(why()).toHaveTextContent(/^Why it was addedAdded by hand\.$/)
  })

  it("does not take a withdrawn detector rule for one a person added", async () => {
    serve({ ...correlatedMitigation, vector: "unknown", policy_decision: null, status: "withdrawn", withdrawn_at: "2026-02-18T10:20:00Z", reason: "Attack is over" })
    await renderPage()
    expect(why()).toHaveTextContent(/^Why it was addedThe decision was not recorded when it was added\./)
    expect(document.body).not.toHaveTextContent("Added by hand")
  })

  it("keeps today's text for a detector rule without a decision", async () => {
    serve({ ...nonCorrelatedMitigation, vector: "unknown", policy_decision: null, reason: "unknown attack detected by edge-sflow (playbook: unknown_conservative)" })
    await renderPage()
    expect(why()).toHaveTextContent(/^Why it was addedThe decision was not recorded when it was added\.$/)
    expect(screen.getAllByText("Unknown attack").length).toBeGreaterThan(0)
  })
})

describe("a rule that is not shown", () => {
  it("shows a retryable error rather than not-found when the request fails", async () => {
    serve(failure(500, "database unavailable"))

    await renderPage()

    expect(screen.getByRole("alert").textContent).toContain("This rule could not be loaded")
    expect(screen.queryByText("This rule is not known")).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(controller.calls("GET", mitigationPath)).toHaveLength(2))
  })

  it("keeps not-found for a coded 404", async () => {
    serve(json({ code: "not_found", error: "not found" }, 404))

    await renderPage()

    expect(screen.getByText("This rule is not known")).toBeTruthy()
    expect(screen.queryByRole("alert")).toBeNull()
  })

  it.each([
    ["missing code", { error: "not found" }],
    ["wrong code", { code: "route_not_found", error: "not found" }],
  ])("does not show not-found for a 404 with %s", async (_label, body) => {
    serve(json(body, 404))

    await renderPage()

    expect(screen.getByRole("alert").textContent).toContain("This rule could not be loaded")
    expect(screen.queryByText("This rule is not known")).toBeNull()
  })
})
