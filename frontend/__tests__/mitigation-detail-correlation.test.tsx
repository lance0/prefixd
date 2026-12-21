import { describe, it, expect } from "vitest"
import { screen, act, within, waitFor, fireEvent } from "@testing-library/react"
import { Suspense } from "react"
import type { Mitigation, SignalGroupDetailResponse } from "@/lib/api"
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
    explanation:
      'Corroboration achieved: 2 of 2 required sources confirmed UDP flood on 203.0.113.10. Derived confidence 88% (threshold 50%). Sources: fastnetmon (95% × 1.0), alertmanager (80% × 0.8).',
}

const correlatedMitigation: Mitigation = { ...baseMitigation, correlation }

const nonCorrelatedMitigation: Mitigation = {
  ...baseMitigation,
  correlation: null,
}

const signalGroupDetailData: SignalGroupDetailResponse = {
  group_id: "sg-001-aaaa-bbbb-cccc-dddd",
  victim_ip: "203.0.113.10",
  vector: "udp_flood",
  created_at: new Date(Date.now() - 300000).toISOString(),
  window_expires_at: new Date(Date.now() + 300000).toISOString(),
  derived_confidence: 0.88,
  source_count: 2,
  status: "resolved",
  corroboration_met: true,
  mitigation_id: "mit-001-aaaa-bbbb-cccc",
  events: [
    {
      group_id: "sg-001-aaaa-bbbb-cccc-dddd",
      event_id: "evt-001",
      source: "fastnetmon",
      confidence: 0.95,
      source_weight: 1.0,
      ingested_at: new Date(Date.now() - 300000).toISOString(),
      victim_ip: "203.0.113.10",
      vector: "udp_flood",
    },
    {
      group_id: "sg-001-aaaa-bbbb-cccc-dddd",
      event_id: "evt-002",
      source: "alertmanager",
      confidence: 0.8,
      source_weight: 0.8,
      ingested_at: new Date(Date.now() - 240000).toISOString(),
      victim_ip: "203.0.113.10",
      vector: "udp_flood",
    },
  ],
}

// ─── Helper ─────────────────────────────────────────────

const mitigationPath = "/v1/mitigations/mit-001-aaaa-bbbb-cccc"

/** Serves the mitigation and, when given, its signal group; auth is disabled so every action is permitted. */
function serve(mitigation: Mitigation | Response, group?: SignalGroupDetailResponse) {
  signIn(controller, "none", null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: new Date().toISOString() }))
  controller.route("GET", mitigationPath, () => mitigation instanceof Response ? mitigation : json(mitigation))

  if (group) controller.route("GET", `/v1/signal-groups/${group.group_id}`, () => json(group))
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

function decisionCard() {
  return screen.getByRole("region", { name: "Decision" })
}

describe("Mitigation detail – Decision", () => {
  it("keeps the original gate separate from the selected playbook and current events", async () => {
    serve({ ...correlatedMitigation, policy_decision: { ...recorded, correlation: snapshot } },
      { ...signalGroupDetailData, group_id: snapshot.signal_group_id })
    await renderPage()

    const card = decisionCard()
    expect(card).toHaveTextContent(recorded.reason)
    expect(card).toHaveTextContent("Playbookflood_police")
    expect(card).toHaveTextContent("Step index0")
    expect(card).toHaveTextContent("Rule index2")
    expect(card).toHaveTextContent("FallbackNo reflector source ports")
    expect(card).toHaveTextContent("amplification_gate · Minimum 3 sources · 70% threshold")
    expect(within(card).getByRole("meter", { name: "Confidence" })).toHaveAttribute("aria-valuenow", "50")
    expect(card).toHaveTextContent(snapshot.explanation)
    expect(card).toHaveTextContent(snapshot.contributing_sources.join(", "))
    expect(card).toHaveTextContent("+2 more")
    expect(card).not.toHaveTextContent("fastnetmon")
    expect(card).not.toHaveTextContent(baseMitigation.reason)
    const link = within(card).getByRole("link", { name: "View signal group" })
    link.focus()
    expect(link).toHaveFocus()
    expect(link).toHaveAttribute("href", "/correlation/groups/admission-group")
    expect(screen.getByRole("table")).toHaveTextContent("fastnetmon")
  })

  it("shows global thresholds and distinguishes rule zero from a single action", async () => {
    serve({ ...baseMitigation, policy_decision: {
      ...recorded, selection: { ...selection, rule_index: 0 },
      correlation: { ...snapshot, gate_playbook: null, source_count: 8 },
    } })
    await renderPage()
    expect(decisionCard()).toHaveTextContent("Global thresholds")
    expect(decisionCard()).toHaveTextContent("Rule index0")
    expect(decisionCard()).not.toHaveTextContent("+0 more")
  })

  it("does not infer correlation from the group when disabled at admission", async () => {
    serve({ ...correlatedMitigation, policy_decision: {
      ...recorded, selection: { ...selection, rule_index: null, fallback_reason: "no_matching_playbook" },
      correlation: { status: "disabled" },
    } })
    await renderPage()
    expect(decisionCard()).toHaveTextContent("Correlation disabled at admission")
    expect(decisionCard()).toHaveTextContent("Single action")
    expect(decisionCard()).toHaveTextContent("No matching playbook")
    expect(screen.queryByRole("meter")).toBeNull()
    expect(controller.calls("GET", `/v1/signal-groups/${correlation.signal_group_id}`)).toHaveLength(0)
  })

  it("never substitutes the live group for an unreadable decision", async () => {
    serve({ ...correlatedMitigation, policy_decision: { status: "unreadable" } }, signalGroupDetailData)
    await renderPage()
    expect(decisionCard()).toHaveTextContent("The stored decision can’t be read.")
    expect(screen.queryByText(/Corroboration achieved/)).toBeNull()
    expect(screen.queryByRole("meter")).toBeNull()
    expect(controller.calls("GET", `/v1/signal-groups/${correlation.signal_group_id}`)).toHaveLength(0)
  })

  it("labels a legacy group without an explanation as current, not recorded", async () => {
    serve({ ...baseMitigation, correlation: { ...correlation, explanation: null } }, signalGroupDetailData)
    await renderPage()
    expect(decisionCard()).toHaveTextContent("Decision not recorded at admission. Current group: Corroborated · 2 sources · 88% confidence")
  })
})

describe("Mitigation Detail – Correlation Section", () => {
  it("shows Correlation card with all fields for a correlated mitigation", async () => {
    serve(correlatedMitigation, signalGroupDetailData)

    await renderPage()

    expect(screen.getByTestId("correlation-card")).toBeTruthy()

    // Signal group link
    const groupLink = screen.getByText("sg-001-aaaa-bbbb-cccc-dddd")
    expect(groupLink.closest("a")).toBeTruthy()
    expect(groupLink.closest("a")?.getAttribute("href")).toBe(
      "/correlation/groups/sg-001-aaaa-bbbb-cccc-dddd"
    )

    // Derived confidence percentage
    expect(screen.getByText("88%")).toBeTruthy()

    // Source count
    expect(screen.getByText(/2 sources/)).toBeTruthy()

    // Contributing source names (badge + table)
    expect(screen.getAllByText("fastnetmon").length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText("alertmanager").length).toBeGreaterThanOrEqual(1)

    // Corroboration badge
    expect(screen.getByText("Corroborated")).toBeTruthy()

    // Why explanation text
    expect(decisionCard()).toHaveTextContent(`Decision not recorded at admission. Current group: ${correlation.explanation}`)
  })

  // JSON cannot carry NaN, so the API's invalid confidence is an out-of-range fraction.
  it.each([
    [0, "0%"], [null, "Unavailable"], [1.5, "Invalid"],
  ])("preserves source confidence %s in mitigation reasons", async (confidence, label) => {
    serve(
      { ...correlatedMitigation, correlation: { ...correlation, derived_confidence: 0 } },
      { ...signalGroupDetailData, events: [{ ...signalGroupDetailData.events[0], confidence }] },
    )
    await renderPage()
    const row = within(screen.getByRole("table")).getByText("fastnetmon").closest("tr")!
    expect(within(row).getAllByRole("cell")[1]).toHaveTextContent(label)
    expect(screen.getByRole("meter", { name: "Confidence" })).toHaveAttribute("aria-valuenow", "0")
  })

  it("shows contributing sources table with confidence and weight from signal group detail", async () => {
    serve(correlatedMitigation, signalGroupDetailData)

    await renderPage()

    // Table headers
    expect(screen.getByText("Contributing sources")).toBeTruthy()
    expect(screen.getByText("Confidence")).toBeTruthy()
    expect(screen.getByText("Weight")).toBeTruthy()

    // fastnetmon: 95% confidence, 1.0 weight
    expect(screen.getByText("95%")).toBeTruthy()
    expect(screen.getByText("1.0")).toBeTruthy()

    // alertmanager: 80% confidence, 0.8 weight
    expect(screen.getByText("80%")).toBeTruthy()
    expect(screen.getByText("0.8")).toBeTruthy()
  })

  it("shows signal group link that navigates to /correlation/groups/{id}", async () => {
    serve(correlatedMitigation, signalGroupDetailData)

    await renderPage()

    const link = screen.getByText("sg-001-aaaa-bbbb-cccc-dddd")
    const anchor = link.closest("a")
    expect(anchor?.getAttribute("href")).toBe(
      "/correlation/groups/sg-001-aaaa-bbbb-cccc-dddd"
    )
  })

  it.each([nonCorrelatedMitigation, baseMitigation])("does not infer a single source without group data", async (row) => {
    serve(row)
    await renderPage()
    expect(decisionCard()).toHaveTextContent("Decision not recorded at admission.")
    expect(screen.queryByText(/Single-source mitigation/)).toBeNull()
    expect(screen.queryByTestId("correlation-card")).toBeNull()
  })

  it("renders pending corroboration badge when not met", async () => {
    serve({
      ...baseMitigation,
      correlation: {
        signal_group_id: "sg-002",
        derived_confidence: 0.45,
        source_count: 1,
        corroboration_met: false,
        contributing_sources: ["fastnetmon"],
        explanation: "Awaiting additional sources for corroboration.",
      },
    })

    await renderPage()

    expect(screen.getByTestId("correlation-card")).toBeTruthy()
    expect(screen.getByText("Pending")).toBeTruthy()
    expect(screen.queryByText("Corroborated")).toBeNull()
  })

  it("requests the signal group named by the mitigation's correlation", async () => {
    serve(correlatedMitigation, signalGroupDetailData)

    await renderPage()

    expect(controller.calls("GET", "/v1/signal-groups/sg-001-aaaa-bbbb-cccc-dddd")).toHaveLength(1)
  })

  it("requests no signal group when the mitigation has no correlation", async () => {
    serve(nonCorrelatedMitigation)

    await renderPage()

    expect(controller.requests.filter((request) => request.path.startsWith("/v1/signal-groups"))).toEqual([])
  })
})

describe("Mitigation Detail – load failures", () => {
  it("shows a retryable error rather than not-found when the request fails", async () => {
    serve(failure(500, "database unavailable"))

    await renderPage()

    expect(screen.getByRole("alert").textContent).toContain("Unable to load this mitigation")
    expect(screen.queryByText("Mitigation not found")).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(controller.calls("GET", mitigationPath)).toHaveLength(2))
  })

  it("keeps not-found for a coded 404", async () => {
    serve(json({ code: "not_found", error: "not found" }, 404))

    await renderPage()

    expect(screen.getByText("Mitigation not found")).toBeTruthy()
    expect(screen.queryByRole("alert")).toBeNull()
  })

  it.each([
    ["missing code", { error: "not found" }],
    ["wrong code", { code: "route_not_found", error: "not found" }],
  ])("does not show not-found for a 404 with %s", async (_label, body) => {
    serve(json(body, 404))

    await renderPage()

    expect(screen.getByRole("alert").textContent).toContain("Unable to load this mitigation")
    expect(screen.queryByText("Mitigation not found")).toBeNull()
  })
})
