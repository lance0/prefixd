import { cleanup, render, screen, within } from "@testing-library/react"
import { afterEach, describe, expect, it } from "vitest"
import { EvidenceLadder, mitigationRouterNote, speakerRuleMatchesMitigation, type SpeakerInventoryEvidence } from "@/components/dashboard/evidence-ladder"
import type { BlackholeExportEvidence, LocalFlowSpecRule, Mitigation } from "@/lib/api"

const base: Mitigation = {
  mitigation_id: "rule-1",
  scope_hash: "scope-1",
  status: "active",
  customer_id: null,
  service_id: null,
  pop: "iad1",
  victim_ip: "203.0.113.10",
  vector: "udp_flood",
  action_type: "discard",
  rate_bps: null,
  dst_prefix: "203.0.113.10/32",
  protocol: 17,
  dst_ports: [53],
  created_at: "2026-10-18T11:59:00Z",
  updated_at: "2026-10-18T11:59:00Z",
  expires_at: "2026-10-18T12:10:00Z",
  withdrawn_at: null,
  triggering_event_id: "event-1",
  last_event_id: "event-1",
  reason: "DNS flood detected",
  acknowledged_at: null,
  acknowledged_by: null,
  origin_mode: "enforced",
}

const localRule: LocalFlowSpecRule = {
  nlri: { dst_prefix: "203.0.113.10/32", src_prefix: null, protocol: 17, dst_ports: [53] },
  actions: [{ action_type: "discard" }],
  owner: "prefixd-test",
}

function evidence(overrides: Partial<BlackholeExportEvidence> = {}): BlackholeExportEvidence {
  return {
    status: "observed",
    historical: false,
    observed_at: "2026-10-18T12:00:00Z",
    peers: [],
    not_established_peers: [],
    counts: { committed: 0, withheld: 0, pending: 0 },
    warning: null,
    error: null,
    ...overrides,
  }
}

function renderLadder(mitigation: Mitigation, speaker?: SpeakerInventoryEvidence) {
  render(<EvidenceLadder mitigation={mitigation} speaker={speaker} />)

  return (id: string) => {
    const rung = document.querySelector<HTMLElement>(`[data-rung="${id}"]`)

    if (!rung) throw new Error(`missing rung ${id}`)

    return rung
  }
}

afterEach(cleanup)

describe("evidence ladder model", () => {
  it("matches observed FlowSpec rules by match and action", () => {
    expect(speakerRuleMatchesMitigation(localRule, base)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...localRule, nlri: { ...localRule.nlri, dst_ports: [443] } }, base)).toBe(false)
    expect(speakerRuleMatchesMitigation({ ...localRule, actions: [{ action_type: "police", rate_bps: 1 }] }, base)).toBe(false)
    expect(speakerRuleMatchesMitigation(localRule, { ...base, action_type: "blackhole" })).toBe(false)
  })

  it("adds the router caveat to live statuses only", () => {
    expect(mitigationRouterNote("active")).toBe("sent to the router; not confirmed by the router")
    expect(mitigationRouterNote("escalated")).toBe("sent to the router; not confirmed by the router")
    expect(mitigationRouterNote("withdrawn")).toBeNull()
  })
})

describe("evidence ladder rungs", () => {
  it.each([
    ["active", "confirmed", "Confirmed"],
    ["pending", "not_yet", "Not yet"],
    ["rejected", "failed", "Failed"],
    ["expired", "confirmed", "Confirmed"],
    ["withdrawn", "confirmed", "Confirmed"],
  ] as const)("intent rung maps %s to %s", (status, state, label) => {
    const rung = renderLadder({ ...base, status })( "intent")
    expect(rung).toHaveAttribute("data-state", state)
    expect(within(rung).getByText(label)).toBeInTheDocument()
  })

  it.each([
    [{ origin_mode: "enforced" as const }, "confirmed", "Sent to the router", "sent to the router; not confirmed by the router"],
    [{ origin_mode: "dry-run" as const }, "not_yet", "Not yet", "Dry run"],
    [{ announcement_outcome: "unconfirmed" as const }, "unknown", "Unknown", "did not confirm"],
    [{ origin_mode: null }, "unknown", "Unknown", "Admission mode is unknown"],
    [{ status: "withdrawn" as const }, "not_reported", "Not reported", "historical row"],
  ])("sent rung renders %o as %s", (override, state, label, detail) => {
    const rung = renderLadder({ ...base, ...override })( "sent")
    expect(rung).toHaveAttribute("data-state", state)
    expect(within(rung).getByText(label)).toBeInTheDocument()
    expect(rung).toHaveTextContent(detail)
  })

  const observedCases: [SpeakerInventoryEvidence, string, string, string][] = [
    [{ state: "ready", observation_scope: "retained_local_flow_spec_intent", routes: [localRule] }, "confirmed", "Confirmed", "retained local FlowSpec intent"],
    [{ state: "ready", observation_scope: "accepted_local_flow_spec_rib", routes: [] }, "failed", "Failed", "Not present"],
    [{ state: "loading" }, "not_yet", "Not yet", "loading"],
    [{ state: "unsupported" }, "not_reported", "Not reported", "does not report"],
    [{ state: "error" }, "unknown", "Unknown", "read failed"],
  ]

  it.each(observedCases)("observed rung renders %o as %s", (speaker, state, label, detail) => {
    const rung = renderLadder(base, speaker)("observed")
    expect(rung).toHaveAttribute("data-state", state)
    expect(within(rung).getByText(label)).toBeInTheDocument()
    expect(rung).toHaveTextContent(detail)
  })

  it("blackholes are not reported by local FlowSpec inventory unless export detail reports the local route", () => {
    const ready: SpeakerInventoryEvidence = { state: "ready", observation_scope: "retained_local_flow_spec_intent", routes: [localRule] }
    const blackhole = { ...base, action_type: "blackhole" as const }
    const first = renderLadder(blackhole, ready)("observed")
    expect(first).toHaveAttribute("data-state", "not_reported")
    expect(within(first).getByText("Not reported")).toBeInTheDocument()
    cleanup()

    const second = renderLadder({ ...blackhole, export_evidence: evidence({ status: "observed" }) }, ready)("observed")
    expect(second).toHaveAttribute("data-state", "confirmed")
    expect(within(second).getByText("Confirmed")).toBeInTheDocument()
  })

  it.each([
    [evidence({ status: "observed", peers: [{ peer_address: "192.0.2.1", disposition: "committed", reason: "", explain_code: "", detail: "", advertised_path_id: 0 }], counts: { committed: 1, withheld: 0, pending: 0 } }), "confirmed", "Sent to the router", "not confirmed by the router"],
    [evidence({ status: "observed", counts: { committed: 0, withheld: 0, pending: 1 } }), "not_yet", "Not yet", "pending"],
    [evidence({ status: "observed", warning: { reason: "export_policy", message: "denied" } }), "failed", "Failed", "Exported to no Established peer"],
    [evidence({ status: "no_local_route" }), "failed", "Failed", "holds no local route"],
    [evidence({ status: "error", error: "speaker unavailable" }), "unknown", "Unknown", "Export observation failed"],
    [evidence({ status: "unsupported" }), "not_reported", "Not reported", "does not report per-peer export"],
    [evidence({ status: "not_observed", observed_at: null }), "not_yet", "Not yet", "No reconciliation pass"],
    [evidence({ historical: true, peers: [{ peer_address: "192.0.2.1", disposition: "committed", reason: "", explain_code: "", detail: "", advertised_path_id: 0 }], counts: { committed: 1, withheld: 0, pending: 0 } }), "unknown", "Unknown", "not current"],
  ])("exported rung renders evidence with %s", (exportEvidence, state, label, detail) => {
    const rung = renderLadder({ ...base, export_evidence: exportEvidence })("exported")
    expect(rung).toHaveAttribute("data-state", state)
    expect(within(rung).getByText(label)).toBeInTheDocument()
    expect(rung).toHaveTextContent(detail)
  })

  it("list rows lacking export evidence say so instead of calling it absent", () => {
    const rung = renderLadder(base)("exported")
    expect(rung).toHaveAttribute("data-state", "not_reported")
    expect(within(rung).getByText("Not reported")).toBeInTheDocument()
    expect(rung).toHaveTextContent("detail view only")
  })

  it("router enforcement is always not confirmed by the router", () => {
    const rung = renderLadder(base)("enforced")
    expect(rung).toHaveAttribute("data-state", "not_reported")
    expect(within(rung).getByText("Not confirmed by the router")).toBeInTheDocument()
    expect(within(rung).getByText("Not confirmed by the router")).toHaveAttribute("data-tone", "neutral")
  })

  it("never renders unsupported as a pass and always renders failed observation as Unknown", () => {
    const rungUnsupported = renderLadder({ ...base, export_evidence: evidence({ status: "unsupported" }) }, { state: "unsupported" })("observed")
    expect(within(rungUnsupported).getByText("Not reported")).toHaveAttribute("data-tone", "neutral")
    expect(within(rungUnsupported).queryByText("Confirmed")).not.toBeInTheDocument()
    cleanup()

    const rungFailed = renderLadder({ ...base, export_evidence: evidence({ status: "error", error: "timeout" }) }, { state: "error" })("observed")
    expect(within(rungFailed).getByText("Unknown")).toHaveAttribute("data-tone", "warning")
    expect(within(rungFailed).queryByText("Confirmed")).not.toBeInTheDocument()
    expect(within(rungFailed).queryByText("Not reported")).not.toBeInTheDocument()
    cleanup()

    const compact = renderLadder({ ...base, export_evidence: evidence({ status: "error" }) }, { state: "error" })
    const exported = compact("exported")
    expect(exported).toHaveAttribute("data-state", "unknown")
    expect(within(exported).getByText("Unknown")).not.toHaveAttribute("data-tone", "success")
  })

  it("compact form shows every rung with a state label", () => {
    render(<EvidenceLadder mitigation={base} compact />)
    const ladder = screen.getByRole("list", { name: "Evidence ladder for 203.0.113.10" })
    expect(within(ladder).getAllByRole("listitem")).toHaveLength(5)
    expect(within(ladder).getByText("Sent to the router")).toBeInTheDocument()
    expect(within(ladder).getByText("Not confirmed by the router")).toBeInTheDocument()
  })
})
