import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, describe, expect, it, onTestFinished, vi } from "vitest"
import { buildEvidenceLadder, EvidenceLadder, mitigationRouterNote, routeTargetKey, speakerInventoryFromQuery, speakerRuleMatchesMitigation, type SpeakerInventoryEvidence } from "@/components/dashboard/evidence-ladder"
import { ApiError, type BlackholeExportEvidence, type LocalFlowSpecRule, type Mitigation, type SpeakerRoutesResponse } from "@/lib/api"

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

const CONTROLLER_POP = "iad1"
const coversAll = () => true
const createdAt = Date.parse(base.created_at)
const readAt = (offset: number) => new Date(createdAt + offset).toISOString()
const read_at = readAt(8_000)

function renderLadder(mitigation: Mitigation, speaker?: SpeakerInventoryEvidence, controllerPop: string | null = CONTROLLER_POP) {
  render(<EvidenceLadder mitigation={mitigation} speaker={speaker} controllerPop={controllerPop} />)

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

  it("ignores the owner, so a match claims only that a rule with the same match and action is present", () => {
    expect(speakerRuleMatchesMitigation({ ...localRule, owner: "another-injector" }, base)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...localRule, owner: undefined }, base)).toBe(true)
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "accepted_local_flow_spec_rib", routes: [{ ...localRule, owner: "another-injector" }], covers: coversAll }
    const ladder = renderLadder(base, ready)
    expect(ladder("observed")).toHaveTextContent("a rule with the same match and action is present (owner not checked)")
    expect(ladder("sent")).toHaveAttribute("data-state", "not_reported")
  })

  it("describes stored intent, never delivery, and names dry runs", () => {
    expect(mitigationRouterNote({ status: "active", origin_mode: "enforced" })).toBe("active intent; not confirmed by the router")
    expect(mitigationRouterNote({ status: "escalated", origin_mode: "enforced" })).toBe("active intent; not confirmed by the router")
    expect(mitigationRouterNote({ status: "active", origin_mode: "dry-run" })).toBe("dry run; nothing sent")
    expect(mitigationRouterNote({ status: "withdrawn", origin_mode: "enforced" })).toBeNull()
    expect(mitigationRouterNote({ status: "active", origin_mode: null })).toBeNull()

    for (const status of ["active", "escalated", "pending", "withdrawn"] as const) {
      for (const origin_mode of ["enforced", "dry-run", null] as const) {
        expect(mitigationRouterNote({ status, origin_mode }) ?? "").not.toMatch(/sent to/i)
      }
    }
  })

  it("compares route targets by their wire identity, as the backend does", () => {
    expect(routeTargetKey("65536:9")).toBe(routeTargetKey("1.0:9"))
    expect(routeTargetKey("65000:9")).not.toBe(routeTargetKey("0.65000:9"))
    expect(routeTargetKey("192.0.2.1:9")).not.toBe(routeTargetKey("1.0:9"))

    for (const invalid of ["", "65000", "192.0.2.1:65536", "65536:65536", "65536.0:9", "1.2.3:9"]) {
      expect(routeTargetKey(invalid)).toBe(`raw:${invalid}`)
    }

    const scoped = { ...base, vpn_scope: { name: "blue", identity: { family: "ipv4" as const, rd: "65000:1" }, route_targets: ["65536:9"] } }
    const rule = { ...localRule, nlri: { ...localRule.nlri, scope: { family: "ipv4" as const, rd: "65000:1" } }, route_targets: ["1.0:9"] }
    expect(speakerRuleMatchesMitigation(rule, scoped)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...rule, route_targets: ["1.0:10"] }, scoped)).toBe(false)
    expect(speakerRuleMatchesMitigation({ ...rule, route_targets: ["0.65536:9"] }, scoped)).toBe(false)
  })

  it("compares prefixes in canonical form, as the backend does", () => {
    const v6 = { ...base, victim_ip: "2001:db8::1", dst_prefix: "2001:db8::1/128" }
    const rule = { ...localRule, nlri: { ...localRule.nlri, dst_prefix: "2001:0DB8:0:0:0:0:0:1/128" } }
    expect(speakerRuleMatchesMitigation(rule, v6)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...rule, nlri: { ...rule.nlri, dst_prefix: "2001:db8::2/128" } }, v6)).toBe(false)
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [rule], covers: coversAll }
    expect(renderLadder(v6, ready)("observed")).toHaveAttribute("data-state", "confirmed")
    cleanup()

    const sourceOnly = { ...base, dst_prefix: "", src_prefix: "198.51.100.0/24" }
    const sourceRule = { ...localRule, nlri: { ...localRule.nlri, dst_prefix: "", src_prefix: "198.51.100.0/24" } }
    expect(speakerRuleMatchesMitigation(sourceRule, sourceOnly)).toBe(true)
    expect(speakerRuleMatchesMitigation({ ...sourceRule, nlri: { ...sourceRule.nlri, dst_prefix: "203.0.113.10/32" } }, sourceOnly)).toBe(false)
  })

  it("shows retained observations as Unknown after the row's refresh failed", () => {
    const committed = evidence({ peers: [{ peer_address: "192.0.2.1", disposition: "committed", reason: "", explain_code: "", detail: "", advertised_path_id: 0 }], counts: { committed: 1, withheld: 0, pending: 0 } })
    const blackhole = { ...base, action_type: "blackhole" as const, export_evidence: committed }
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [localRule], covers: coversAll }

    for (const [mitigation, rungs] of [[blackhole, ["observed", "exported"]], [base, ["observed"]]] as const) {
      render(<EvidenceLadder mitigation={mitigation} speaker={ready} controllerPop="iad1" refreshFailed />)

      for (const id of rungs) {
        const rung = document.querySelector<HTMLElement>(`[data-rung="${id}"]`)!
        expect(rung).toHaveAttribute("data-state", "unknown")
        expect(rung).toHaveTextContent("The last refresh failed; this retained observation is not current.")
        expect(within(rung).queryByText(/Confirmed|Committed/)).not.toBeInTheDocument()
      }

      cleanup()
    }

    render(<EvidenceLadder mitigation={{ ...base, origin_mode: "dry-run" }} speaker={ready} controllerPop="iad1" refreshFailed />)
    expect(document.querySelector('[data-rung="observed"]')).toHaveAttribute("data-state", "not_yet")
  })

  it.each([
    [{ state: "loading" }],
    [{ state: "error" }],
    [{ state: "unsupported" }],
  ] as const)("a blackhole's own export evidence wins over a FlowSpec inventory in state %o", (speaker) => {
    const rung = renderLadder({ ...base, action_type: "blackhole", export_evidence: evidence({ status: "observed" }) }, speaker)("observed")
    expect(rung).toHaveAttribute("data-state", "confirmed")
    expect(rung).toHaveTextContent("holds a local route")
  })
})

describe("speaker inventory query state", () => {
  const data: SpeakerRoutesResponse = { backend: "rustbgpd", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [localRule] }

  it("reports a failed refresh as an error even while SWR keeps stale data", () => {
    const error = new ApiError(502, JSON.stringify({ code: "speaker_observation_failed", error: "speaker read failed" }))

    expect(speakerInventoryFromQuery({ data, error }, coversAll)).toEqual({ state: "error" })
    const rung = renderLadder(base, speakerInventoryFromQuery({ data, error }, coversAll))("observed")
    expect(rung).toHaveAttribute("data-state", "unknown")
    expect(within(rung).queryByText("Confirmed")).not.toBeInTheDocument()
  })

  it("reports the coded 501 as unsupported", () => {
    const error = new ApiError(501, JSON.stringify({ code: "speaker_observation_unsupported", error: "not supported" }))

    expect(speakerInventoryFromQuery({ error }, coversAll)).toEqual({ state: "unsupported" })
    expect(speakerInventoryFromQuery({ data, error }, coversAll)).toEqual({ state: "unsupported" })
  })

  it("does not treat 501 without the observation code as unsupported", () => {
    for (const body of [
      "not supported",
      JSON.stringify({ error: "not supported" }),
      JSON.stringify({ code: "speaker_observation_failed", error: "not supported" }),
    ]) {
      expect(speakerInventoryFromQuery({ error: new ApiError(501, body) }, coversAll)).toEqual({ state: "error" })
    }
  })

  it("reports a refused read (403) as a failed read, so the rung is Unknown", () => {
    const error = new ApiError(403, JSON.stringify({ code: "forbidden", error: "forbidden" }))

    expect(speakerInventoryFromQuery({ data, error }, coversAll)).toEqual({ state: "error" })
    expect(renderLadder(base, speakerInventoryFromQuery({ error }, coversAll))("observed")).toHaveAttribute("data-state", "unknown")
  })

  it("uses fresh data only when there is no error", () => {
    expect(speakerInventoryFromQuery({}, coversAll)).toEqual({ state: "loading" })
    expect(speakerInventoryFromQuery({ data }, coversAll)).toEqual({ state: "ready", read_at, observation_scope: data.observation_scope, routes: data.routes, covers: coversAll })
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
    [{ origin_mode: "enforced" as const }, "not_reported", "Not reported", "Active intent; RPC acceptance is not recorded"],
    [{ origin_mode: "dry-run" as const }, "not_yet", "Not yet", "Dry run"],
    [{ status: "pending" as const }, "not_yet", "Not yet", "Admission has not completed"],
    [{ announcement_outcome: "unconfirmed" as const }, "unknown", "Unknown", "did not confirm"],
    [{ origin_mode: null }, "unknown", "Unknown", "Admission mode is unknown"],
    [{ status: "withdrawn" as const }, "not_reported", "Not reported", "historical row"],
  ])("sent rung renders %o as %s", (override, state, label, detail) => {
    const rung = renderLadder({ ...base, ...override })( "sent")
    expect(rung).toHaveAttribute("data-state", state)
    expect(within(rung).getByText(label)).toBeInTheDocument()
    expect(rung).toHaveTextContent(detail)
  })

  it("never confirms the sent rung for an active enforced row without an inventory match", () => {
    const speakers: (SpeakerInventoryEvidence | undefined)[] = [
      undefined,
      { state: "loading" },
      { state: "unsupported" },
      { state: "error" },
      { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [], covers: coversAll },
    ]

    for (const speaker of speakers) {
      const rung = renderLadder(base, speaker)("sent")
      expect(rung).toHaveAttribute("data-state", "not_reported")
      expect(rung).toHaveTextContent("Active intent; RPC acceptance is not recorded.")
      expect(within(rung).queryByText("Confirmed")).not.toBeInTheDocument()
      cleanup()
    }
  })

  it.each([
    "retained_local_flow_spec_intent",
    "accepted_local_flow_spec_rib",
    "adapter_local_flow_spec",
  ] as const)("keeps the sent rung Not reported when the %s inventory matches, since a match does not check the owner", (scope) => {
    const ladder = renderLadder(base, { state: "ready", read_at, observation_scope: scope, routes: [localRule], covers: coversAll })
    expect(ladder("observed")).toHaveAttribute("data-state", "confirmed")
    expect(ladder("sent")).toHaveAttribute("data-state", "not_reported")
    expect(ladder("sent")).toHaveTextContent("Active intent; RPC acceptance is not recorded.")
    expect(within(ladder("sent")).queryByText("Confirmed")).not.toBeInTheDocument()
  })

  it.each([
    ["a match", [localRule]],
    ["a miss", []],
  ])("a read that does not cover the row's current version reads Not yet on %s", (_, routes) => {
    const stale: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes, covers: () => false }
    const rung = renderLadder(base, stale)("observed")
    expect(rung).toHaveAttribute("data-state", "not_yet")
    expect(within(rung).getByText("Not yet")).toHaveAttribute("data-tone", "neutral")
    expect(rung).toHaveTextContent("The last speaker read predates this row's current version.")
    cleanup()

    const fresh = renderLadder(base, { ...stale, covers: coversAll })("observed")
    expect(fresh).toHaveAttribute("data-state", routes.length ? "confirmed" : "failed")
  })

  function miss(offset: number) {
    const data: SpeakerRoutesResponse = {
      backend: "rustbgpd", observation_scope: "retained_local_flow_spec_intent", routes: [], read_at: readAt(offset),
    }

    return speakerInventoryFromQuery({ data }, coversAll)
  }

  it("keeps the same early miss Not yet across a detail tick until a new read", () => {
    const now = vi.spyOn(Date, "now").mockReturnValue(createdAt + 500)
    onTestFinished(() => { now.mockRestore() })
    const early = miss(500)
    const ladder = (speaker: SpeakerInventoryEvidence) => <EvidenceLadder mitigation={base} speaker={speaker} controllerPop={CONTROLLER_POP} />
    const view = render(ladder(early))
    const observed = () => view.container.querySelector('[data-rung="observed"]')

    expect(observed()).toHaveAttribute("data-state", "not_yet")
    now.mockReturnValue(createdAt + 15_000)
    view.rerender(ladder(early))
    expect(observed()).toHaveAttribute("data-state", "not_yet")
    expect(observed()).toHaveTextContent("in flight")
    view.rerender(ladder(miss(30_000)))
    expect(observed()).toHaveAttribute("data-state", "failed")
  })

  it.each([
    [0, 600_000, "not_yet"],
    [500, -600_000, "not_yet"],
    [5_000, 500, "not_yet"],
    [7_999, 600_000, "not_yet"],
    [8_000, 500, "failed"],
    [8_001, 500, "failed"],
    [-1, 500, "failed"],
  ] as const)("judges a miss at server offset %i ms with browser offset %i ms", (offset, browserOffset, state) => {
    const now = vi.spyOn(Date, "now").mockReturnValue(createdAt + browserOffset)
    onTestFinished(() => { now.mockRestore() })
    const ladder = buildEvidenceLadder(base, { speaker: miss(offset), controllerPop: CONTROLLER_POP })
    expect(ladder.find((rung) => rung.id === "observed")?.state).toBe(state)
  })

  it("times a miss from creation, so repeated TTL extensions do not hold it at Not yet", () => {
    for (const extendedAfter of [60_000, 120_000, 180_000]) {
      const extended = { ...base, updated_at: new Date(createdAt + extendedAfter).toISOString() }
      const ladder = buildEvidenceLadder(extended, { speaker: miss(extendedAfter + 500), controllerPop: CONTROLLER_POP })
      expect(ladder.find((rung) => rung.id === "observed")?.state).toBe("failed")
    }
  })

  describe("speaker inventory applies only to live enforced rows on this controller's POP", () => {
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [localRule], covers: coversAll }
    const empty: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [], covers: coversAll }

    it.each(["withdrawn", "expired", "rejected"] as const)("a %s row is not reported even when a live rule has the same match", (status) => {
      const ladder = renderLadder({ ...base, status }, ready)
      expect(ladder("observed")).toHaveAttribute("data-state", "not_reported")
      expect(ladder("observed")).toHaveTextContent("no longer live")
      expect(ladder("sent")).not.toHaveAttribute("data-state", "confirmed")
    })

    it("a row from another POP is not reported, with the reason", () => {
      const ladder = renderLadder({ ...base, pop: "fra1" }, ready)
      expect(ladder("observed")).toHaveAttribute("data-state", "not_reported")
      expect(ladder("observed")).toHaveTextContent("This row belongs to POP fra1; the speaker inventory shown is this controller's (POP iad1).")
      expect(ladder("sent")).toHaveAttribute("data-state", "not_reported")
      cleanup()

      expect(renderLadder({ ...base, pop: "fra1" }, empty)("observed")).toHaveAttribute("data-state", "not_reported")
    })

    it("a loading controller POP reads Not yet", () => {
      render(<EvidenceLadder mitigation={base} speaker={ready} controllerPop={undefined} />)
      const rung = document.querySelector<HTMLElement>('[data-rung="observed"]')!
      expect(rung).toHaveAttribute("data-state", "not_yet")
      expect(rung).toHaveTextContent("This controller's POP is loading.")
    })

    it("an unknown controller POP is not reported", () => {
      const ladder = renderLadder(base, ready, null)
      expect(ladder("observed")).toHaveAttribute("data-state", "not_reported")
      expect(ladder("observed")).toHaveTextContent("POP is unknown")
      expect(ladder("sent")).toHaveAttribute("data-state", "not_reported")
    })

    it.each([
      ["dry-run", { origin_mode: "dry-run" as const }, "Dry run"],
      ["pending", { status: "pending" as const }, "Admission has not completed"],
    ])("a %s row reads Not yet whether or not the inventory matches", (_, override, detail) => {
      for (const speaker of [ready, empty]) {
        const rung = renderLadder({ ...base, ...override }, speaker)("observed")
        expect(rung).toHaveAttribute("data-state", "not_yet")
        expect(within(rung).getByText("Not yet")).toHaveAttribute("data-tone", "neutral")
        expect(rung).toHaveTextContent(detail)
        cleanup()
      }
    })
  })

  const observedCases: [SpeakerInventoryEvidence, string, string, string][] = [
    [{ state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [localRule], covers: coversAll }, "confirmed", "Confirmed", "In retained local FlowSpec intent, a rule with the same match and action is present (owner not checked)"],
    [{ state: "ready", read_at, observation_scope: "accepted_local_flow_spec_rib", routes: [], covers: coversAll }, "failed", "Failed", "Not present"],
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
    const ready: SpeakerInventoryEvidence = { state: "ready", read_at, observation_scope: "retained_local_flow_spec_intent", routes: [localRule], covers: coversAll }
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
    [evidence({ status: "observed", peers: [{ peer_address: "192.0.2.1", disposition: "committed", reason: "", explain_code: "", detail: "", advertised_path_id: 0 }], counts: { committed: 1, withheld: 0, pending: 0 } }), "confirmed", "Committed to peer (Adj-RIB-Out)", "can be a route reflector"],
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

  it("compact form shows every rung with a state label and a screen-reader detail", () => {
    render(<EvidenceLadder mitigation={base} compact />)
    const trigger = screen.getByRole("button", { name: /^Evidence for 203\.0\.113\.10:\s*Intent:\s*Confirmed\s*Sent:\s*Not reported\s*Seen:\s*Not reported\s*Exported:\s*Not reported\s*Router:\s*Not confirmed by the router$/ })
    expect(trigger.querySelectorAll("[data-rung]")).toHaveLength(5)
    expect(screen.queryByText("Sent to the router")).not.toBeInTheDocument()
    expect(within(trigger).getByText("Not confirmed by the router")).toBeInTheDocument()
    expect(screen.getByText("Sent to speaker (RPC accepted): Active intent; RPC acceptance is not recorded.").closest("ul")).toHaveClass("sr-only")
  })

  it("gives each compact ladder one tab stop whose tooltip explains every rung, and keeps the row from navigating", async () => {
    // Radix positions the tooltip with ResizeObserver, which jsdom lacks.
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
    onTestFinished(() => { vi.unstubAllGlobals() })
    const rowClick = vi.fn()
    const rowKey = vi.fn()
    render(
      <table><tbody><tr onClick={rowClick} onKeyDown={rowKey}><td>
        <EvidenceLadder mitigation={base} speaker={{ state: "error" }} controllerPop="iad1" compact />
      </td></tr></tbody></table>,
    )
    const row = screen.getByRole("row")
    const tabStops = row.querySelectorAll('button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])')
    expect(tabStops).toHaveLength(1)
    const trigger = within(row).getByRole("button", { name: /^Evidence for 203\.0\.113\.10:.*Seen:\s*Unknown/ })
    expect(tabStops[0]).toBe(trigger)
    expect(trigger).toHaveClass("focus-visible:ring-2")

    await act(async () => { trigger.focus() })
    expect(trigger).toHaveFocus()
    const tooltip = screen.getByRole("tooltip")

    for (const rung of buildEvidenceLadder(base, { speaker: { state: "error" }, controllerPop: "iad1" })) {
      expect(tooltip).toHaveTextContent(`${rung.label}: ${rung.detail}`)
    }

    expect(tooltip).toHaveTextContent("Seen in speaker RIB: Local speaker inventory read failed; route state is unknown.")

    // A browser activates a focused button with Enter (keydown) or Space (keyup) by firing a click.
    fireEvent.keyDown(trigger, { key: "Enter" })
    fireEvent.click(trigger)
    fireEvent.keyDown(trigger, { key: " " })
    fireEvent.keyUp(trigger, { key: " " })
    fireEvent.click(trigger)
    expect(rowClick).not.toHaveBeenCalled()
    expect(rowKey).not.toHaveBeenCalled()
  })

  it("marks a retained pending export Unknown after a failed refresh, but keeps a dry run Not yet", () => {
    const pending = { ...base, export_evidence: evidence({ status: "observed", counts: { committed: 0, withheld: 0, pending: 1 } }) }
    expect(renderLadder(pending)("exported")).toHaveAttribute("data-state", "not_yet")
    cleanup()

    render(<EvidenceLadder mitigation={pending} controllerPop="iad1" refreshFailed />)
    const exported = document.querySelector<HTMLElement>('[data-rung="exported"]')!
    expect(exported).toHaveAttribute("data-state", "unknown")
    expect(exported).toHaveTextContent("The last refresh failed; this retained observation is not current.")
    expect(exported).not.toHaveTextContent("pending toward Established peers")
    cleanup()

    const notObserved = { ...base, action_type: "blackhole" as const, export_evidence: evidence({ status: "not_observed", observed_at: null }) }
    render(<EvidenceLadder mitigation={notObserved} speaker={{ state: "error" }} controllerPop="iad1" refreshFailed />)
    expect(document.querySelector('[data-rung="observed"]')).toHaveAttribute("data-state", "unknown")
    cleanup()

    render(<EvidenceLadder mitigation={{ ...base, origin_mode: "dry-run" }} controllerPop="iad1" refreshFailed />)
    expect(document.querySelector('[data-rung="exported"]')).toHaveAttribute("data-state", "not_yet")
  })
})
