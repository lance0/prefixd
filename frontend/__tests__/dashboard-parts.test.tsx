import { act, render, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { PageHeader } from "@/components/dashboard/page-header"
import { Proof } from "@/components/dashboard/proof"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { TimeLeft } from "@/components/dashboard/time-left"
import type { BlackholeExportEvidence, HealthResponse, LocalFlowSpecRule, Mitigation, RouterEvidence } from "@/lib/api"
import type { RuleState, RuleStateContext } from "@/lib/rule-state"

const NOW = Date.parse("2026-12-22T17:00:00Z")
const at = (seconds: number) => new Date(NOW + seconds * 1000).toISOString()

const rule: Mitigation = {
  mitigation_id: "rule-1", scope_hash: "scope-1", status: "active", customer_id: null, service_id: null, pop: "iad1",
  victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "discard", rate_bps: null, dst_prefix: "203.0.113.10/32",
  protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600), expires_at: at(900), withdrawn_at: null,
  triggering_event_id: "event-1", last_event_id: "event-1", reason: "", acknowledged_at: null, acknowledged_by: null,
  origin_mode: "enforced",
}

const inSpeaker: LocalFlowSpecRule = {
  nlri: { dst_prefix: "203.0.113.10/32", src_prefix: null, protocol: 17, dst_ports: [53] },
  actions: [{ action_type: "discard" }],
}

function context(routes: LocalFlowSpecRule[] = [inSpeaker], page: "live" | "stale" = "live"): RuleStateContext {
  return {
    speakerEvidence: {
      controllerPop: "iad1",
      coversRule: () => true,
      speaker: { state: "ready", read_at: at(-5), observation_scope: "accepted_local_flow_spec_rib", routes, covers: () => true },
    },
    health: undefined,
    freshness: { page, rowsAgeMs: 0 },
    now: NOW,
    formatTime: (value) => new Date(value).toISOString().slice(11, 19),
  }
}

const exported: BlackholeExportEvidence = {
  status: "observed", historical: false, observed_at: at(-9), not_established_peers: [], warning: null, error: null,
  counts: { committed: 1, withheld: 1, pending: 0 },
  peers: [
    { peer_address: "192.0.2.1", disposition: "committed", reason: "", explain_code: "", detail: "", advertised_path_id: 0 },
    { peer_address: "192.0.2.2", disposition: "withheld", reason: "export_policy", explain_code: "", detail: "", advertised_path_id: 0 },
  ],
}

function healthWith({ historical }: { historical: boolean }): HealthResponse {
  return {
    status: "healthy", version: "0.0.0", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 1, database: "connected",
    gobgp: { status: "connected" }, auth_mode: "credentials", bgp_session_up: true,
    speaker: {
      backend: "rustbgpd", capabilities: { rule_reader: true, peer_observer: true },
      flowspec_exports: { historical, observed_at: at(-9), rules: 1, counts: { committed: 1, withheld: 0, pending: 0 }, errors: 0, no_local_route: 0, unexported: [] },
    },
  }
}

const state = (id: RuleState["id"], line: RuleState["line"] = "none", group: RuleState["group"] = "not_confirmed"): RuleState => ({
  id, line, group, problem: null, detail: null,
})

/** The page's clock is the browser's until an answer carries a time. */
function stopClock() {
  beforeEach(() => vi.useFakeTimers({ now: NOW }))
  afterEach(() => vi.useRealTimers())
}

describe("time left", () => {
  stopClock()

  const time = (expiresAt: string, given: RuleState) => render(<TimeLeft state={given} expiresAt={expiresAt} />).container

  it("counts down, with the absolute end behind it", () => {
    const shown = time(at(272), state("held", "held", "held"))
    expect(within(shown).getByRole("timer")).toHaveTextContent("4:32")
    expect(shown.querySelector("time")).toHaveAttribute("datetime", at(272))
    expect(shown.querySelector("time")?.title).toContain("17:04:32")
  })

  it("shows the end instead of a countdown when the page is stale or a removal is pending", () => {
    for (const id of ["stale", "withdrawing", "removal_overdue"] as const) {
      const shown = time(at(272), state(id))
      expect(within(shown).queryByRole("timer")).not.toBeInTheDocument()
      expect(shown).toHaveTextContent("17:04")
    }
  })

  it("shows the date of an end on another day, without a pointer", () => {
    expect(time(at(-86_400), state("ended"))).toHaveTextContent("21 Dec 17:00")
    expect(time(at(7 * 3600), state("withdrawing"))).toHaveTextContent("23 Dec 00:00")
  })

  it("counts down by itself", () => {
    const shown = time(at(272), state("held", "held", "held"))
    act(() => { vi.advanceTimersByTime(2_000) })
    expect(within(shown).getByRole("timer")).toHaveTextContent("4:30")
  })

  it("never turns an unreadable end into a number", () => {
    expect(time("", state("end_unreadable"))).toHaveTextContent(/^Unknown$/)
  })

  it("says how late a rule is that the speaker still holds", () => {
    expect(time(at(-185), state("still_in_speaker", "none", "needs_you"))).toHaveTextContent("3 min late")
  })
})

describe("proof", () => {
  const HELD = "Yes, a matching ruleWho added it is not checked, so the same rule from another program counts too. Seen in: Accepted local FlowSpec RIB."

  const values = (mitigation: Mitigation, given = context()) => {
    const { container } = render(<Proof mitigation={mitigation} context={given} peerName={(address) => address === "192.0.2.1" ? "edge1" : address} />)

    return Object.fromEntries([...container.querySelectorAll("tr")].map((row) => [row.querySelector("th")?.textContent, row.querySelector("td")?.textContent]))
  }

  it("always has all five labels", () => {
    expect(values({ ...rule, export_evidence: exported })).toEqual({
      "Saved by prefixd": "Yes",
      "Accepted by the speaker": "Not recorded",
      "Held by the speaker": HELD,
      "Exported to peers": "1 of 2, edge1",
      "Reported by routers": "Not known",
    })
  })

  it.each([
    ["retained_local_flow_spec_intent", "Retained local FlowSpec intent"], ["accepted_local_flow_spec_rib", "Accepted local FlowSpec RIB"], ["adapter_local_flow_spec", "Adapter-local FlowSpec"],
  ] as const)("says that the same rule from another program counts, and which list it is in (%s)", (observation_scope, name) => {
    const given = context()
    const { speaker } = given.speakerEvidence

    if (speaker.state === "ready") speaker.observation_scope = observation_scope
    expect(values(rule, given)["Held by the speaker"]).toBe(`Yes, a matching ruleWho added it is not checked, so the same rule from another program counts too. Seen in: ${name}.`)
  })

  it("names no list for a blackhole, which is in none", () => {
    const held = values({ ...rule, action_type: "blackhole", export_evidence: exported })["Held by the speaker"]
    expect(held).toBe("Yes, a matching ruleWho added it is not checked, so the same rule from another program counts too.")
  })

  it("adds no such line where nothing was found", () => {
    for (const given of [context([]), context([inSpeaker], "stale")]) expect(values(rule, given)["Held by the speaker"]).not.toContain("another program")
  })

  it("does not infer one line from another", () => {
    expect(values(rule, context([]))).toMatchObject({ "Saved by prefixd": "Yes", "Held by the speaker": "No", "Exported to peers": "Not known" })
    expect(values(rule)).toMatchObject({ "Held by the speaker": HELD, "Exported to peers": "Not known" })
  })

  it("sent nothing in dry run, whatever the speaker list holds", () => {
    const shown = values({ ...rule, origin_mode: "dry-run", export_evidence: exported })

    for (const label of ["Accepted by the speaker", "Held by the speaker", "Exported to peers", "Reported by routers"]) expect(shown[label]).toBe("Nothing was sent; this is a dry run")
  })

  it.each([
    [{ historical: true }, "Read earlier; unknown now"],
    [{ status: "error" }, "Could not be read"],
    [{ status: "unsupported" }, "Not reported by this speaker"],
    [{ status: "not_observed" }, "Not read yet"],
    [{ status: "no_local_route" }, "None. The speaker does not hold the rule."],
    [{ peers: [] }, "None"],
  ] satisfies [Partial<BlackholeExportEvidence>, string][])("tells apart export evidence %j", (change, expected) => {
    expect(values({ ...rule, export_evidence: { ...exported, ...change } })["Exported to peers"]).toBe(expected)
  })

  it("calls the exports earlier once health says that a session changed since, in both directions", () => {
    const given = { ...context(), health: healthWith({ historical: true }) }

    for (const evidence of [exported, { ...exported, peers: [] }, { ...exported, status: "no_local_route" as const }]) {
      expect(values({ ...rule, export_evidence: evidence }, given)["Exported to peers"]).toBe("Read earlier; unknown now")
    }

    expect(values({ ...rule, export_evidence: exported }, { ...context(), health: healthWith({ historical: false }) })["Exported to peers"]).toBe("1 of 2, edge1")
  })

  it("calls the exports earlier while the speaker does not answer", () => {
    const silent: HealthResponse = { ...healthWith({ historical: false }), gobgp: { status: "error" } }
    const base = context()
    const given = { ...base, speakerEvidence: { ...base.speakerEvidence, speaker: { state: "error" as const }, lastReadAt: at(-40) }, health: silent }
    expect(values({ ...rule, export_evidence: exported }, given)).toMatchObject({ "Held by the speaker": "Could not be read", "Exported to peers": "Read earlier; unknown now" })
  })

  it("names the time of the export read", () => {
    render(<Proof mitigation={{ ...rule, export_evidence: exported }} context={context()} />)
    expect(screen.getByRole("row", { name: /^Exported to peers/ })).toHaveTextContent("16:59:51 UTC")
  })

  it("does not say yes or no from an old speaker read", () => {
    for (const routes of [[inSpeaker], []]) expect(values(rule, { ...context(routes), now: NOW + 71_000 })["Held by the speaker"]).toBe("Checking")
  })

  it("does not invent an answer that was lost", () => {
    expect(values({ ...rule, announcement_outcome: "unconfirmed" })["Accepted by the speaker"]).toBe("Not confirmed")
  })

  it("does not present earlier evidence as current on a stale page", () => {
    const shown = values({ ...rule, export_evidence: exported }, context([inSpeaker], "stale"))
    expect(shown["Held by the speaker"]).toBe("Read earlier; unknown now")
    expect(shown["Exported to peers"]).toBe("Read earlier; unknown now")
  })

  it("does not check a rule that has ended", () => {
    const shown = values({ ...rule, status: "withdrawn", export_evidence: exported })
    expect(shown["Held by the speaker"]).toBe("Not checked. This rule is not active.")
    expect(shown["Exported to peers"]).toBe("Not checked. This rule is not active.")
  })

  const seen: RouterEvidence = { peer_address: "192.0.2.1", state: "matching", reason: null, router: "edge-1", version: "25.4R1.12", version_tested: true, read_at: at(-9) }
  const routers = (evidence: Partial<RouterEvidence>[], change: Partial<Mitigation> = {}, given = context()) => {
    const { container, unmount } = render(<Proof mitigation={{ ...rule, router_evidence: evidence.map((one) => ({ ...seen, ...one })), ...change }} context={given} peerName={() => "the edge"} />)
    const lines = [...container.querySelectorAll("tr")].flatMap((row) => row.querySelector("th")?.textContent === "Reported by routers" ? [row.querySelector("td")?.textContent] : [])
    unmount()

    return lines
  }

  it.each([
    [{}, {}, "edge-1 reports a matching ruleDoes not prove that traffic is dropped."],
    [{}, { action_type: "police", rate_bps: 5_000_000 }, "edge-1 reports a matching limit of 5\u00a0MbpsMore can pass in total."],
    [{ version: "25.2R1.8-EVO", version_tested: false }, {}, "edge-1 reports a matching ruleDoes not prove that traffic is dropped. Junos 25.2R1.8-EVO was not tested with prefixd."],
    [{ state: "adding" }, {}, "edge-1 is still adding it"],
    [{ state: "refused" }, {}, "edge-1 refused it: import policy"],
    [{ state: "not_seen" }, {}, "Not seen in the latest read of edge-1"],
    [{ state: "unknown", reason: "expired" }, {}, "Unknown for edge-1. The latest report is too old. Check the reader."],
    [{ state: "unknown", reason: "unusable_report", router: null }, {}, "Unknown for the edge. A router report file cannot be used."],
    [{ state: "unknown", reason: "from_a_newer_controller" }, {}, "Unknown for edge-1. The reason is not known to this page."],
    [{ state: "not_checked", reason: "rule_kind" }, {}, "Not checked on edge-1. This kind of rule is not compared yet."],
    [{ state: "not_checked", reason: "no_report", router: null }, {}, "Not checked. There is no router report for this rule."],
  ] satisfies [Partial<RouterEvidence>, Partial<Mitigation>, string][])("says what a router reports: %j %j", (evidence, change, expected) => {
    const [line] = routers([evidence], change)
    expect(line).toBe(expected)
    expect(line).not.toMatch(/appl|working|block/i)
  })

  it("has one line per router", () => {
    expect(routers([{}, { state: "not_checked", reason: "no_report", router: null }])).toEqual([
      "edge-1 reports a matching ruleDoes not prove that traffic is dropped.",
      "Not checked on the edge. It has no report.",
    ])
  })

  it("claims nothing for a rule on its way out, without an export or on a stale page", () => {
    const pending = { requested_at: at(-9) } as Mitigation["withdrawal_pending"]
    expect(routers([{}], { withdrawal_pending: pending })).toEqual(["Not checked. This rule is being removed."])
    expect(routers([])).toEqual(["Not checked. No current export to a router is known."])
    expect(routers([{}], { status: "withdrawn" })).toEqual(["Not checked. This rule is not active."])
    expect(routers([{}], { origin_mode: "dry-run" })).toEqual(["Nothing was sent; this is a dry run"])
  })

  it("is as old as the exports that it rests on", () => {
    const earlier = ["Read earlier; unknown now"]
    const unreported: Partial<RouterEvidence> = { state: "not_checked", reason: "no_report", router: null }
    const pending = { requested_at: at(-9) } as Mitigation["withdrawal_pending"]
    const base = context()
    const stale = context([inSpeaker], "stale")
    const silent = { ...base, speakerEvidence: { ...base.speakerEvidence, speaker: { state: "error" as const }, lastReadAt: at(-40) }, health: { ...healthWith({ historical: false }), gobgp: { status: "error" } } as HealthResponse }
    const restarted = { ...base, health: healthWith({ historical: true }) }

    for (const given of [silent, restarted, stale]) {
      expect(values({ ...rule, export_evidence: exported, router_evidence: [seen] }, given)).toMatchObject({ "Exported to peers": earlier[0], "Reported by routers": earlier[0] })
      expect(routers([unreported], { export_evidence: exported }, given)).toEqual(earlier)
    }

    expect(routers([{}], { export_evidence: { ...exported, historical: true } })).toEqual(earlier)
    expect(routers([{}], { export_evidence: { ...exported, status: "error" } })).toEqual(earlier)
    expect(routers([], {}, stale)).toEqual(earlier)
    expect(routers([], { withdrawal_pending: pending }, stale)).toEqual(earlier)
    // Nothing was read before, so nothing is from earlier.
    expect(routers([], {}, silent)).toEqual(["Not checked. No current export to a router is known."])
    expect(routers([{}], { export_evidence: exported }, { ...base, health: healthWith({ historical: false }) })).toEqual(["edge-1 reports a matching ruleDoes not prove that traffic is dropped."])
  })
})

describe("headings and states", () => {
  it("has one page title", () => {
    render(<PageHeader title="1 address needs you" note="2 rules active." />)
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 address needs you")
  })

  it("keeps failed, stale and loading apart", () => {
    const retry = vi.fn()
    render(<><ErrorState title="The rules could not be loaded." onRetry={retry} /><StaleState title="The reports could not be refreshed." readAt={null} onRetry={retry} /><LoadingRows label="Loading rules" /></>)
    expect(screen.getByRole("alert")).toHaveTextContent("The rules could not be loaded.")
    expect(screen.getByText("The reports could not be refreshed.").parentElement).toHaveTextContent("What you see is from an earlier read.")
    // Announced at once, although the rows stay hidden for the first 300 ms.
    expect(screen.getByRole("status", { name: "Loading rules" })).toBeInTheDocument()
    screen.getAllByRole("button", { name: "Retry" }).forEach((button) => button.click())
    expect(retry).toHaveBeenCalledTimes(2)
  })
})
