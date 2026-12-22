import { act, render, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { Group } from "@/components/dashboard/group"
import { LifeAxis, LifeLine, TimeLeft } from "@/components/dashboard/life-line"
import { PageHeader } from "@/components/dashboard/page-header"
import { Proof } from "@/components/dashboard/proof"
import { AddressCell, Cell, ReportCell, Row, RowTable, RuleWhyCell, type Column } from "@/components/dashboard/row"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import type { BlackholeExportEvidence, HealthResponse, LocalFlowSpecRule, Mitigation } from "@/lib/api"
import { SCALES } from "@/lib/rule-scale"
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

const columns: Column[] = [{ label: "Address", span: 2 }, { label: "Rule", span: 3 }]

describe("row", () => {
  it("is a table with one link per rule, and keeps hidden headers for screen readers", () => {
    render(
      <RowTable label="Needs you" columns={columns} hideHeader>
        <Row kind="live">
          <AddressCell address="203.0.113.10" href="/mitigations/rule-1" />
          <Cell span={3} slot="rule">Drop UDP port 53</Cell>
          <ReportCell size="Size not loaded" />
        </Row>
      </RowTable>,
    )
    const table = screen.getByRole("table", { name: "Needs you" })
    expect(within(table).getAllByRole("columnheader")).toHaveLength(2)
    expect(within(table).getAllByRole("link")).toHaveLength(1)
    expect(screen.getByRole("link", { name: "203.0.113.10" })).toHaveAttribute("href", "/mitigations/rule-1")
    expect(screen.getByRole("cell", { name: "Size not loaded" })).toBeInTheDocument()
  })

  it("replaces the link with a named checkbox while selecting", () => {
    const onChange = vi.fn()
    render(<AddressCell address="203.0.113.10" href="/x" selection={{ checked: false, label: "Select 203.0.113.10, Drop UDP port 53", onChange }} />)
    expect(screen.queryByRole("link")).not.toBeInTheDocument()
    screen.getByRole("checkbox", { name: "Select 203.0.113.10, Drop UDP port 53" }).click()
    expect(onChange).toHaveBeenCalledExactlyOnceWith(true)
  })

  it("says nothing more about a rule without a problem or detail", () => {
    const { container, rerender } = render(<RuleWhyCell state={state("held", "held", "held")} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<RuleWhyCell state={{ ...state("missing", "broken", "needs_you"), problem: "Missing from the speaker.", detail: "Assume the traffic still arrives." }} />)
    expect(screen.getByText("Missing from the speaker.")).toHaveClass("text-act")
    expect(container).toHaveTextContent("Missing from the speaker. Assume the traffic still arrives.")
  })
})

describe("life line", () => {
  stopClock()

  const line = (expiresAt: string, given: RuleState) =>
    render(<LifeLine state={given} expiresAt={expiresAt} scale={SCALES[0]} />).container.querySelector("[data-slot=life-line]")

  it("is as long as the time left on the scale, in the kind of the state", () => {
    const held = line(at(900), state("held", "held", "held"))
    expect(held).toHaveStyle({ "--left": "50%" })
    expect(held).toHaveAttribute("data-line", "held")
    expect(held).toHaveAttribute("aria-hidden", "true")
  })

  it("is absent without a usable end, or when the state has no line", () => {
    expect(line("", state("held", "held", "held"))).toBeNull()
    expect(line(at(-1), state("held", "held", "held"))).toBeNull()
    expect(line(at(900), state("withdrawing"))).toBeNull()
  })

  it("keeps the axis out of the accessibility tree, since every row says its time", () => {
    const { container } = render(<LifeAxis scale={SCALES[0]} />)
    expect(container.firstElementChild).toHaveAttribute("aria-hidden", "true")
    expect(container).toHaveTextContent("now10 min20 min30 min")
  })
})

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
    act(() => vi.advanceTimersByTime(2_000))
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
  const values = (mitigation: Mitigation, given = context()) => {
    const { container } = render(<Proof mitigation={mitigation} context={given} peerName={(address) => address === "192.0.2.1" ? "edge1" : address} />)

    return Object.fromEntries([...container.querySelectorAll("tr")].map((row) => [row.querySelector("th")?.textContent, row.querySelector("td")?.textContent]))
  }

  it("always has all five lines and never claims that routers apply the rule", () => {
    expect(values({ ...rule, export_evidence: exported })).toEqual({
      "Saved by prefixd": "Yes",
      "Accepted by the speaker": "Not recorded",
      "Held by the speaker": "Yes, a matching rule",
      "Exported to peers": "1 of 2, edge1",
      "Applied by routers": "Unknown. Routers do not report it.",
    })
  })

  it("does not infer one line from another", () => {
    expect(values(rule, context([]))).toMatchObject({ "Saved by prefixd": "Yes", "Held by the speaker": "No", "Exported to peers": "Not known" })
    expect(values(rule)).toMatchObject({ "Held by the speaker": "Yes, a matching rule", "Exported to peers": "Not known" })
  })

  it("sent nothing in dry run, whatever the speaker list holds", () => {
    const shown = values({ ...rule, origin_mode: "dry-run", export_evidence: exported })

    for (const label of ["Accepted by the speaker", "Held by the speaker", "Exported to peers"]) expect(shown[label]).toBe("Nothing was sent; this is a dry run")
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
})

describe("headings and states", () => {
  it("has one page title and a heading per group", () => {
    render(<><PageHeader title="1 address needs you" note="2 rules active." /><Group title="Needs you" note="Could not be read." noteTone="wait">rows</Group></>)
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("1 address needs you")
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(/^Needs you$/)
    expect(screen.getByText("Could not be read.")).toHaveClass("text-wait")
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
