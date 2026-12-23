import { Suspense } from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { NowProvider } from "@/components/dashboard/now-provider"
import { DISPOSITION, ExportEvidence } from "@/components/dashboard/export-evidence"
import { TimeZoneProvider, TIME_ZONE_STORAGE_KEY, useTimeZone } from "@/components/time-zone-provider"
import { WebSocketProvider } from "@/components/websocket-provider"
import type { BlackholeExportEvidence, Mitigation, PeerExport } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const observedAt = "2026-10-20T12:00:00Z"

function peer(peer_address: string, disposition: PeerExport["disposition"], reason = "", explain_code = "", detail = ""): PeerExport {
  return { peer_address, disposition, reason, explain_code, detail, advertised_path_id: 0 }
}

function evidence(overrides: Partial<BlackholeExportEvidence>): BlackholeExportEvidence {
  return {
    status: "observed",
    historical: false,
    observed_at: observedAt,
    peers: [],
    not_established_peers: [],
    counts: { committed: 0, withheld: 0, pending: 0 },
    warning: null,
    error: null,
    ...overrides,
  }
}

const mixed = evidence({
  peers: [
    peer("192.0.2.10", "committed"),
    peer("192.0.2.11", "withheld", "export_policy", "policy_denied", "export policy \"rtbh-out\" denied this route"),
    peer("2001:db8::12", "pending", "not_yet_committed"),
  ],
  not_established_peers: [{ peer_address: "192.0.2.13", state: "active" }],
  counts: { committed: 1, withheld: 1, pending: 1 },
})

/** The part on the screen, the tone of its first line and one line per peer with its tone. */
function section() {
  const region = screen.getByRole("region", { name: "Export to peers" })

  return {
    region,
    tone: region.querySelector("svg[data-tone]")?.getAttribute("data-tone"),
    peers: within(region).queryAllByRole("listitem").map((item) => [item.querySelector("[data-tone]")?.getAttribute("data-tone"), item.textContent]),
  }
}

describe("export to peers", () => {
  it("shows configured peers when the separate session state is unavailable", () => {
    render(<ExportEvidence evidence={evidence({
      not_established_peers: [{ peer_address: "fe80::1%eth1", state: null }],
    })} />)
    expect(section().region).toHaveTextContent("fe80::1%eth1 (session state not observed)")
    expect(screen.queryByText("Configured peers without a session were not observed.")).not.toBeInTheDocument()
  })

  it("formats the time of the read in the selected display timezone", () => {
    function ChooseTimeZone() {
      const { setTimeZone } = useTimeZone()

      return <button type="button" onClick={() => setTimeZone("America/New_York")}>Choose New York</button>
    }

    const saved = localStorage.getItem(TIME_ZONE_STORAGE_KEY)

    try {
      localStorage.removeItem(TIME_ZONE_STORAGE_KEY)
      render(<TimeZoneProvider><ChooseTimeZone /><ExportEvidence evidence={{ ...mixed, historical: true }} now={Date.parse("2026-10-21T12:00:00Z")} /></TimeZoneProvider>)
      expect(screen.getByText("20 Oct 12:00:00 UTC")).toHaveAttribute("dateTime", observedAt)
      fireEvent.click(screen.getByRole("button", { name: "Choose New York" }))
      expect(screen.getByText("20 Oct 08:00:00 UTC-04:00")).toHaveAttribute("dateTime", observedAt)
    } finally {
      if (saved === null) localStorage.removeItem(TIME_ZONE_STORAGE_KEY)
      else localStorage.setItem(TIME_ZONE_STORAGE_KEY, saved)
    }
  })

  it("keeps the peers and the time of an old read without a claim about now", () => {
    render(<ExportEvidence evidence={{ ...mixed, historical: true }} />)
    const { region, tone, peers } = section()
    expect(tone).toBe("muted")
    expect(region).toHaveTextContent("What is exported now is unknown until the next complete read")
    expect(peers).toHaveLength(3)
    expect(peers.map(([peerTone]) => peerTone)).toEqual(["muted", "muted", "muted"])
    expect(within(region).getByText(/^20 Oct/)).toHaveAttribute("dateTime", observedAt)
    expect(region).not.toHaveTextContent("Committed to 1 of 3")
  })

  it("keeps a failed read with its earlier warning apart from a current denial", () => {
    render(<ExportEvidence evidence={evidence({
      historical: true,
      status: "error",
      peers: [peer("192.0.2.11", "withheld", "export_policy")],
      counts: { committed: 0, withheld: 1, pending: 0 },
      warning: { reason: "export_policy", message: "Export policy denies it." },
      error: "speaker unavailable",
    })} />)
    const { region, peers } = section()
    expect(region).toHaveTextContent("At that read, no Established peer had this blackhole")
    expect(region).toHaveTextContent("The last read failed: speaker unavailable. Export is unknown, not empty.")
    expect(region).not.toHaveTextContent("Export policy denies it.")
    expect(peers).toEqual([["muted", expect.stringContaining("192.0.2.11")]])
  })

  it("lists every Established peer with its state, reason and explain code, and peers without a session", () => {
    render(<ExportEvidence evidence={mixed} />)
    const { region, tone, peers } = section()
    expect(tone).toBe("ok")
    expect(region).toHaveTextContent("Committed to 1 of 3 Established peers")
    expect(peers).toEqual([
      ["ok", "192.0.2.10Committed to peer (Adj-RIB-Out)"],
      ["bad", "192.0.2.11Withheldexport policy \"rtbh-out\" denied this route export_policy · policy_denied"],
      ["warn", "2001:db8::12Pendingnot_yet_committed"],
    ])
    expect(region).toHaveTextContent("Configured without a session, so sent nothing: 192.0.2.13 (active)")
    expect(region).toHaveTextContent("what a router does is not known here")
    expect(within(region).getByText(/^20 Oct/)).toHaveAttribute("dateTime", observedAt)
  })

  it("labels a peer without a session and leaves it out of the Established count", () => {
    render(<ExportEvidence evidence={evidence({
      peers: [peer("192.0.2.10", "committed"), peer("192.0.2.11", "not_established", "not_established")],
      counts: { committed: 1, withheld: 0, pending: 0 },
    })} />)
    const { region, peers } = section()

    expect(region).toHaveTextContent("Committed to 1 of 1 Established peer")
    expect(peers).toEqual([
      ["ok", "192.0.2.10Committed to peer (Adj-RIB-Out)"],
      ["muted", "192.0.2.11No session, so sent nothing"],
    ])
    expect(region).not.toHaveTextContent("not_established")
  })

  it("never labels a committed export as installed or enforced", () => {
    render(<ExportEvidence evidence={evidence({ peers: [peer("192.0.2.10", "committed")], counts: { committed: 1, withheld: 0, pending: 0 } })} />)
    expect(section().region.textContent).not.toMatch(/install|enforc/i)
    expect(Object.values(DISPOSITION).map(({ label }) => label).join(" ")).not.toMatch(/install|enforc/i)
  })

  it("says that no peer is sent the blackhole, with the reason", () => {
    render(<ExportEvidence evidence={evidence({
      peers: [peer("192.0.2.11", "withheld", "export_policy", "policy_denied")],
      counts: { committed: 0, withheld: 1, pending: 0 },
      warning: { reason: "export_policy", message: "Export policy denies it toward every Established peer; check the speaker's export policy." },
    })} />)
    const { region, tone } = section()
    expect(tone).toBe("bad")
    expect(region).toHaveTextContent("Exported to no peer")
    expect(region).toHaveTextContent("so no router is sent it")
    expect(region).toHaveTextContent("check the speaker's export policy")
    expect(region).toHaveTextContent("(export_policy)")
  })

  it("treats a failed read as unknown, not as an empty list of peers", () => {
    render(<ExportEvidence evidence={evidence({ status: "error", not_established_peers: null, error: "internal error: rustbgpd: ListPathExportDispositions RPC failed: Unavailable" })} />)
    const { region, tone, peers } = section()
    expect(tone).toBe("warn")
    expect(region).toHaveTextContent("Export unknown")
    expect(region).toHaveTextContent("Export is unknown, not empty")
    expect(peers).toEqual([])
    expect(region).not.toHaveTextContent(/Exported to no peer|Committed to \d/)
  })

  it("does not say of peers kept through a failed read that they have no session now", () => {
    render(<ExportEvidence evidence={{ ...mixed, status: "error", error: "read failed" }} />)
    expect(section().region).toHaveTextContent("At the last complete read, configured without a session, so sent nothing: 192.0.2.13 (active)")
  })

  it("tells a screen reader when a refresh brings a failure", () => {
    const { rerender } = render(<ExportEvidence evidence={mixed} />)
    const news = within(section().region).getByRole("status")
    expect(news).toHaveTextContent("Committed to 1 of 3")
    rerender(<ExportEvidence evidence={{ ...mixed, status: "error", error: "read failed" }} />)
    expect(news).toBeInTheDocument()
    expect(news).toHaveTextContent("Export unknown")
  })

  it("gives a warning kept through a failed read to the last complete read", () => {
    render(<ExportEvidence evidence={evidence({ status: "error", not_established_peers: null, error: "read failed", warning: { reason: "export_policy", message: "Export policy denies it." } })} />)
    expect(section().region).toHaveTextContent("At the last complete read, no Established peer had this blackhole")
  })

  it.each([
    ["unsupported", "Not reported by this speaker", "muted"],
    ["not_observed", "Not observed yet", "muted"],
    ["no_local_route", "No local route on the speaker", "warn"],
  ] as const)("tells %s apart", (status, label, tone) => {
    render(<ExportEvidence evidence={evidence({ status, observed_at: null, not_established_peers: null })} />)
    expect(section().region).toHaveTextContent(label)
    expect(section().tone).toBe(tone)
  })

  it.each(["observed", "error", "unsupported", "not_observed", "no_local_route"] as const)("shows FlowSpec %s without calling it a blackhole", (status) => {
    render(<ExportEvidence kind="flowspec" evidence={evidence({
      status,
      peers: status === "observed" || status === "error" ? [peer("192.0.2.11", "withheld", "family_not_negotiated")] : [],
      warning: status === "observed" || status === "error" ? { reason: "family_not_negotiated", message: "No Established session negotiated its address family." } : null,
      error: status === "error" ? "speaker unavailable" : null,
    })} />)
    const { region, peers } = section()
    expect(region).not.toHaveTextContent("blackhole")

    if (status === "observed" || status === "error" || status === "no_local_route") expect(region).toHaveTextContent("FlowSpec rule")

    if (status === "error") {
      expect(region).toHaveTextContent("Export is unknown, not empty")
      expect(peers[0]?.[0]).toBe("muted")
    }
  })

  it("says when sessions were not observed rather than implying every peer is Established", () => {
    render(<ExportEvidence evidence={{ ...mixed, not_established_peers: null }} />)
    expect(screen.getByText(/Configured peers without a session were not observed/)).toBeInTheDocument()
  })
})

describe("mitigation detail", () => {
  it.each(["blackhole", "discard", "police"] as const)("has the export to peers for an active %s", async (actionType) => {
    const createdAt = new Date(Date.now() - 60_000).toISOString()

    const blackhole: Mitigation = {
      mitigation_id: "00000000-0000-4000-8000-000000000077",
      scope_hash: "scope-blackhole",
      status: "active",
      customer_id: null,
      service_id: null,
      pop: "test-pop",
      victim_ip: "203.0.113.10",
      vector: "unknown",
      action_type: actionType,
      rate_bps: actionType === "police" ? 8_000_000 : null,
      dst_prefix: "203.0.113.10/32",
      protocol: null,
      dst_ports: [],
      created_at: createdAt,
      updated_at: createdAt,
      expires_at: new Date(Date.now() + 600_000).toISOString(),
      withdrawn_at: null,
      triggering_event_id: "event-1",
      last_event_id: "event-1",
      reason: "manual blackhole",
      acknowledged_at: null,
      acknowledged_by: null,
      origin_mode: "enforced",
      blackhole: actionType === "blackhole" ? { next_hop: "192.0.2.66", communities: ["65535:666"], large_communities: [] } : null,
      export_evidence: mixed,
    }

    controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: createdAt }))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [blackhole], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", `/v1/mitigations/${blackhole.mitigation_id}`, () => json(blackhole))
    signIn(controller, "credentials", operatorResponse("operator"))
    await act(async () => {
      renderApp(
        <Suspense fallback={<p>Loading...</p>}>
          <MitigationDetailPage params={Promise.resolve({ id: blackhole.mitigation_id })} />
        </Suspense>,
        { url: `/mitigations/${blackhole.mitigation_id}` },
      )
    })
    await screen.findByRole("region", { name: "Export to peers" })

    if (actionType === "blackhole") expect(screen.getByRole("region", { name: "Blackhole route" })).toHaveTextContent("192.0.2.66")
    else expect(screen.queryByRole("region", { name: "Blackhole route" })).not.toBeInTheDocument()
  })

  it("proves nothing about now after the rule could not be read again", async () => {
    const createdAt = new Date(Date.now() - 60_000).toISOString()

    const blackhole: Mitigation = {
      mitigation_id: "00000000-0000-4000-8000-000000000078", scope_hash: "scope-blackhole", status: "active",
      customer_id: null, service_id: null, pop: "test-pop", victim_ip: "203.0.113.10", vector: "unknown",
      action_type: "blackhole", rate_bps: null, dst_prefix: "203.0.113.10/32", protocol: null, dst_ports: [],
      created_at: createdAt, updated_at: createdAt, expires_at: new Date(Date.now() + 600_000).toISOString(),
      withdrawn_at: null, triggering_event_id: "event-1", last_event_id: "event-1", reason: "manual blackhole",
      acknowledged_at: null, acknowledged_by: null, origin_mode: "enforced",
      blackhole: { next_hop: "192.0.2.66", communities: ["65535:666"], large_communities: [] },
      export_evidence: evidence({ peers: [peer("192.0.2.10", "committed")], counts: { committed: 1, withheld: 0, pending: 0 } }),
    }

    controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: createdAt }))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [blackhole], count: 1, next_cursor: null, has_more: false }))
    controller.route("GET", `/v1/mitigations/${blackhole.mitigation_id}`, () => json(blackhole))
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", mode: "enforced", version: "test", pop: "test-pop", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 1, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials" }))
    vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
    let view: ReturnType<typeof renderApp> | undefined
    await act(async () => {
      view = renderApp(
        <WebSocketProvider><NowProvider><Suspense fallback={<p>Loading...</p>}>
          <MitigationDetailPage params={Promise.resolve({ id: blackhole.mitigation_id })} />
        </Suspense></NowProvider></WebSocketProvider>,
        { url: `/mitigations/${blackhole.mitigation_id}` },
      )
    })
    const proof = await screen.findByRole("region", { name: "What is proven" })
    await waitFor(() => expect(proof).toHaveTextContent("1 of 1"))
    expect(section().region).toHaveTextContent("Committed to 1 of 1")
    expect(screen.queryByText("Out of date")).not.toBeInTheDocument()

    controller.route("GET", `/v1/mitigations/${blackhole.mitigation_id}`, () => failure(500))
    await act(async () => { await view?.mutate()(["mitigation", blackhole.mitigation_id]).catch(() => {}) })

    expect(await screen.findByText("This rule could not be read again.")).toBeInTheDocument()
    expect(proof).toHaveTextContent("Read earlier; unknown now")
    expect(proof).not.toHaveTextContent("1 of 1")
    expect(section().tone).toBe("muted")
    expect(section().region).not.toHaveTextContent("Committed to 1 of 1")
    expect(screen.getAllByText("Out of date").length).toBeGreaterThan(0)
  })
})
