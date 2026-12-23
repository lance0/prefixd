import { choose } from "./support/native-select"
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { SWRConfig } from "swr"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { EventOutcomePill, eventOutcomeTone } from "@/components/dashboard/status-pill"
import { EVENT_OUTCOMES, type Attack, type Event } from "@/lib/api"
import { json, renderApp, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const base = {
  external_event_id: null, action: "ban" as const, source: "fastnetmon", vector: "udp_flood",
  event_timestamp: "2026-11-14T00:00:00Z", ingested_at: "2026-11-14T00:00:00Z",
  protocol: 17, bps: 1000, pps: 10, top_dst_ports_json: "[]", confidence: 0.9,
}

const rows: Event[] = [
  { ...base, event_id: "00000000-0000-0000-0000-000000000003", victim_ip: "203.0.113.10", outcome: "mitigated", outcome_reason: null, outcome_mitigation_ids: ["11111111-1111-1111-1111-111111111111"] },
  { ...base, event_id: "00000000-0000-0000-0000-000000000002", victim_ip: "203.0.113.11", outcome: "safelisted", outcome_reason: "guardrail violation: IP 203.0.113.11 is safelisted", outcome_mitigation_ids: [] },
  { ...base, event_id: "00000000-0000-0000-0000-000000000004", victim_ip: "203.0.113.13", outcome: "paused", outcome_reason: "automatic mitigations were paused at this POP (pause revision 1)", outcome_mitigation_ids: [] },
  // From before outcomes were recorded, or an older controller.
  { ...base, event_id: "00000000-0000-0000-0000-000000000001", victim_ip: "203.0.113.12" },
]

beforeEach(() => {
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))

  controller.route("GET", "/v1/events", ({ query }) => {
    const outcomes = query.get("outcome")?.split(",")
    const page = rows.filter((row) => !outcomes || outcomes.includes(row.outcome ?? "not_recorded"))

    return json({ events: page, count: page.length, has_more: false, next_cursor: null })
  })
})

function renderEvents() {
  return renderApp(<SWRConfig value={{ dedupingInterval: 0 }}><EventsContentLive /></SWRConfig>, { withoutAuth: true })
}

describe("event outcomes", () => {
  it.each([
    ["mitigated", { omitted: [9], refused: [1, 3, 5], unknown: [80] }, ["Omitted by policy: 9", "Refused: 1, 3, 5", "Unknown (server error): 80"]],
    ["extended", { omitted: [], refused: [123], unknown: [] }, ["Refused: 123"]],
    ["dry_run", { omitted: [80, 90], refused: [], unknown: [] }, ["Omitted by policy: 80, 90"]],
    ["failed", { omitted: [], refused: [], unknown: [443] }, ["Unknown (server error): 443"]],
  ] as const)("shows recorded port gaps for %s without interpreting outcome text", async (outcome, coverage, labels) => {
    const events = [
      { ...rows[0], outcome, port_coverage: coverage, outcome_reason: "Controller explanation" },
      { ...rows[1], port_coverage: null, outcome_reason: "destination ports: created [80], refused [443]" },
      rows[2],
      { ...rows[0], event_id: "covered", port_coverage: { omitted: [], refused: [], unknown: [] } },
    ]

    controller.route("GET", "/v1/events", () => json({ events, count: events.length, has_more: false, next_cursor: null }))
    renderEvents()
    await screen.findByText("Controller explanation")
    const [, affected, unknown, legacy, complete] = screen.getAllByRole("row")
    const marker = outcome === "failed" ? "Port gaps" : "Partial port coverage"
    expect(within(affected).getByText(marker)).toBeVisible()

    for (const row of [unknown, legacy, complete]) {
      expect(within(row).queryByText(/port gaps|port coverage/i)).not.toBeInTheDocument()
    }

    fireEvent.click(within(affected).getByRole("button", { name: "View event details" }))
    const dialog = within(await screen.findByRole("dialog"))
    expect(dialog.getByText("Controller explanation")).toBeVisible()
    expect(dialog.getAllByText(/^(Omitted by policy|Refused|Unknown \(server error\)):/).map(el => el.textContent)).toEqual(labels)
  })

  it.each(["safelisted", "guardrail_rejected", "conflict"] as const)("keeps %s port refusals in the detail only", async outcome => {
    const events = [{ ...rows[1], outcome, port_coverage: { omitted: [], refused: [53], unknown: [] } }]
    controller.route("GET", "/v1/events", () => json({ events, count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const details = await screen.findByRole("button", { name: "View event details" })
    expect(screen.queryByText(/port gaps|port coverage/i)).not.toBeInTheDocument()
    fireEvent.click(details)
    expect(within(await screen.findByRole("dialog")).getByText("Refused: 53")).toBeVisible()
  })

  it("shows why each event did or did not mitigate", async () => {
    renderEvents()
    await screen.findByRole("link", { name: "203.0.113.10" })
    expect(screen.getByRole("columnheader", { name: "Outcome" })).toBeInTheDocument()
    const [, mitigated, refused, paused, legacy] = screen.getAllByRole("row")
    // A created mitigation is not proof of enforcement, so it is never shown as healthy.
    expect(within(mitigated).getByText("Mitigation created")).toHaveAttribute("data-tone", "info")
    expect(within(refused).getByText("Safelisted")).toHaveAttribute("data-tone", "warning")
    expect(within(refused).getByText("guardrail violation: IP 203.0.113.11 is safelisted")).toBeInTheDocument()
    // A ban that acted on nothing needs attention, and it is not a failure.
    expect(within(paused).getByText("Automation paused")).toHaveAttribute("data-tone", "warning")
    expect(within(paused).getByText("automatic mitigations were paused at this POP (pause revision 1)")).toBeInTheDocument()
    expect(within(legacy).getByText("Outcome not recorded")).toHaveAttribute("data-tone", "neutral")

    fireEvent.click(within(mitigated).getByRole("button", { name: "View event details" }))
    const dialog = await screen.findByRole("dialog", { name: "Event details" })
    expect(within(dialog).getByText("Mitigation created")).toBeInTheDocument()
    expect(within(dialog).getByRole("link", { name: "11111111-1111-1111-1111-111111111111" })).toHaveAttribute("href", "/mitigations/11111111-1111-1111-1111-111111111111")
  })

  it("filters by outcome on the server and resets to the first page", async () => {
    renderEvents()
    await screen.findByRole("link", { name: "203.0.113.10" })
    expect(screen.getByRole("link", { name: "audit log" })).toHaveAttribute("href", "/audit-log")
    await choose(screen.getByRole("combobox", { name: "Outcome" }), "Any refusal or failure")
    await waitFor(() => expect(screen.queryByRole("link", { name: "203.0.113.10" })).not.toBeInTheDocument())
    expect(screen.getByRole("link", { name: "203.0.113.11" })).toBeInTheDocument()
    const query = controller.calls("GET", "/v1/events").at(-1)!.query
    expect(query.get("outcome")).toBe("guardrail_rejected,safelisted,conflict,failed")
    expect(query.has("cursor")).toBe(false)

    await choose(screen.getByRole("combobox", { name: "Outcome" }), "Automation paused")
    await screen.findByRole("link", { name: "203.0.113.13" })
    expect(controller.calls("GET", "/v1/events").at(-1)!.query.get("outcome")).toBe("paused")

    await choose(screen.getByRole("combobox", { name: "Outcome" }), "Outcome not recorded")
    await screen.findByRole("link", { name: "203.0.113.12" })
    expect(controller.calls("GET", "/v1/events").at(-1)!.query.get("outcome")).toBe("not_recorded")

    await choose(screen.getByRole("combobox", { name: "Outcome" }), "All outcomes")
    // The unfiltered page is back; SWR may serve it from cache without a new request.
    await screen.findByRole("link", { name: "203.0.113.10" })
    expect(screen.getByRole("link", { name: "203.0.113.12" })).toBeInTheDocument()
  })

  it("shows open attacks and why one has no rule, and filters on them", async () => {
    const attack = { state: "open", rules_refused: 0, rules_live: 1, closes_at: "2026-11-14T06:00:00Z" } as const

    const attacks: [Attack | null, string, string][] = [
      [{ ...attack, coverage: "all", rule_expires_at: "2026-11-14T00:02:00Z" }, "Attack open", "info"],
      [{ ...attack, coverage: "some", rules_refused: 1 }, "Attack open, some rules missing", "warning"],
      [{ ...attack, coverage: "none", rules_live: 0 }, "Attack open, no rule", "danger"],
      [{ ...attack, state: "unknown", coverage: "unknown" }, "Attack open, rule unknown", "danger"],
      [{ ...attack, state: "ended", ended_at: "2026-11-14T00:01:00Z", ended_by: "unban" }, "Attack ended by the detector", "neutral"],
      [null, "", ""],
    ]

    const events = attacks.map(([value], index) => ({ ...rows[0], event_id: `event-${index}`, attack: value }))
    controller.route("GET", "/v1/events", () => json({ events, count: events.length, has_more: false, next_cursor: null }))
    renderEvents()
    await screen.findByText("Attack open, no rule")
    const [, ...shown] = screen.getAllByRole("row")

    for (const [index, [, label, tone]] of attacks.entries()) {
      if (label) expect(within(shown[index]).getByText(label)).toHaveAttribute("data-tone", tone)
      else expect(within(shown[index]).queryByText(/Attack/)).not.toBeInTheDocument()
    }

    fireEvent.click(within(shown[2]).getByRole("button", { name: "View event details" }))
    const dialog = within(await screen.findByRole("dialog"))
    expect(dialog.getByText("Attack open, no rule")).toBeVisible()
    expect(dialog.getByText(/^No live rule\./)).toBeVisible()
    fireEvent.click(dialog.getByRole("button", { name: "Close panel" }))

    await choose(screen.getByRole("combobox", { name: "Attack" }), "Open attacks without a rule")
    await waitFor(() => expect(controller.calls("GET", "/v1/events").at(-1)!.query.get("attack")).toBe("none,unknown"))
    await choose(screen.getByRole("combobox", { name: "Attack" }), "Open attacks")
    await waitFor(() => expect(controller.calls("GET", "/v1/events").at(-1)!.query.get("attack")).toBe("all,some,none,unknown"))
  })

  it("maps every outcome to a labeled tone and unknown values to not recorded", () => {
    expect(EVENT_OUTCOMES.map(eventOutcomeTone)).toEqual([
      "info", "info", "info", "danger", "warning", "warning",
      "neutral", "info", "danger", "danger", "neutral", "neutral", "neutral", "warning", "neutral",
    ])
    // The rule stays installed until the hold ends, so a deferral is neither a failure nor a withdrawal.
    render(<EventOutcomePill outcome="unban_deferred" />)
    expect(screen.getByText("Unban deferred")).toHaveAttribute("data-tone", "neutral")
    render(<EventOutcomePill outcome="something_new" />)
    expect(screen.getByText("Outcome not recorded")).toHaveAttribute("data-tone", "neutral")
  })
})
