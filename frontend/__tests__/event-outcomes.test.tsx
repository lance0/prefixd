import { choose } from "./support/native-select"
import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { EVENT_OUTCOMES, type Attack, type Event } from "@/lib/api"
import { attackOf, outcomeOf, OUTCOMES, REPORT_CSV, reportCsvRow } from "@/lib/report"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"

const controller = useFakeController()

const base = {
  external_event_id: null, pop: "iad1", action: "ban" as const, source: "fastnetmon", vector: "udp_flood",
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
  signIn(controller, "credentials", operatorResponse("operator"))
  windowWidth(1440)

  controller.route("GET", "/v1/events", ({ query }) => {
    const outcomes = query.get("outcome")?.split(",")
    const page = rows.filter((row) => !outcomes || outcomes.includes(row.outcome ?? "not_recorded"))

    return json({ events: page, count: page.length, has_more: false, next_cursor: null })
  })
})

function renderEvents() {
  return renderApp(<EventsContentLive />)
}

const rowOf = (id: string) => itemButton(id).closest("tr")!
const details = () => within(screen.getByRole("complementary", { name: "Details" }))

async function openReport(id: string) {
  await waitFor(() => itemButton(id))
  fireEvent.click(itemButton(id))

  return details()
}

describe("event outcomes", () => {
  it.each([
    ["mitigated", { omitted: [9], refused: [1, 3, 5], unknown: [80] }, ["Left out by the playbook: 9", "Refused: 1, 3, 5", "After a server error: 80"], "Rule added, not for all ports"],
    ["extended", { omitted: [], refused: [123], unknown: [] }, ["Refused: 123"], "Rule extended, not for all ports"],
    ["dry_run", { omitted: [80, 90], refused: [], unknown: [] }, ["Left out by the playbook: 80, 90"], "Dry run, not for all ports"],
    ["failed", { omitted: [], refused: [], unknown: [443] }, ["After a server error: 443"], "Failed, ports unknown"],
    ["mitigated", { omitted: [], refused: [], unknown: [443] }, ["After a server error: 443"], "Rule added, ports unknown"],
  ] as const)("shows recorded port gaps for %s without interpreting outcome text", async (outcome, coverage, labels, marker) => {
    const events = [
      { ...rows[0], outcome, port_coverage: coverage, outcome_reason: "Controller explanation" },
      { ...rows[1], port_coverage: null, outcome_reason: "destination ports: created [80], refused [443]" },
      rows[2],
      { ...rows[0], event_id: "covered", port_coverage: { omitted: [], refused: [], unknown: [] } },
    ]

    controller.route("GET", "/v1/events", () => json({ events, count: events.length, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport(rows[0].event_id)
    expect(within(rowOf(rows[0].event_id)).getAllByText(marker)[0]).toBeVisible()

    for (const id of [rows[1].event_id, rows[2].event_id, "covered"]) expect(rowOf(id)).not.toHaveTextContent(/not for all ports|ports unknown/)
    expect(panel.getByText("Controller explanation")).toBeVisible()
    expect(panel.getAllByText(/^(Left out by the playbook|Refused|After a server error):/).map(el => el.textContent)).toEqual(labels)
    // Nobody knows that a port has no rule when the answer about it was lost.
    expect(panel.queryAllByText("Without a rule")).toHaveLength(coverage.omitted.length + coverage.refused.length > 0 ? 1 : 0)

    if (coverage.unknown.length > 0) expect(panel.getByText("Rule not known").closest("div")).toHaveTextContent("These ports can have a rule.")
  })

  it.each([
    ["mitigated", "Rule added, not for port 0"], ["extended", "Rule extended, not for port 0"], ["dry_run", "Dry run, not for port 0"],
    ["guardrail_rejected", "Refused by a limit"], ["failed", "Failed"],
  ] as const)("says that port 0 was reported, which no rule covers: %s", async (outcome, label) => {
    const events = [{ ...rows[0], outcome, port_coverage: { omitted: [], refused: [], unknown: [], port_zero_reported: true } }]
    controller.route("GET", "/v1/events", () => json({ events, count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport(rows[0].event_id)
    // Without a rule there is nothing that covers only a part.
    expect(within(rowOf(rows[0].event_id)).getAllByText(label)[0]).toBeVisible()
    expect(panel.getByText("Port 0 was reported (fragments or unknown ports).")).toBeInTheDocument()
    expect(panel.getByText("Rules with destination ports don't cover later fragments.")).toBeInTheDocument()
  })

  it.each(["safelisted", "guardrail_rejected", "conflict"] as const)("keeps %s port refusals in the detail only", async outcome => {
    const events = [{ ...rows[1], outcome, port_coverage: { omitted: [], refused: [53], unknown: [], port_zero_reported: true } }]
    controller.route("GET", "/v1/events", () => json({ events, count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport(rows[1].event_id)
    expect(rowOf(rows[1].event_id)).not.toHaveTextContent(/ports/)
    expect(panel.getByText("Refused: 53")).toBeVisible()
    expect(panel.getByText("Port 0 was reported (fragments or unknown ports).")).toBeVisible()
  })

  it.each([[[], "A limit refused every rule for this attack."], [[443], "A limit refused at least one rule for this attack."]])("says only what is certain about a refused report when the answer about ports %j was lost", async (unknown, sentence) => {
    const events = [{ ...rows[1], outcome: "guardrail_rejected", port_coverage: { omitted: [], refused: [53], unknown } }]
    controller.route("GET", "/v1/events", () => json({ events, count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport(rows[1].event_id)
    expect(panel.getByText(sentence)).toBeVisible()
  })

  it("shows why each event did or did not mitigate", async () => {
    renderEvents()
    await waitFor(() => itemButton(rows[0].event_id))
    expect(screen.getByRole("columnheader", { name: "Result" })).toBeInTheDocument()

    for (const [row, label] of [[rows[0], "Rule added"], [rows[1], "Protected address"], [rows[2], "Automation was paused"], [rows[3], "Outcome not recorded"]] as const) {
      expect(within(rowOf(row.event_id)).getAllByText(label).length).toBeGreaterThan(0)
    }

    let panel = await openReport(rows[1].event_id)
    expect(panel.getByText("guardrail violation: IP 203.0.113.11 is safelisted")).toBeInTheDocument()
    panel = await openReport(rows[2].event_id)
    expect(panel.getByText("automatic mitigations were paused at this POP (pause revision 1)")).toBeInTheDocument()
    panel = await openReport(rows[0].event_id)
    expect(panel.getByText("A rule was added for this attack.")).toBeInTheDocument()
    expect(panel.getByRole("link", { name: "11111111-1111-1111-1111-111111111111" })).toHaveAttribute("href", "/mitigations/11111111-1111-1111-1111-111111111111")
  })

  it("filters by outcome on the server and resets to the first page", async () => {
    renderEvents()
    await waitFor(() => expect(itemIds()).toHaveLength(4))
    expect(screen.getByRole("link", { name: "Changes" })).toHaveAttribute("href", "/audit-log?action=reject")
    const asked = () => controller.calls("GET", "/v1/events").at(-1)!.query

    for (const [name, outcome, row] of [
      ["Any refusal or failure", "guardrail_rejected,safelisted,conflict,failed", rows[1]],
      ["Automation was paused", "paused", rows[2]], ["Outcome not recorded", "not_recorded", rows[3]],
    ] as const) {
      await choose(screen.getByRole("combobox", { name: "Result" }), name)
      await waitFor(() => expect(itemIds()).toEqual([row.event_id]))
      expect(asked().get("outcome")).toBe(outcome)
      expect(asked().has("cursor")).toBe(false)
      expect(new URLSearchParams(window.location.search).get("outcome")).toBe(outcome)
    }

    await choose(screen.getByRole("combobox", { name: "Result" }), "All results")
    await waitFor(() => expect(itemIds()).toHaveLength(4))
  })

  it("links each live action to its rule with that rule's deadline", async () => {
    const rules = [
      { mitigation_id: "drop", action_type: "discard", expires_at: "2026-11-14T00:02:00Z" },
      { mitigation_id: "limit", action_type: "police", expires_at: "2026-11-14T00:04:10Z" },
    ]
    const attack = { state: "open", coverage: "all", rules_refused: 0, rules_live: 2, rules, rule_expires_at: rules[0].expires_at, closes_at: "2026-11-14T06:00:00Z" }
    const events = [{ ...rows[0], attack, outcome_mitigation_ids: ["limit", "drop"] }]

    controller.route("GET", "/v1/events", () => json({ events, count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport(rows[0].event_id)
    const links = await panel.findAllByRole("link", { name: /^(Drop|Limit), ends/ })

    expect(links.map((link) => [link.getAttribute("href"), link.querySelector("time")?.dateTime])).toEqual([
      ["/mitigations/drop", rules[0].expires_at],
      ["/mitigations/limit", rules[1].expires_at],
    ])
    expect(panel.queryByText(/next rule ends/)).not.toBeInTheDocument()
  })

  it("shows open attacks and why one has no rule, and filters on them", async () => {
    const attack = { state: "open", rules_refused: 0, rules_live: 1, closes_at: "2026-11-14T06:00:00Z" } as const

    const attacks: [Attack | null, string | null][] = [
      [{ ...attack, coverage: "all", rule_expires_at: "2026-11-14T00:02:00Z" }, "Attack open"],
      [{ ...attack, coverage: "some", rules_refused: 1 }, "Attack open, rules missing"],
      [{ ...attack, coverage: "none", rules_live: 0 }, "Attack open, no rule"],
      [{ ...attack, state: "unknown", coverage: "unknown" }, "Attack open, rule unknown"],
      [{ ...attack, state: "ended", ended_at: "2026-11-14T00:01:00Z", ended_by: "unban" }, "Attack ended"],
      [null, null],
    ]

    const events = attacks.map(([value], index) => ({ ...rows[0], event_id: `event-${index}`, attack: value }))
    controller.route("GET", "/v1/events", () => json({ events, count: events.length, has_more: false, next_cursor: null }))
    renderEvents()
    await waitFor(() => itemButton("event-0"))

    for (const [index, [, label]] of attacks.entries()) {
      const row = within(rowOf(`event-${index}`))

      if (label) expect(row.getAllByText(label)[0]).toBeVisible()
      else expect(row.queryByText(/^Attack (open|ended)/)).not.toBeInTheDocument()
    }

    let panel = await openReport("event-2")
    expect(panel.getByText("This attack is still open and has no live rule.")).toBeVisible()
    expect(panel.getByText("Add a rule by hand if it still needs one.")).toBeVisible()
    panel = await openReport("event-1")
    expect(panel.getByText("Rules refused: 1")).toBeVisible()
    panel = await openReport("event-4")
    expect(panel.getByText("The detector ended this attack.")).toBeVisible()
    // An open attack is never shown as good.
    expect(attacks.map(([value]) => value && attackOf(value).tone)).toEqual(["muted", "warn", "bad", "bad", "muted", null])

    const filter = screen.getByRole("combobox", { name: "Open attacks" })

    for (const [name, asked] of [["Open without a rule", "none,unknown"], ["Open attacks", "all,some,none,unknown"]] as const) {
      await choose(filter, name)
      await waitFor(() => expect(controller.calls("GET", "/v1/events").at(-1)!.query.get("attack")).toBe(asked))
    }
  })

  it("has words for every outcome, offers each in the filter, and reads an unknown one as not recorded", async () => {
    expect(EVENT_OUTCOMES.map((outcome) => outcomeOf({ outcome }).tone)).toEqual([
      "muted", "muted", "muted", "muted", "bad", "warn", "warn", "warn", "warn", "muted", "bad", "bad", "muted", "muted", "muted", "muted", "muted", "warn", "muted",
    ])
    // The rule stays installed until the hold ends, so a deferral is neither a failure nor a withdrawal.
    expect(outcomeOf({ outcome: "unban_deferred" })).toMatchObject({ label: "Withdrawal held back", tone: "muted" })
    expect(outcomeOf({ outcome: "attack_already_ended" })).toMatchObject({ label: "Attack already ended", tone: "muted", sentence: "The attack had already ended, so this report added no rule." })
    expect(outcomeOf({ outcome: "covered" })).toMatchObject({ label: "Already blackholed", tone: "muted" })
    expect(outcomeOf({ outcome: "something_new" as "failed" })).toBe(OUTCOMES.not_recorded)
    // A rule that was added is no proof of enforcement, so nothing here may look good.
    expect(Object.values(OUTCOMES).map(({ tone }) => tone)).not.toContain("ok")

    renderEvents()
    const options = within(await screen.findByRole("combobox", { name: "Result" })).getAllByRole<HTMLOptionElement>("option").map(({ value }) => value)
    expect(options).toEqual(expect.arrayContaining([...EVENT_OUTCOMES]))
  })

  it("shows which rules an end kept for another attack, beside those that it withdrew", async () => {
    const ids = ["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"]
    const end = { ...base, victim_ip: "203.0.113.60", action: "unban" as const, outcome_reason: null }

    const events: Event[] = [
      { ...end, event_id: "kept", outcome: "rule_kept", outcome_mitigation_ids: [], kept_mitigation_ids: [ids[0]] },
      { ...end, event_id: "mixed", outcome: "withdrawn", outcome_mitigation_ids: [ids[0]], kept_mitigation_ids: ids.slice(1) },
      { ...end, event_id: "none", outcome: "withdrawn", outcome_mitigation_ids: [ids[0]] },
    ]

    controller.route("GET", "/v1/events", () => json({ events, count: events.length, has_more: false, next_cursor: null }))
    renderEvents()
    let panel = await openReport("kept")
    expect(rowOf("kept")).toHaveTextContent("Rule kept")
    expect(panel.getByText("The detector ended the attack. Its rule stays, mostly because another attack still needs it.")).toBeVisible()
    expect(panel.getByText("Kept rule")).toBeVisible()
    expect(panel.getByRole("link", { name: ids[0] })).toHaveAttribute("href", `/mitigations/${ids[0]}`)
    expect(panel.queryByText("Rule")).not.toBeInTheDocument()
    panel = await openReport("mixed")
    expect(panel.getByText("Rule")).toBeVisible()
    expect(panel.getByText("Kept rules")).toBeVisible()
    expect(ids.map((id) => panel.getByRole("link", { name: id }))).toHaveLength(3)
    panel = await openReport("none")
    expect(panel.queryByText(/^Kept rule/)).not.toBeInTheDocument()
  })

  it("shows a late report of an ended attack in the history, details and export", async () => {
    const late: Event = {
      ...base, event_id: "late", victim_ip: "203.0.113.50", outcome: "attack_already_ended",
      outcome_reason: "matching unban already received", outcome_mitigation_ids: [],
    }

    controller.route("GET", "/v1/events", () => json({ events: [late], count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport("late")
    expect(rowOf("late")).toHaveTextContent("Attack already ended")
    expect(panel.getByText("The attack had already ended, so this report added no rule.")).toBeInTheDocument()
    expect(panel.getByText("matching unban already received")).toBeInTheDocument()

    const row = Object.fromEntries(reportCsvRow(late).map((value, index) => [REPORT_CSV[index], value]))
    expect(row).toMatchObject({ outcome: "attack_already_ended", outcome_reason: "matching unban already received" })
  })

  it("shows what an address sends for an outgoing attack, and that it has no rule on purpose", async () => {
    const outgoing: Event = {
      ...base, event_id: "outgoing", victim_ip: "203.0.113.30", bps: 2_000_000, pps: 300, outcome: "outgoing_only", outcome_reason: "outgoing attack: no rule is derived",
      raw_details: { _prefixd: { direction: "outgoing", outgoing_bps: 1_500_000_000, outgoing_pps: 900_000 } },
    }

    controller.route("GET", "/v1/events", () => json({ events: [outgoing], count: 1, has_more: false, next_cursor: null }))
    renderEvents()
    const panel = await openReport("outgoing")
    expect(within(rowOf("outgoing")).getAllByText(/^1.5.Gbps$/).length).toBeGreaterThan(0)
    expect(rowOf("outgoing")).toHaveTextContent("Outgoing attack")
    expect(rowOf("outgoing")).not.toHaveTextContent(/2.Mbps/)
    expect(panel.getByText("The address sends this attack. It got no rule on purpose.")).toBeInTheDocument()
    expect(panel.getByText("outgoing attack: no rule is derived")).toBeInTheDocument()
    expect(panel.getByText("Reported as outgoing")).toBeInTheDocument()
    expect(panel.getByText("Sends").closest("div")).toHaveTextContent(/1.5.Gbps.*900K.pps/)
    expect(panel.getByText("Receives").closest("div")).toHaveTextContent(/2.Mbps.*300.pps/)

    const row = Object.fromEntries(reportCsvRow(outgoing).map((value, index) => [REPORT_CSV[index], value]))
    expect(row).toMatchObject({ bps: "2000000", pps: "300", outcome: "outgoing_only", action: "ban", direction: "outgoing", outgoing_bps: "1500000000", outgoing_pps: "900000" })
    expect(reportCsvRow(rows[3])).toHaveLength(REPORT_CSV.length)
  })

  it("says what observing playbooks would have done, and when that is not readable", async () => {
    const observed = { observation_id: "o", sequence: 1, playbook: "syn_flood_trial", result: "would_apply", reason: null, action_type: "police", rate_bps: 5_000_000 }
    controller.route("GET", "/v1/playbooks/observations/rules", ({ query }) => query.get("event_id") === rows[0].event_id ? json({ observations: [observed] }) : json({ error: "no" }, 500))
    renderEvents()
    const panel = await openReport(rows[0].event_id)
    // A later playbook that is enforced can have added a rule for the same report.
    expect(await panel.findByText("What observing playbooks would have done")).toBeInTheDocument()
    expect(panel.getByText("These playbooks only observe, so they did nothing. Another one can still have acted.")).toBeInTheDocument()
    expect(panel.getByText(/Would have limited it to 5.Mbps/)).toHaveTextContent("syn_flood_trial")
    await openReport(rows[1].event_id)
    expect(await panel.findByText("Whether a playbook observed this report could not be read.")).toBeInTheDocument()
  })
})
