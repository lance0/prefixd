import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import type { ObservedRule, ObservedTotals, ObservedVersion } from "@/lib/api"
import { failure, json, renderApp, settle, useFakeController } from "./support/fake-controller"
import { windowWidth } from "./support/list-page"
import { editPlaybook, findPlaybooks, openPlaybook } from "./support/playbook-editor"
import { file, playbook, playbookObserveTools, setupPlaybookObserve } from "./support/playbook-observe"

const controller = useFakeController()

setupPlaybookObserve(controller)

const { setupConfig } = playbookObserveTools(controller)

const TOTALS = "/v1/playbooks/observations"
const RULES = "/v1/playbooks/observations/rules"

const version = (changes: Partial<ObservedVersion> = {}): ObservedVersion => ({
  playbook: "trial", playbook_hash: "now", observing: true, first_observed_at: "2026-12-20T08:00:00Z", last_observed_at: "2026-12-22T08:00:00Z",
  events: 12, results: { would_apply: 9, refused: 4, awaiting_corroboration: 2, not_evaluated: 0 }, refusals: { safelisted: 3, new_code: 1 },
  real_outcomes: { mitigated: 5, extended: 2 }, added_rules: 3, added_rule_seconds: 5400, ...changes,
})

const totals = (changes: Partial<ObservedTotals> = {}): ObservedTotals => ({
  start: "2026-12-15T08:00:00Z", end: "2026-12-22T08:00:00Z", oldest_kept: "2026-11-30T08:00:00Z", playbooks: [version()], has_more: false,
  observing_without_records: [], not_checked: ["speaker", "a_new_limit"], ...changes,
})

const record = (n: number, changes: Partial<ObservedRule> = {}): ObservedRule => ({
  observation_id: `o${n}`, sequence: n, event_id: `event-${n}`, victim_ip: "203.0.113.10", observed_at: "2026-12-22T08:00:00Z", playbook: "trial", playbook_hash: "now",
  scope_hash: "s1", result: "would_apply", code: null, reason: null, match_criteria: { dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53] }, action_type: "discard", rate_bps: null, effect: "create", effective_action_type: "discard", effective_rate_bps: null, ...changes,
})

let answer: ObservedTotals
let records: ObservedRule[]
let hasMore: boolean

beforeEach(() => {
  answer = totals()
  records = [record(4), record(3), record(2, { victim_ip: "2001:db8::7", result: "refused", code: "safelisted", reason: "2001:db8::7 is protected" }), record(1, { playbook_hash: "before", victim_ip: "198.51.100.1" })]
  hasMore = false
  setupConfig(file([playbook("edge"), playbook("trial", "observe")]))
  controller.route("GET", TOTALS, () => json(answer))
  controller.route("GET", RULES, () => json({ observations: records, count: records.length, has_more: hasMore, not_checked: [] }))
})

async function open(name = "trial") {
  windowWidth(1440)
  renderApp(<ConfigPage />, { url: `/config?id=${name}` })
  await findPlaybooks()
  await settle()
}

const section = () => screen.getByRole("region", { name: "What it would have done" })
const line = (label: string) => within(section()).getByText(label, { selector: "dt" }).nextElementSibling

describe("what an observing playbook would have done", () => {
  it("counts the reports, the rules and the refusals, and links each rule to its report and address", async () => {
    await open()
    expect(section()).toHaveTextContent("It would have answered 7 of 12 reports.It made no rule.")
    expect(line("New rules")).toHaveTextContent(/^31.h 30.min together$/)
    expect(line("Rules refused")).toHaveTextContent("4")
    expect(line("Rules waiting for another detector")).toHaveTextContent("2")
    expect(line("Addresses")).toHaveTextContent(/^2$/)
    expect(section()).toHaveTextContent("The address is protected3New code1")
    expect(section()).toHaveTextContent("What really came of these reportsRule added5Rule extended2")
    const dropped = screen.getByText("Would have dropped it").closest("li")
    expect(dropped).toHaveTextContent("UDP dst 53")
    expect(screen.getByRole("link", { name: /^Newest of 2 reports\s*about 203\.0\.113\.10$/ })).toHaveAttribute("href", "/events?id=event-4")
    expect(screen.getByRole("link", { name: "2001:db8::7" })).toHaveAttribute("href", "/ip-history?ip=2001%3Adb8%3A%3A7")
    expect(screen.getByText("2001:db8::7 is protected")).toBeVisible()
    // Its record is about another version.
    expect(screen.queryByText("198.51.100.1")).not.toBeInTheDocument()
    expect(section().textContent).not.toMatch(/\b(dropped|limited|refused) (it|them) (now|already)/)
    const [totalsCall] = controller.calls("GET", TOTALS)
    expect(totalsCall.query.get("playbook")).toBe("trial")
  })

  it("keeps a changed policy apart from the one that observes now", async () => {
    answer = totals({ playbooks: [version({ playbook_hash: "before", observing: false, events: 40, real_outcomes: { mitigated: 30 } }), version()] })
    await open()
    expect(section()).toHaveTextContent("It would have answered 7 of 12 reports.")
    expect(screen.getByText("Would have answered 30 of 40 reports").closest("li")).toHaveTextContent(/until/)

    answer = totals({ playbooks: [version({ playbook_hash: "before", observing: false })], observing_without_records: ["trial"] })
    fireEvent.change(screen.getByLabelText("Time of the records"), { target: { value: "24h" } })
    expect(await screen.findByText("No records for this version in this time")).toBeVisible()
    expect(screen.getByText("Would have answered 7 of 12 reports")).toBeVisible()
    expect(section()).not.toHaveTextContent("It would have answered")
  })

  it("does not say which version observes when another playbook has the settings of an earlier one", async () => {
    answer = totals({ playbooks: [version({ playbook_hash: "before", events: 40, real_outcomes: { mitigated: 30 } }), version()] })
    await open()
    expect(screen.getByText("It is not known which version observes now")).toBeVisible()
    expect(section()).not.toHaveTextContent("It would have answered")
    expect(screen.getByText("Would have answered 30 of 40 reports")).toBeVisible()
    expect(screen.getByText("Would have answered 7 of 12 reports")).toBeVisible()
  })

  it("names the rule that would have been live, not the one that was asked for", async () => {
    records = [record(5, { effect: "extend", effective_action_type: "police", effective_rate_bps: 5e6 }), record(4)]
    await open()
    expect(screen.getByText(/^Would have extended a rule: limit to 5.Mbps$/)).toBeVisible()
    expect(screen.getByText("Would have dropped it")).toBeVisible()
  })

  it("says that a blackhole with providers would have stayed as it is", async () => {
    records = [record(5, { action_type: "blackhole", effect: "covered", effective_action_type: "blackhole", effective_rate_bps: null })]
    await open()
    expect(screen.getByText("Would have changed nothing: a blackhole with transit providers covers the address already")).toBeVisible()
    expect(screen.queryByText("Would have blackholed the address")).not.toBeInTheDocument()
  })

  it("does not show the rules of the time before beside the new totals", async () => {
    await open()
    expect(screen.getByText("2001:db8::7")).toBeVisible()
    controller.route("GET", RULES, () => new Promise<Response>(() => {}))
    fireEvent.change(screen.getByLabelText("Time of the records"), { target: { value: "24h" } })
    await waitFor(() => expect(controller.calls("GET", RULES)).toHaveLength(2))
    expect(section()).toHaveTextContent("It would have answered 7 of 12 reports.")
    expect(screen.queryByText("2001:db8::7")).not.toBeInTheDocument()
    expect(line("Addresses")).toHaveTextContent("…")
  })

  it("says when the count is not exact, the list is cut off and the records are younger than the time", async () => {
    answer = totals({ playbooks: [version({ real_outcomes: { mitigated: 5, failed: 1 } })], oldest_kept: "2026-12-20T08:00:00Z", has_more: true })
    hasMore = true
    await open()
    expect(section()).toHaveTextContent("It would have answered at most 6 of 12 reports.")
    expect(line("Addresses")).toHaveTextContent("At least 2")
    expect(section()).toHaveTextContent("From the newest 4 records.")
    expect(within(section()).getByRole("button", { name: "Load more" })).toBeVisible()
    expect(section()).toHaveTextContent(/go back only to .*20 Dec/)
    expect(section()).toHaveTextContent("There are more versions.")
  })

  it("does not count addresses when the loaded records are all of other versions", async () => {
    records = [record(1, { playbook_hash: "before" })]
    hasMore = true
    await open()
    expect(line("Addresses")).toHaveTextContent("Not known")
    expect(section()).toHaveTextContent("None of its records is among the newest ones that are loaded.")
  })

  it("shows the VPN scope of an observed rule", async () => {
    records = [{
      ...record(4),
      match_criteria: {
        scope: { name: "TRANSIT", identity: { family: "ipv4", rd: "64500:40" }, route_targets: ["64500:777"] },
        dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53],
      },
    }]

    await open()

    expect(section()).toHaveTextContent("TRANSIT · VPNv4 · RD 64500:40 · RT 64500:777")
  })

  it("says what is not checked, all of it on demand", async () => {
    await open()
    expect(section()).toHaveTextContent("Whether the speaker and the routers would take a rule is not checked.")
    expect(screen.getByText("Whether the speaker takes the rule")).not.toBeVisible()
    fireEvent.click(screen.getByText("Everything that is not checked"))
    expect(screen.getByText("Whether the speaker takes the rule")).toBeVisible()
    expect(screen.getByText("A new limit")).toBeVisible()
  })
})

describe("no numbers", () => {
  it("tells no records in this time from everything else, and asks for no rules then", async () => {
    answer = totals({ playbooks: [], observing_without_records: ["trial"], oldest_kept: null })
    await open()
    expect(screen.getByText("No records in this time")).toBeVisible()
    expect(section()).not.toHaveTextContent(/\b0\b/)
    expect(controller.calls("GET", RULES)).toHaveLength(0)
  })

  it("tells a controller that keeps no records", async () => {
    controller.route("GET", TOTALS, () => json({ code: "route_not_found", error: "route not found" }, 404))
    await open()
    expect(screen.getByText("This controller keeps no such records")).toBeVisible()
    expect(within(section()).queryByRole("alert")).not.toBeInTheDocument()
  })

  it("tells a read that failed, and reads again", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {})
    controller.route("GET", TOTALS, () => failure(503))
    await open()
    expect(within(section()).getByRole("alert")).toHaveTextContent("The records could not be loaded")
    expect(section()).not.toHaveTextContent("No records")
    controller.route("GET", TOTALS, () => json(answer))
    await act(async () => { fireEvent.click(within(section()).getByRole("button", { name: "Retry" })) })
    await settle()
    expect(section()).toHaveTextContent("It would have answered 7 of 12 reports.")
  })

  it("keeps the counts when only the rules fail", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {})
    controller.route("GET", RULES, () => failure(503))
    await open()
    expect(section()).toHaveTextContent("It would have answered 7 of 12 reports.")
    expect(line("Addresses")).toHaveTextContent("Not known")
    expect(within(section()).getByRole("alert")).toHaveTextContent("The rules could not be loaded")
  })
})

describe("which playbooks have it", () => {
  it("is not there for one that is enforced", async () => {
    await open("edge")
    expect(screen.getByRole("heading", { level: 2, name: "edge" })).toBeVisible()
    expect(screen.queryByRole("region", { name: "What it would have done" })).not.toBeInTheDocument()
    expect(controller.calls("GET", TOTALS)).toHaveLength(0)
  })

  it("goes by what the controller uses, not by a draft", async () => {
    await open()
    editPlaybook("trial")
    fireEvent.click(screen.getByRole("radio", { name: "Enforce" }))
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(screen.getByText("Not saved yet")).toBeVisible()
    expect(section()).toBeVisible()
    openPlaybook("edge")
    editPlaybook("edge")
    fireEvent.click(screen.getByRole("radio", { name: "Observe" }))
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(screen.queryByRole("region", { name: "What it would have done" })).not.toBeInTheDocument()
  })
})
