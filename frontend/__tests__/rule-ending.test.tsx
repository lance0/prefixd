import { Suspense } from "react"
import { act, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { TIME_ZONE_STORAGE_KEY, TimeZoneProvider } from "@/components/time-zone-provider"
import type { Attack, AttackRule, Mitigation } from "@/lib/api"
import { formatTimestamp } from "@/lib/format"
import { failure, json, operatorResponse, signIn, useFakeController } from "./support/fake-controller"
import { at, renderLive, report, rule, serveInventory } from "./support/inventory"

const controller = useFakeController()
const ADDRESS = "203.0.113.20"
const DECISION: Mitigation["policy_decision"] = { status: "recorded", version: "v1", selection: { playbook: "udp", step_index: 0, rule_index: null, chunk_index: 0, original_vector: "udp_flood", effective_vector: "udp_flood", fallback_reason: null }, reason: "matched" }

const REASONS: [string, RegExp][] = [
  ["blackhole", /A blackhole is never extended\. Add a rule by hand/],
  ["withdrawal_waiting", /Its removal is already waiting/],
  ["paused", /Automation is paused\. Resume it before this time, or add a rule by hand\./],
  ["safelisted", /on the list of protected addresses\. Take it off/],
  ["ownership_conflict", /Another rule is for the same traffic.*Keep only one/],
  ["policy_changed", /The playbooks do not ask for this rule any more\. Change them back/],
  ["no_renewing_attack", /No open attack extends this rule/],
  ["limit_reached", /It cannot be extended any longer\. Add a rule by hand/],
  ["reason_of_next_year", /It is not extended, and the reason is not known here\. Add a rule by hand/],
]

const live = (own: Partial<AttackRule> = {}): AttackRule => ({ mitigation_id: "one", action_type: "police", expires_at: at(100), ...own })
/** As the list has it. */
const listed = ({ mitigation_id, action_type, expires_at }: AttackRule): AttackRule => ({ mitigation_id, action_type, expires_at })
const attackWith = (rules: AttackRule[]): Attack => ({ state: "open", coverage: "all", rules_refused: 0, rules_live: rules.length, rules, closes_at: at(20_000) })

function serve(rules: AttackRule[], own: Partial<Attack> = {}) {
  const attack = { ...attackWith(rules), ...own }
  const event = report("one", ADDRESS, { source: "fastnetmon", attack: { ...attack, rules: rules.map(listed) } })
  controller.route("GET", "/v1/events", () => json({ events: [event], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/events/one", () => json({ ...event, attack }))
}

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  serveInventory(controller, {})
})

const details = () => within(screen.getByRole("complementary", { name: "Details" }))
const lines = () => details().getAllByRole("link", { name: /^(Limit|Drop|Blackhole)/ })
const line = async (words: RegExp) => waitFor(() => details().getAllByRole("link", { name: words })[0])
const openReport = () => renderLive(<EventsContentLive />, "/events?id=one")
const again = (mutate: ReturnType<ReturnType<typeof renderLive>["mutate"]>) => act(async () => { await mutate(() => true).catch(() => {}) })

describe("the live rules in a report", () => {
  it("say until when each one is extended, and keep the words and the order when a deadline moves", async () => {
    const [first, second] = [at(9_000), at(12_000)]
    const two = (deadline: number) => [live({ mitigation_id: "late", expires_at: at(50), automatic_stop_at: second }), live({ expires_at: at(deadline), automatic_stop_at: first })]
    serve(two(100))
    const { mutate } = openReport()
    await line(/^Limit, extended automatically until/)
    const before = lines().map((link) => link.textContent)
    expect(before).toEqual([first, second].map((stop) => `Limit, extended automatically until ${formatTimestamp(stop)}`))
    expect(lines()[0].querySelector("time")).not.toHaveClass("text-warning")

    // The controller sends them by their deadline, so an extension also changes their order there.
    serve(two(10))
    const read = controller.calls("GET", "/v1/events/one").length
    await again(mutate())
    await waitFor(() => expect(controller.calls("GET", "/v1/events/one").length).toBeGreaterThan(read))
    expect(lines().map((link) => link.textContent)).toEqual(before)
    // A screen reader is not told about it either.
    expect(lines()[0].closest("[aria-live], [role=status], [role=timer]")).toBeNull()
  })

  it.each(REASONS)("say what is wrong and what to do for %s", async (reason, words) => {
    const end = at(100)
    serve([live({ expires_at: end, automatic_stop_at: end, renewal_blocked_reason: reason })])
    openReport()
    expect(await line(/^Limit, ends/)).toHaveTextContent(`Limit, ends ${formatTimestamp(end)}`)
    expect(details().getByText(words)).toBeInTheDocument()
  })

  it("say no more than the end on the last step, where nothing is wrong", async () => {
    const end = at(3_000)
    serve([live({ expires_at: end, automatic_stop_at: end })])
    openReport()
    expect((await line(/^Limit, ends/)).nextElementSibling).toBeNull()
  })

  it("stand out when they stop within 15 minutes, while the attack is open", async () => {
    const soon = [live({ automatic_stop_at: at(890) }), live({ mitigation_id: "two", automatic_stop_at: at(930) })]
    serve(soon)
    const { unmount } = openReport()
    await line(/^Limit, extended/)
    expect(lines().map((link) => link.querySelector("time")!.classList.contains("text-warning"))).toEqual([true, false])
    unmount()
    serve(soon, { state: "ended", coverage: undefined, ended_at: at(-5), ended_by: "unban" })
    openReport()
    await line(/^Limit, extended/)
    expect(lines()[0].querySelector("time")).not.toHaveClass("text-warning")
  })

  it("have their times in the chosen zone", async () => {
    localStorage.setItem(TIME_ZONE_STORAGE_KEY, "America/New_York")
    const stop = at(9_000)
    serve([live({ automatic_stop_at: stop })])
    renderLive(<TimeZoneProvider><EventsContentLive /></TimeZoneProvider>, "/events?id=one")
    expect(await line(/^Limit, extended/)).toHaveTextContent(formatTimestamp(stop, "America/New_York"))
    expect(formatTimestamp(stop, "America/New_York")).not.toBe(formatTimestamp(stop))
  })

  it("show the deadline as before with an older controller", async () => {
    const end = at(100)
    serve([live({ expires_at: end })])
    controller.route("GET", "/v1/events/one", () => json({ error: "not found" }, 404))
    const { unmount } = openReport()
    expect(await line(/^Limit, ends/)).toHaveTextContent(formatTimestamp(end))
    unmount()
    // It has the read, but not the fields.
    serve([live({ expires_at: end })])
    openReport()
    expect(await line(/^Limit, ends/)).toHaveTextContent(formatTimestamp(end))
  })

  it("do not show the next deadline as the end when the read fails", async () => {
    serve([live({ automatic_stop_at: at(9_000) })])
    const { mutate } = openReport()
    await line(/^Limit, extended/)
    controller.route("GET", "/v1/events/one", () => failure(502))
    await again(mutate())
    await waitFor(() => expect(details().getByText("When it ends could not be read.")).toBeInTheDocument())
    expect(lines().map((link) => link.textContent)).toEqual(["Limit"])
  })

  it("are not read again for a report without one", async () => {
    serve([], { coverage: "none", rules_live: 0 })
    openReport()
    await waitFor(() => expect(details().getByText("This attack is still open and has no live rule.")).toBeInTheDocument())
    expect(controller.calls("GET", "/v1/events/one")).toHaveLength(0)
  })
})

describe("the end of a rule on its page", () => {
  let view: ReturnType<typeof renderLive>

  const open = async (own: Partial<Mitigation> = {}) => {
    controller.route("GET", "/v1/mitigations/one", () => json(rule("one", ADDRESS, { action_type: "police", rate_bps: 1e8, policy_decision: DECISION, ...own })))
    const params = Promise.resolve({ id: "one" })
    await act(async () => { view = renderLive(<Suspense><MitigationDetailPage params={params} /></Suspense>, "/mitigations/one") })

    return waitFor(() => screen.getByText("Ends", { selector: "dt" }).nextElementSibling!)
  }

  it("is the time at which prefixd stops, not the next deadline", async () => {
    const stop = at(9_000)
    serve([live({ automatic_stop_at: stop })])
    const end = await open()
    await waitFor(() => expect(end).toHaveTextContent(`Extended automaticallyUntil ${formatTimestamp(stop)} if the attack stays open`))
    expect(within(end as HTMLElement).queryByRole("timer")).toBeNull()
  })

  it("has the reason when nothing extends it", async () => {
    const stop = at(900)
    serve([live({ expires_at: stop, automatic_stop_at: stop, renewal_blocked_reason: "paused" })])
    const end = await open({ expires_at: stop })
    await waitFor(() => expect(end).toHaveTextContent(/At \d\d:\d\d\. Automation is paused\. Resume it before this time/))
    expect(within(end as HTMLElement).getByRole("timer")).toBeInTheDocument()
  })

  it.each([
    ["the attack is over", () => serve([live({ automatic_stop_at: at(9_000) })], { state: "ended" })],
    ["the controller is older", () => serve([live()])],
    ["its attack is not known", () => serve([live({ mitigation_id: "another", automatic_stop_at: at(9_000) })])],
    ["the read fails", () => { serve([]); controller.route("GET", "/v1/events/one", () => failure(502)) }],
  ])("is the deadline as before when %s", async (_name, prepare) => {
    prepare()
    const end = await open()
    await waitFor(() => expect(controller.calls("GET", "/v1/events/one").length).toBeGreaterThan(0))
    await act(async () => {})
    expect(end).toHaveTextContent(/At \d\d:\d\d/)
    expect(end).not.toHaveTextContent("Extended")
  })

  it("is the deadline again when the read fails later", async () => {
    serve([live({ automatic_stop_at: at(9_000) })])
    const end = await open()
    await waitFor(() => expect(end).toHaveTextContent("Extended automatically"))
    controller.route("GET", "/v1/events/one", () => failure(502))
    await again(view.mutate())
    await waitFor(() => expect(end).toHaveTextContent(/At \d\d:\d\d/))
    expect(end).not.toHaveTextContent("Extended")
  })

  it("is not asked for a rule that a person added", async () => {
    serve([live({ automatic_stop_at: at(9_000) })])
    await open({ policy_decision: null })
    expect(controller.calls("GET", "/v1/events/one")).toHaveLength(0)
  })
})
