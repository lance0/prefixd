import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import type { AutomationChangeResponse, AutomationReview, AutomationStatus, HealthResponse } from "@/lib/api"
import { deferred, inToast, json, operatorResponse, renderApp, settle, signIn, timeoutWithTestClock, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const PAUSE = "/v1/automation/pause"
const RESUME = "/v1/automation/resume"

/** What the controller has stored. */
let stored: AutomationStatus
let served: Partial<HealthResponse>
let review: Partial<AutomationReview>

const paused = (revision: number, by = "bob", reason = "wrong counters"): AutomationStatus => ({ state: "paused", revision, paused_at: "2026-12-20T08:00:00Z", paused_by: by, reason })
const active = (revision: number): AutomationStatus => ({ state: "active", revision })
const refusal = (status: number, code: string, error = code) => json({ error, code }, status)
const saved = (answer: Partial<AutomationChangeResponse> = {}) => json({ ...stored, changed: true, durable: true, ...answer })
const sentReason = (body: string | null) => (JSON.parse(body ?? "{}") as { reason: string }).reason

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  stored = active(4)
  review = { paused_events_total: 1204, expiring_soon: [], unprotected_attacks_total: 0, unprotected_attacks: [] }
  served = {
    status: "healthy", mode: "enforced", version: "0.31.1", pop: "iad1", uptime_seconds: 60, bgp_sessions: {}, active_mitigations: 0, database: "connected",
    gobgp: { status: "connected" }, auth_mode: "credentials", operations: { status: "ok", incidents: [] }, protection_warnings: [], playbook_ttl_warnings: [],
  }
  controller.route("GET", "/v1/health/detail", () => json({ automation: stored, ...served }))
  controller.route("GET", "/v1/pops", () => json([]))
  controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
  controller.route("GET", "/v1/automation", () => json(stored))
  controller.route("GET", "/v1/automation/review", () => json({ ...stored, ...review }))
  controller.route("POST", PAUSE, ({ body }) => { stored = paused(stored.revision! + 1, "alice", sentReason(body)); return saved({ local_drain: "finished" }) })
  controller.route("POST", RESUME, () => { stored = active(stored.revision! + 1); return saved() })
})

afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

async function show() {
  const view = renderApp(<AdminPage />, { url: "/admin" })
  await screen.findByRole("region", { name: "This controller" })
  await settle()

  return { ...view, poll: async () => { await view.mutate()("health-detail"); await settle() } }
}

const line = () => within(screen.getByRole("region", { name: "This controller", hidden: true })).getByText("Automation", { selector: "dt" }).closest("div")!

const button = (kind: "Pause" | "Resume") => screen.getByRole("button", { name: `${kind} automation` })

async function ask(kind: "Pause" | "Resume") {
  fireEvent.click(button(kind))
  const dialog = await screen.findByRole("alertdialog", { name: `${kind} automation at iad1?` })
  const submit = within(dialog).getByRole("button", { name: `${kind} automation` })
  const reason = within(dialog).getByLabelText(kind === "Pause" ? "Reason to pause" : "Reason to resume")

  return { dialog, submit, reason }
}

async function send(kind: "Pause" | "Resume", why = "test") {
  const asked = await ask(kind)
  fireEvent.change(asked.reason, { target: { value: why } })
  await waitFor(() => expect(asked.submit).toBeEnabled())
  asked.submit.focus()
  fireEvent.click(asked.submit)
  await settle()

  return asked
}

const isClosed = () => waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())

describe("who can pause", () => {
  it.each([["credentials", operatorResponse("admin")], ["none", null]] as const)("offers it to an admin: %s", async (mode, operator) => {
    signIn(controller, mode, operator)
    await show()
    expect(button("Pause")).toBeEnabled()
  })

  it.each(["operator", "viewer"] as const)("has no button for a role %s, on or paused", async (role) => {
    signIn(controller, "credentials", operatorResponse(role))
    const { poll } = await show()
    expect(line()).toHaveTextContent("AutomationOn")
    expect(screen.queryByRole("button", { name: /automation/i })).not.toBeInTheDocument()
    stored = paused(5)
    await poll()
    expect(line()).toHaveTextContent("AutomationPaused")
    expect(screen.queryByRole("button", { name: /automation/i })).not.toBeInTheDocument()
  })

  it.each([
    ["is not known", { automation: { state: "unknown" } }],
    ["is not reported", { automation: undefined }],
    ["is that of a standby", { status: "standby" }],
  ] as const)("has no button when the state %s", async (_, change) => {
    Object.assign(served, change)
    await show()
    expect(screen.queryByRole("button", { name: /automation/i })).not.toBeInTheDocument()

    if ("automation" in change) expect(line()).toHaveTextContent("AutomationNot known")
  })
})

it("shows a pause next to two open incidents, with the button and without a link to this page", async () => {
  stored = paused(7)
  const incident = { pop: "iad1", opened_at: "2026-12-20T08:00:00Z", updated_at: "2026-12-20T09:00:00Z", resolved_at: null }
  served.status = "degraded"
  served.operations = {
    status: "degraded",
    incidents: [
      { ...incident, incident_id: "inc-1", kind: "controller", causes: ["database_unavailable"] },
      { ...incident, incident_id: "inc-2", kind: "detector", causes: ["detector_silent"] },
    ],
  }
  await show()
  const health = within(screen.getByRole("region", { name: "Health" }))
  expect(health.getAllByRole("listitem").map((item) => item.querySelector("strong")?.textContent?.replace(/ open since.*/, ""))).toEqual(["Controller incident", "Detector incident", "Automation is paused."])
  expect(health.queryByRole("link", { name: "Settings > System" })).not.toBeInTheDocument()
  expect(health.getByLabelText("Open controller incident")).toHaveTextContent("inc-1")
  expect(health.getByLabelText("Open detector incident")).toHaveTextContent("inc-2")
  expect(button("Resume")).toBeEnabled()
})

describe("a pause", () => {
  it("says what stops and what goes on, needs a reason, and puts the focus back on the button", async () => {
    await show()
    const { dialog, submit, reason } = await ask("Pause")
    expect(dialog).toHaveTextContent("Detectors add and extend no rules until an admin resumes.")
    expect(dialog).toHaveTextContent("still end on time, also during an attack")
    expect(reason).toHaveFocus()
    expect(submit).toBeDisabled()
    fireEvent.change(reason, { target: { value: "   " } })
    expect(submit).toBeDisabled()
    fireEvent.change(reason, { target: { value: " mirrored traffic " } })
    fireEvent.click(submit)
    await isClosed()
    expect(controller.calls("POST", PAUSE).map(({ body }) => body)).toEqual(['{"reason":"mirrored traffic","expected_revision":4}'])
    expect(line()).toHaveTextContent("AutomationPaused")
    expect(line()).not.toHaveTextContent("may still add")
    expect(await screen.findByText("Automation is paused", inToast)).toBeInTheDocument()
    await waitFor(() => expect(button("Resume")).toHaveFocus())
  })

  it("puts the focus back after Escape and sends nothing", async () => {
    await show()
    await ask("Pause")
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })
    await isClosed()
    await waitFor(() => expect(button("Pause")).toHaveFocus())
    expect(controller.calls("POST", PAUSE)).toHaveLength(0)
  })

  it("sends one request for a double click, and shows no new state before the answer", async () => {
    const answer = deferred<Response>()
    controller.route("POST", PAUSE, () => answer.promise)
    await show()
    const { dialog, submit, reason } = await ask("Pause")
    fireEvent.change(reason, { target: { value: "test" } })
    // Both before the button can show that it is disabled.
    act(() => { submit.click(); submit.click() })
    await settle()
    expect(controller.calls("POST", PAUSE)).toHaveLength(1)
    expect(within(dialog).getByRole("button", { name: "Pausing…" })).toHaveAttribute("aria-disabled", "true")
    expect(line()).toHaveTextContent("AutomationOn")
    stored = paused(5, "alice", "test")
    answer.resolve(saved({ local_drain: "finished" }))
    await isClosed()
    expect(line()).toHaveTextContent("AutomationPaused")
  })

  it("does not take its own saved pause for one of somebody else while the answer is on its way", async () => {
    const answer = deferred<Response>()
    controller.route("POST", PAUSE, () => { stored = paused(5, "alice", "test"); return answer.promise })
    const { poll } = await show()
    const { dialog } = await send("Pause")
    await poll()
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
    answer.resolve(saved({ local_drain: "finished" }))
    await isClosed()
  })

  it.each(["unknown", undefined] as const)("says that a rule may still come when local_drain is %s, until the state changes", async (drain) => {
    controller.route("POST", PAUSE, ({ body }) => { stored = paused(5, "alice", sentReason(body)); return saved({ local_drain: drain }) })
    const { poll } = await show()
    await send("Pause")
    await isClosed()
    expect(line()).toHaveTextContent("A report from before the pause may still add a rule. Check the active rules.")

    controller.route("POST", RESUME, () => refusal(429, "rate_limited"))
    await send("Resume")
    fireEvent.click(screen.getByRole("button", { name: "Keep paused" }))
    await isClosed()
    expect(line()).toHaveTextContent("may still add a rule")
    expect(within(line()).getByRole("link", { name: "active rules" })).toHaveAttribute("href", "/mitigations")
    stored = active(6)
    await poll()
    expect(line()).toHaveTextContent("AutomationOn")
    expect(line()).not.toHaveTextContent("may still add")
  })

  it("does not put its late answer over a newer state", async () => {
    const answer = deferred<Response>()
    const late = paused(1, "alice", "test")
    stored = active(0)
    controller.route("POST", PAUSE, () => answer.promise)
    const { poll } = await show()
    await send("Pause")
    stored = active(2)
    await poll()
    controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)
    const reads = controller.calls("GET", "/v1/health/detail").length
    answer.resolve(json({ ...late, changed: true, durable: true, local_drain: "finished" }))
    await isClosed()
    expect(line()).toHaveTextContent("AutomationOn")
    expect(line()).toHaveTextContent("Automation was changed again before the answer arrived. This is the newer state.")
    expect(screen.queryByText("Automation is paused", inToast)).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/health/detail")).toHaveLength(reads + 1)
  })

  it("says that the reason was not saved when somebody else was first", async () => {
    controller.route("POST", PAUSE, () => { stored = paused(5); return saved({ changed: false, local_drain: "finished" }) })
    await show()
    await send("Pause")
    await isClosed()
    expect(line()).toHaveTextContent("Automation was paused already by bob: wrong counters. Your reason was not saved.")
    expect(screen.queryByText("Automation is paused", inToast)).not.toBeInTheDocument()
  })
})

describe("a resume", () => {
  beforeEach(() => { stored = paused(7) })

  it("shows the review first, needs a reason, and puts the focus back on the button", async () => {
    const read = deferred<Response>()
    controller.route("GET", "/v1/automation/review", () => read.promise)
    await show()
    const { dialog, submit, reason } = await ask("Resume")
    fireEvent.change(reason, { target: { value: "detector fixed" } })
    expect(dialog).toHaveTextContent(/Paused since .+ by bob: wrong counters\./)
    expect(dialog).toHaveTextContent("Reading what the pause held back…")
    expect(submit).toBeDisabled()
    const lost = ["203.0.113.1", "203.0.113.1", "203.0.113.2", "198.51.100.0/24", "203.0.113.4"].map((victim_ip, index) => ({ mitigation_id: `m-${index}`, victim_ip }))
    read.resolve(json({ ...stored, ...review, expiring_soon: [{ mitigation_id: "m", victim_ip: "203.0.113.9", expires_at: "2026-12-20T08:10:00Z" }], unprotected_attacks_total: 5, unprotected_attacks: lost }))
    const numbers = await within(dialog).findByRole("list", { name: "Since the pause" })
    expect(within(numbers).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "1,204 reports held back", "1 rule ends within 15 minutes", "5 rules of open attacks ended", "203.0.113.1203.0.113.2198.51.100.0/24and 1 more",
    ])
    expect(within(numbers).getAllByRole("link").map((link) => link.getAttribute("href"))).toEqual(["/ip-history?ip=203.0.113.1", "/ip-history?ip=203.0.113.2"])
    fireEvent.change(reason, { target: { value: "" } })
    expect(submit).toBeDisabled()
    fireEvent.change(reason, { target: { value: "detector fixed" } })
    fireEvent.click(submit)
    await isClosed()
    expect(controller.calls("POST", RESUME).map(({ body }) => body)).toEqual(['{"reason":"detector fixed","expected_revision":7}'])
    expect(line()).toHaveTextContent("AutomationOn")
    await waitFor(() => expect(button("Pause")).toHaveFocus())
  })

  it("says that the review could not be read, and still allows the resume", async () => {
    controller.route("GET", "/v1/automation/review", () => refusal(503, "automation_state_unavailable"))
    await show()
    const { dialog, submit, reason } = await ask("Resume")
    await waitFor(() => expect(dialog).toHaveTextContent("What the pause held back could not be read, so it is not known."))
    expect(within(dialog).queryByRole("list", { name: "Since the pause" })).not.toBeInTheDocument()
    fireEvent.change(reason, { target: { value: "fixed" } })
    fireEvent.click(submit)
    await isClosed()
    expect(line()).toHaveTextContent("AutomationOn")
  })

  it("reads the review again with every opening", async () => {
    await show()
    const { dialog } = await ask("Resume")
    await waitFor(() => expect(dialog).toHaveTextContent("1,204 reports held back"))
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep paused" }))
    await isClosed()
    controller.route("GET", "/v1/automation/review", () => deferred<Response>().promise)
    const again = await ask("Resume")
    expect(again.dialog).not.toHaveTextContent("1,204")
    expect(again.dialog).toHaveTextContent("Reading what the pause held back…")
  })
})

describe("an answer that is missing or not clear", () => {
  const lost = () => { throw new TypeError("connection lost") }

  it("finds out that the pause was saved", async () => {
    controller.route("POST", PAUSE, ({ body }) => { stored = paused(5, "alice", sentReason(body)); return lost() })
    await show()
    await send("Pause")
    await isClosed()
    expect(line()).toHaveTextContent("The answer of the controller was lost, but automation is paused. A report from before the pause may still add a rule.")
    await waitFor(() => expect(button("Resume")).toHaveFocus())
  })

  it("does not take the pause of somebody else for its own", async () => {
    controller.route("POST", PAUSE, () => { stored = paused(5); return lost() })
    await show()
    await send("Pause")
    await isClosed()
    expect(line()).toHaveTextContent("Automation is paused by bob: wrong counters. Your reason was not saved.")
  })

  it("finds out that the resume was saved", async () => {
    stored = paused(7)
    controller.route("POST", RESUME, () => { stored = active(8); return lost() })
    await show()
    await send("Resume")
    await isClosed()
    expect(line()).toHaveTextContent("AutomationOn")
    expect(line()).toHaveTextContent("The answer of the controller was lost, but automation is on.")
  })

  it.each([
    ["no answer", lost],
    ["a 503 that confirms nothing", () => refusal(503, "automation_state_unavailable")],
    ["a gateway failure", () => refusal(502, "upstream_unreachable")],
    ["a 409 that is not from the controller", () => new Response("conflict", { status: 409 })],
    ["a 200 without a body", () => new Response(null, { status: 200 })],
    ["a 200 with the old state", () => saved()],
    ["a 200 that is not durable", () => json({ ...paused(5), changed: true, durable: false })],
  ])("reads the state again after %s, and lets a person try again when nothing was saved", async (_, answer) => {
    controller.route("POST", PAUSE, answer)
    await show()
    const { dialog, submit, reason } = await send("Pause")
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("The controller did not confirm the change. Automation is still on. You can try again."))
    expect(controller.calls("GET", "/v1/automation")).toHaveLength(1)
    expect(line()).toHaveTextContent("AutomationOn")
    expect(reason).toHaveValue("test")
    controller.route("POST", PAUSE, () => { stored = paused(5, "alice", "test"); return saved({ local_drain: "finished" }) })
    fireEvent.click(submit)
    await isClosed()
    expect(line()).toHaveTextContent("AutomationPaused")
  })

  it("notices a request that lands after the state was read again", async () => {
    controller.route("POST", PAUSE, lost)
    const { poll } = await show()
    const { dialog, submit } = await send("Pause")
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation is still on."))
    stored = paused(5, "alice", "test")
    await poll()
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation is paused already by alice: test.")
    expect(submit).toBeDisabled()
  })

  it("says Not known, and not On, until the state can be read", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    controller.route("POST", PAUSE, () => {
      controller.route("GET", "/v1/health/detail", () => json({ ...served, automation: { state: "unknown" } }))
      controller.route("GET", "/v1/automation", () => json({ state: "unknown", code: "automation_state_unavailable" }, 503))

      return lost()
    })
    await show()
    const { dialog, submit, reason } = await send("Pause")
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Whether automation is paused is not known now."))
    expect(line()).toHaveTextContent("AutomationNot known")
    expect(submit).toBeDisabled()
    expect(reason).toHaveFocus()
    expect(within(dialog).getByRole("button", { name: "Close" })).toBeEnabled()
    stored = paused(5, "alice", "test")
    controller.route("GET", "/v1/health/detail", () => json({ automation: stored, ...served }))
    controller.route("GET", "/v1/automation", () => json(stored))
    await vi.advanceTimersByTimeAsync(5000)
    await isClosed()
    expect(line()).toHaveTextContent("AutomationPaused")
  })

  it("does not go on showing the state from before a lost answer while nothing newer is read", async () => {
    controller.route("POST", PAUSE, () => {
      controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)
      controller.route("GET", "/v1/automation", () => deferred<Response>().promise)

      return lost()
    })
    await show()
    await send("Pause")
    await waitFor(() => expect(line()).toHaveTextContent("AutomationNot known"))
  })

  it("gives up on a controller that never answers, and reads the state again", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    timeoutWithTestClock()
    controller.route("POST", PAUSE, () => deferred<Response>().promise)
    await show()
    const { dialog } = await send("Pause")
    await vi.advanceTimersByTimeAsync(59_000)
    expect(within(dialog).getByRole("button", { name: "Pausing…" })).toBeInTheDocument()
    expect(controller.calls("GET", "/v1/automation")).toHaveLength(0)
    await vi.advanceTimersByTimeAsync(2000)
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation is still on. You can try again."))
  })
})

describe("a refusal", () => {
  it.each([
    [403, "forbidden", "Only an admin of this location can pause and resume automation."],
    [409, "conflict", "conflict"],
    [503, "standby", "Controller standby. This controller cannot change rules; retry against the active controller."],
    [503, "fence_lost", "Controller lost the fence for this request; retry against the active controller."],
  ])("of %i %s changes nothing and says so", async (status, code, text) => {
    controller.route("POST", PAUSE, () => refusal(status, code))
    await show()
    const { dialog } = await send("Pause")
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent(`${text}Nothing was changed.`))
    expect(controller.calls("GET", "/v1/automation")).toHaveLength(0)
    expect(line()).toHaveTextContent("AutomationOn")
    expect(screen.queryByText("Automation is paused", inToast)).not.toBeInTheDocument()
  })
})

describe("somebody else changes the state while the dialog is open", () => {
  it("says who has paused already", async () => {
    const { poll } = await show()
    const { dialog, submit, reason } = await ask("Pause")
    fireEvent.change(reason, { target: { value: "test" } })
    stored = paused(5)
    await poll()
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation is paused already by bob: wrong counters.")
    expect(submit).toBeDisabled()
    expect(within(dialog).queryByRole("button", { name: "Keep it on" })).not.toBeInTheDocument()
  })

  it("does not pause what was paused and resumed meanwhile", async () => {
    const { poll } = await show()
    const { dialog, submit, reason } = await ask("Pause")
    fireEvent.change(reason, { target: { value: "test" } })
    await waitFor(() => expect(submit).toBeEnabled())
    stored = active(6)
    await poll()
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation was paused and resumed again meanwhile. Close this and start again")
    expect(submit).toBeDisabled()
  })

  it.each([
    ["resumed", active(8), "Automation is on already."],
    ["resumed and paused again", paused(9, "carol", "second fault"), "Automation was resumed and paused again meanwhile by carol: second fault. Close this and start again"],
  ])("does not resume what was %s meanwhile", async (_, now, text) => {
    stored = paused(7)
    const { poll } = await show()
    const { dialog, submit, reason } = await ask("Resume")
    fireEvent.change(reason, { target: { value: "test" } })
    await waitFor(() => expect(submit).toBeEnabled())
    stored = now
    await poll()
    expect(within(dialog).getByRole("alert")).toHaveTextContent(text)
    expect(submit).toBeDisabled()
  })

  it("looks again right before it resumes, so a newer pause stays", async () => {
    stored = paused(7)
    await show()
    const { dialog, submit, reason } = await ask("Resume")
    fireEvent.change(reason, { target: { value: "test" } })
    await waitFor(() => expect(submit).toBeEnabled())
    stored = paused(9, "carol", "second fault")
    fireEvent.click(submit)
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("paused again meanwhile by carol: second fault."))
    expect(controller.calls("POST", RESUME)).toHaveLength(0)
    expect(submit).toBeDisabled()
  })

  it("sends no resume when health shows a newer pause before the last look is answered", async () => {
    stored = paused(7)
    const look = deferred<Response>()
    controller.route("GET", "/v1/automation", () => look.promise)
    const { poll } = await show()
    const { dialog } = await send("Resume")
    stored = paused(9, "carol", "second fault")
    await poll()
    look.resolve(json(paused(7)))
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("paused again meanwhile by carol: second fault."))
    expect(controller.calls("POST", RESUME)).toHaveLength(0)
  })

  it("sends no resume when the state cannot be read right before it", async () => {
    stored = paused(7)
    controller.route("GET", "/v1/automation", () => json({ state: "unknown", code: "automation_state_unavailable" }, 503))
    await show()
    const { dialog } = await send("Resume")
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Whether automation is paused could not be read.Nothing was sent. You can try again."))
    expect(controller.calls("POST", RESUME)).toHaveLength(0)
    expect(line()).toHaveTextContent("AutomationPaused")
  })

  it("shows who paused when a pause meets a newer revision and keeps the typed reason", async () => {
    await show()
    const { dialog, submit, reason } = await ask("Pause")
    fireEvent.change(reason, { target: { value: "my reason" } })
    await waitFor(() => expect(submit).toBeEnabled())
    controller.route("POST", PAUSE, () => { stored = paused(5, "bob", "wrong counters"); return refusal(409, "conflict_automation_revision") })
    fireEvent.click(submit)
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation is paused already by bob: wrong counters."))
    expect(reason).toHaveValue("my reason")
    expect(submit).toBeDisabled()
    expect(line()).toHaveTextContent("AutomationPaused")
    expect(controller.calls("GET", "/v1/automation")).toHaveLength(1)
    expect(controller.calls("POST", PAUSE).map(({ body }) => body)).toEqual(['{"reason":"my reason","expected_revision":4}'])
    expect(screen.queryByText("Automation is paused", inToast)).not.toBeInTheDocument()
  })

  it("shows who paused again when a resume meets a newer revision and keeps the typed reason", async () => {
    stored = paused(7)
    await show()
    const { dialog, submit, reason } = await ask("Resume")
    fireEvent.change(reason, { target: { value: "detector fixed" } })
    await waitFor(() => expect(submit).toBeEnabled())
    controller.route("POST", RESUME, () => { stored = paused(9, "carol", "second fault"); return refusal(409, "conflict_automation_revision") })
    fireEvent.click(submit)
    await waitFor(() => expect(within(dialog).getByRole("alert")).toHaveTextContent("Automation was resumed and paused again meanwhile by carol: second fault. Close this and start again"))
    expect(reason).toHaveValue("detector fixed")
    expect(submit).toBeDisabled()
    expect(line()).toHaveTextContent("AutomationPaused")
    expect(controller.calls("POST", RESUME).map(({ body }) => body)).toEqual(['{"reason":"detector fixed","expected_revision":7}'])
  })
})

it("sends no expected revision when the controller reports none", async () => {
  stored = { state: "active" }
  controller.route("POST", PAUSE, ({ body }) => { stored = paused(5, "alice", sentReason(body)); return saved({ local_drain: "finished" }) })
  await show()
  await send("Pause", "test")
  await isClosed()
  expect(controller.calls("POST", PAUSE).map(({ body }) => body)).toEqual(['{"reason":"test"}'])
})
