import { Suspense } from "react"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { BlackholeDialog } from "@/components/dashboard/blackhole-dialog"
import { RulesView } from "@/components/dashboard/rules-view"
import { WithdrawnRule } from "@/components/dashboard/withdraw-confirm-dialog"
import type { Mitigation, UpstreamLine } from "@/lib/api"
import { recordControllerTime } from "@/lib/controller-clock"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const ID = "00000000-0000-4000-8000-000000000066"
const CREATE = "/v1/mitigations"
const DETAIL = `${CREATE}/${ID}`
const CHANGE = `${DETAIL}/upstreams`
const HOST = "203.0.113.10"
const ago = (seconds: number) => new Date(Date.now() - seconds * 1000).toISOString()

const PROVIDERS = [
  { name: "transit-a", tested_ipv4: "2026-12-01", tested_ipv6: null },
  { name: "transit-b", tested_ipv4: null, tested_ipv6: "2026-12-01" },
  { name: "transit-c", tested_ipv4: null, tested_ipv6: null },
]

const rule = (change: Partial<Mitigation> = {}): Mitigation => ({
  mitigation_id: ID, scope_hash: "s", status: "active", customer_id: null, service_id: null, pop: "test-pop", victim_ip: HOST, vector: "unknown",
  action_type: "blackhole", rate_bps: null, dst_prefix: `${HOST}/32`, protocol: null, dst_ports: [], created_at: ago(60), updated_at: "2026-12-26T00:00:00.000001Z",
  expires_at: ago(-1200), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "e", last_event_id: "e", reason: "by hand", acknowledged_at: null,
  acknowledged_by: null, origin_mode: "enforced", blackhole: { next_hop: "192.0.2.66", communities: ["65535:666"], large_communities: [] }, ...change,
})

const LINES: UpstreamLine[] = [
  { name: "transit-a", selected: true, state: "sent_to_edge_router", warning: "Drop not confirmed." },
  { name: "transit-b", selected: true, state: "waiting_for_session" },
  { name: "transit-c", selected: true, state: "unknown", warning: "Edge router 198.51.100.9 is not a peer of the speaker. Check edge_routers." },
  { name: "transit-d", selected: false, state: "not_selected" },
]

function configure(blackhole: object | null) {
  controller.route("GET", "/v1/config/settings", () => json({ settings: { pop: "test-pop", mode: "enforced", ...(blackhole ? { blackhole } : null) }, loaded_at: ago(60) }))
}

function hold(row: Mitigation, inList: Mitigation = row) {
  controller.route("GET", CREATE, () => json({ mitigations: [inList], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", DETAIL, () => json(row))
}

const bodies = (path: string) => controller.calls("POST", path).map(({ body }) => JSON.parse(body ?? ""))
const click = (role: "button" | "checkbox" | "radio", name: string | RegExp) => fireEvent.click(screen.getByRole(role, { name }))
/** Both before the button can show that it is disabled. */
const clickTwice = async (name: string) => {
  const button = screen.getByRole("button", { name })
  act(() => { button.click(); button.click() })
  await settle()
}
const type = (label: RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })

// Near midnight an end is on the next day, and then its date is shown too.
beforeEach(() => vi.useFakeTimers({ now: new Date("2026-12-26T12:00:00Z"), toFake: ["Date"] }))
afterEach(() => vi.useRealTimers())

beforeEach(() => {
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
  vi.stubGlobal("ResizeObserver", class { observe = vi.fn(); unobserve = vi.fn(); disconnect = vi.fn() })
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: ago(60) }))
  configure({ enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: PROVIDERS })
  hold(rule())
})

describe("a blackhole at transit providers", () => {
  /** The first step for two providers, one of them without a test for this address. */
  async function describeIt() {
    const view = renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await screen.findByRole("group", { name: "Transit providers" })
    type(/^Address/, HOST)
    click("checkbox", /^transit-a/)
    click("checkbox", /^transit-b/)
    click("radio", "30 minutes")
    type(/^Reason/, "attack")
    click("button", "Continue")
    // The settings are read again here.
    await settle()

    return view
  }

  async function send() {
    const view = await describeIt()
    click("checkbox", "Use transit-b without a test")
    type(/to confirm/, HOST)
    click("button", "Blackhole it")

    return view
  }

  it.each([false, true])("shows the current scope warning before confirmation without another checkbox (provider: %s)", async (provider) => {
    const warning = "The global table is separate from the VRF."
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await screen.findByRole("group", { name: "Transit providers" })
    type(/^Address/, HOST)
    if (provider) click("checkbox", /^transit-a/)
    click("radio", "30 minutes")
    type(/^Reason/, "attack")
    configure({ enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: PROVIDERS, warning })
    click("button", "Continue")
    expect(await screen.findByText(warning)).toBeVisible()
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
    expect(bodies(CREATE)).toEqual([])
    type(/to confirm/, HOST)
    expect(screen.getByRole("button", { name: "Blackhole it" })).toBeEnabled()
  })

  it("chooses nothing by itself and gives a provider at most an hour", async () => {
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    const group = await screen.findByRole("group", { name: "Transit providers" })
    expect(within(group).getAllByRole("checkbox")).toHaveLength(3)
    expect(within(group).queryAllByRole("checkbox", { checked: true })).toHaveLength(0)
    expect(screen.queryAllByRole("radio", { checked: true })).toHaveLength(0)
    type(/^Address/, "2001:db8::10")
    expect(screen.getByRole("checkbox", { name: /^transit-a/ })).toHaveAccessibleName("transit-a was never tested with IPv6")
    expect(screen.getByRole("checkbox", { name: /^transit-b/ })).toHaveAccessibleName("transit-b")
    click("radio", "Other")
    expect(screen.getByLabelText("Minutes from now")).toHaveAttribute("max", "120")
    click("checkbox", /^transit-b/)
    expect(screen.getByLabelText("Minutes from now")).toHaveAttribute("max", "60")
    type(/^Minutes/, "61")
    type(/^Reason/, "attack")
    fireEvent.submit(screen.getByLabelText(/^Reason/).closest("form")!)
    expect(screen.getByRole("alert")).toHaveTextContent("Choose when it ends.")
  })

  it("says what is lost and sends exactly the providers that were confirmed without a test", async () => {
    controller.route("POST", CREATE, () => json(rule(), 201))
    await describeIt()
    const dialog = screen.getByRole("dialog")
    expect(dialog).toHaveTextContent(/203\.0\.113\.10 will be unreachable from everywhere for traffic through transit-a and transit-b, until \d\d:\d\d UTC \(30 minutes\)\. ?Good traffic is lost too\./)
    expect(dialog).toHaveTextContent("It cannot see whether a provider drops anything.")
    expect(dialog).toHaveTextContent("transit-b was never tested with IPv4.")
    expect(dialog).not.toHaveTextContent("transit-a was never tested")
    const answer = screen.getByRole("checkbox", { name: "Use transit-b without a test" })
    expect(answer).not.toBeChecked()
    type(/to confirm/, HOST)
    expect(screen.getByRole("button", { name: "Blackhole it" })).toBeDisabled()
    fireEvent.submit(screen.getByLabelText(/to confirm/).closest("form")!)
    expect(controller.calls("POST", CREATE)).toHaveLength(0)
    fireEvent.click(answer)
    click("button", "Blackhole it")
    await waitFor(() => expect(bodies(CREATE)).toEqual([{
      action: "blackhole", victim_ip: HOST, confirm_victim_ip: HOST, reason: "attack", ttl_seconds: 1800,
      upstreams: ["transit-a", "transit-b"], confirm_untested_providers: ["transit-b"],
    }]))
  })

  it("shows a refused list, reads the settings again and confirms nothing by itself", async () => {
    controller.route("POST", CREATE, () => json({ code: "untested_provider_confirmation_required", error: "confirm_untested_providers must list exactly [\"transit-a\", \"transit-b\"]", details: { providers: ["transit-a", "transit-b"] } }, 400))
    await describeIt()
    configure({ enabled: true, leased: true, max_ttl_seconds: 3600, upstreams: PROVIDERS.map((provider) => ({ ...provider, tested_ipv4: null })) })
    click("checkbox", "Use transit-b without a test")
    type(/to confirm/, HOST)
    click("button", "Blackhole it")
    expect(await screen.findByRole("alert")).toHaveTextContent("must list exactly")
    expect(await screen.findByRole("checkbox", { name: "Use transit-a without a test" })).not.toBeChecked()
    expect(screen.getByRole("checkbox", { name: "Use transit-b without a test" })).not.toBeChecked()
    expect(screen.getByRole("button", { name: "Blackhole it" })).toBeDisabled()
    expect(controller.calls("POST", CREATE)).toHaveLength(1)
  })

  it("says that a 202 is saved and not confirmed, and opens the rule", async () => {
    controller.route("POST", CREATE, () => json(rule({ announcement_outcome: "unconfirmed" }), 202))
    const { router } = await send()
    expect(await screen.findAllByText("Blackhole saved, not confirmed yet")).not.toHaveLength(0)
    expect(screen.queryByText("Blackhole created")).not.toBeInTheDocument()
    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/mitigations/${ID}`))
    expect(controller.calls("POST", CREATE)).toHaveLength(1)
  })

  it("does not offer to send again after creation_unknown, and names where to look", async () => {
    controller.route("POST", CREATE, () => json({ code: "creation_unknown", error: "commit reply lost" }, 503))
    await send()
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Do not send it again.")
    expect(within(alert).getByRole("link", { name: "the rules for this address" })).toHaveAttribute("href", `/mitigations?q=${HOST}&status=all`)
    expect(within(alert).getByRole("link", { name: "the changes" })).toHaveAttribute("href", `/audit-log?victim_ip=${HOST}`)
    expect(screen.queryByRole("button", { name: "Blackhole it" })).not.toBeInTheDocument()
    fireEvent.submit(screen.getByRole("dialog").querySelector("form")!)
    await settle()
    expect(controller.calls("POST", CREATE)).toHaveLength(1)
  })

  it("sends one request for a double click", async () => {
    controller.route("POST", CREATE, () => deferred<Response>().promise)
    await describeIt()
    click("checkbox", "Use transit-b without a test")
    type(/to confirm/, HOST)
    await clickTwice("Blackhole it")
    expect(controller.calls("POST", CREATE)).toHaveLength(1)
  })

  it.each([
    ["blackholes are off", { enabled: false }, "Blackholes are off in the configuration now."],
    ["a chosen provider is gone", { upstreams: PROVIDERS.slice(1) }, "transit-a is not in the configuration any more. Choose again without it."],
    ["the chosen end is too late", { max_ttl_seconds: 600 }, "The chosen end is not possible any more. Go back and choose again."],
  ])("says why it cannot be sent when %s in the meantime", async (_, change, reason) => {
    const { mutate } = await describeIt()
    click("checkbox", "Use transit-b without a test")
    type(/to confirm/, HOST)
    configure({ enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: PROVIDERS, ...change })
    await act(async () => { await mutate()("config-settings") })
    expect(await screen.findByRole("alert")).toHaveTextContent(reason)
    expect(screen.getByRole("dialog")).not.toHaveTextContent("(0 minutes)")
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Blackhole it" })).toBeDisabled()
    fireEvent.submit(screen.getByLabelText(/to confirm/).closest("form")!)
    await settle()
    expect(controller.calls("POST", CREATE)).toHaveLength(0)
  })

  it("reads the configuration again before the operator confirms", async () => {
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await screen.findByRole("group", { name: "Transit providers" })
    configure({ enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: PROVIDERS.slice(1) })
    type(/^Address/, HOST)
    click("checkbox", /^transit-a/)
    click("radio", "30 minutes")
    type(/^Reason/, "attack")
    click("button", "Continue")
    await settle()
    expect(await screen.findByRole("alert")).toHaveTextContent("transit-a is not in the configuration any more.")
  })

  it("lets the operator take out a provider that is gone", async () => {
    const { mutate } = await describeIt()
    configure({ enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: [] })
    await act(async () => { await mutate()("config-settings") })
    click("button", "Back")
    expect(screen.getByRole("button", { name: "Continue" })).toBeDisabled()
    click("checkbox", "transit-a is not in the configuration any more")
    click("checkbox", "transit-b is not in the configuration any more")
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Continue" })).toBeEnabled()
  })

  it.each([
    ["at the own routers", [], {}],
    ["at a provider", ["transit-a"], { upstreams: ["transit-a"], confirm_untested_providers: [] }],
  ])("offers the maximum itself %s when it is below a minute", async (_, names, sent) => {
    configure({ enabled: true, leased: true, max_ttl_seconds: 30, upstreams: PROVIDERS })
    controller.route("POST", CREATE, () => json(rule(), 201))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await screen.findByRole("group", { name: "Transit providers" })
    type(/^Address/, HOST)
    names.forEach((name) => click("checkbox", name))
    expect(screen.getAllByRole("radio").map((radio) => radio.closest("label")?.textContent)).toEqual(["30 seconds"])
    expect(screen.queryByText(/^At most/)?.textContent ?? null).toBe(names.length > 0 ? "At most 30 seconds with a provider. You can move the end later." : null)
    click("radio", "30 seconds")
    type(/^Reason/, "attack")
    click("button", "Continue")
    await settle()
    expect(screen.getByRole("dialog")).toHaveTextContent(/until \d\d:\d\d UTC \(30 seconds\)/)
    type(/to confirm/, HOST)
    click("button", "Blackhole it")
    await waitFor(() => expect(bodies(CREATE)).toEqual([{ action: "blackhole", victim_ip: HOST, confirm_victim_ip: HOST, reason: "attack", ttl_seconds: 30, ...sent }]))
  })

  it("ties each warning to its answer when a name has a space", async () => {
    configure({ enabled: true, leased: true, max_ttl_seconds: 3600, upstreams: ["transit east", "transit west"].map((name) => ({ name, tested_ipv4: null, tested_ipv6: null })) })
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await screen.findByRole("group", { name: "Transit providers" })
    type(/^Address/, HOST)
    click("checkbox", /^transit east/)
    click("checkbox", /^transit west/)
    click("radio", "10 minutes")
    type(/^Reason/, "attack")
    click("button", "Continue")
    await settle()

    for (const name of ["transit east", "transit west"]) {
      expect(screen.getByRole("checkbox", { name: `Use ${name} without a test` })).toHaveAccessibleDescription(`${name} was never tested with IPv4. It can ignore the route, or drop more than this address.`)
    }
  })

  it("still reaches the own routers when the settings cannot be read, and says what is missing", async () => {
    controller.route("GET", "/v1/config/settings", () => failure(500))
    controller.route("POST", CREATE, () => json(rule(), 201))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    expect(await screen.findByText(/^The settings could not be read, so transit providers cannot be shown\./)).toBeInTheDocument()
    type(/^Address/, HOST)
    click("radio", "10 minutes")
    type(/^Reason/, "attack")
    click("button", "Continue")
    await settle()
    type(/to confirm/, HOST)
    click("button", "Blackhole it")
    await waitFor(() => expect(bodies(CREATE)).toEqual([{ action: "blackhole", victim_ip: HOST, confirm_victim_ip: HOST, reason: "attack", ttl_seconds: 600 }]))
  })
})

async function openRule(role: "admin" | "operator" = "admin") {
  signIn(controller, "credentials", operatorResponse(role))
  const view = await act(async () => renderApp(<Suspense fallback={null}><MitigationDetailPage params={Promise.resolve({ id: ID })} /></Suspense>, { url: `/mitigations/${ID}` }))
  await screen.findByRole("button", { name: "Withdraw" })
  await settle()

  return view
}

describe("a change of a live blackhole", () => {
  const openChange = async () => {
    await openRule()
    fireEvent.click(await screen.findByRole("button", { name: "Change" }))
    await screen.findByRole("dialog", { name: "Change the blackhole" })
  }

  it.each([
    ["an operator", "operator", { enabled: true, leased: true, max_ttl_seconds: 3600, upstreams: PROVIDERS }],
    ["an Admin without configured providers", "admin", { enabled: true, leased: true, max_ttl_seconds: 3600, upstreams: [] }],
  ] as const)("is not offered to %s", async (_, role, blackhole) => {
    configure(blackhole)
    await openRule(role)
    expect(screen.queryByRole("button", { name: "Change" })).not.toBeInTheDocument()
    expect(screen.queryByText(/provider/i)).not.toBeInTheDocument()
  })

  it("says that the first provider brings the end forward, and saves on the version that was shown", async () => {
    controller.route("POST", CHANGE, () => json(rule()))
    await openChange()
    click("checkbox", /^transit-a/)
    // The first provider needs an end of its own.
    expect(screen.queryByRole("radio", { name: /^Keep/ })).not.toBeInTheDocument()
    click("radio", "10 minutes")
    expect(within(screen.getByRole("dialog")).getByRole("status")).toHaveTextContent(/^It ends at \d\d:\d\d UTC instead of \d\d:\d\d\. With a provider a blackhole lasts at most 1 hour\.$/)
    type(/^Reason/, "transit is full")
    click("button", "Continue")
    await settle()
    expect(screen.getByRole("dialog")).toHaveTextContent(/It ends at \d\d:\d\d UTC instead of \d\d:\d\d\./)
    click("button", "Save change")
    await waitFor(() => expect(bodies(CHANGE)).toEqual([{ upstreams: ["transit-a"], ttl_seconds: 600, expected_updated_at: "2026-12-26T00:00:00.000001Z", reason: "transit is full" }]))
    expect(await screen.findAllByText("The blackhole was changed")).not.toHaveLength(0)
  })

  it("offers the maximum itself for the first provider when it is below a minute", async () => {
    configure({ enabled: true, leased: true, max_ttl_seconds: 30, upstreams: PROVIDERS })
    controller.route("POST", CHANGE, () => json(rule()))
    await openChange()
    // 20 minutes are left, so only the first provider can make it shorter.
    expect(screen.getAllByRole("radio").map((radio) => radio.closest("label")?.textContent)).toEqual([expect.stringMatching(/^Keep/)])
    click("checkbox", /^transit-a/)
    expect(screen.getAllByRole("radio").map((radio) => radio.closest("label")?.textContent)).toEqual(["30 seconds"])
    click("radio", "30 seconds")
    expect(within(screen.getByRole("dialog")).getByRole("status")).toHaveTextContent("With a provider a blackhole lasts at most 30 seconds.")
    type(/^Reason/, "transit is full")
    click("button", "Continue")
    await settle()
    click("button", "Save change")
    await waitFor(() => expect(bodies(CHANGE)).toEqual([{ upstreams: ["transit-a"], ttl_seconds: 30, expected_updated_at: "2026-12-26T00:00:00.000001Z", reason: "transit is full" }]))
  })

  it("keeps the providers of the rule and offers only a later end", async () => {
    controller.route("POST", CHANGE, () => json(rule()))
    hold(rule({ upstreams: [{ name: "transit-a", selected: true, state: "sent_to_edge_router" }] }))
    await openChange()
    const own = screen.getByRole("checkbox", { name: /^transit-a/ })
    expect(own).toBeChecked()
    expect(own).toBeDisabled()
    expect(screen.getByRole("dialog")).toHaveTextContent("Withdraw the rule and create it again without it.")
    // 20 minutes are left.
    expect(screen.getAllByRole("radio").map((radio) => radio.closest("label")?.textContent)).toEqual([expect.stringMatching(/^Keep/), "30 minutes", "1 hour", "Other"])
    type(/^Reason/, "more")
    click("radio", /^Keep/)
    click("button", "Continue")
    expect(screen.getByRole("alert")).toHaveTextContent("Nothing changes.")
    click("checkbox", /^transit-b/)
    click("button", "Continue")
    await settle()
    expect(screen.getByRole("button", { name: "Save change" })).toBeDisabled()
    click("checkbox", "Use transit-b without a test")
    click("button", "Save change")
    await waitFor(() => expect(bodies(CHANGE)).toEqual([{ upstreams: ["transit-b"], expected_updated_at: "2026-12-26T00:00:00.000001Z", reason: "more", confirm_untested_providers: ["transit-b"] }]))
  })

  it("shows the new state after a conflict, keeps what was typed and sends only when asked again", async () => {
    controller.route("POST", CHANGE, () => json({ code: "conflict_lifetime_state", error: "expected an unchanged live leased blackhole on this POP; refresh the mitigation" }, 409))
    await openChange()
    click("checkbox", /^transit-a/)
    click("radio", "1 hour")
    type(/^Reason/, "transit is full")
    click("button", "Continue")
    await settle()
    hold(rule({ updated_at: "2026-12-26T00:00:09.000002Z", upstreams: [{ name: "transit-c", selected: true, state: "unknown" }] }))
    click("button", "Save change")
    expect(await screen.findByRole("alert")).toHaveTextContent("The rule was changed since you opened this. Nothing of yours was saved.")
    expect(screen.getByRole("checkbox", { name: /^transit-c/ })).toHaveAccessibleName("transit-c is on the rule")
    expect(screen.getByRole("checkbox", { name: /^transit-a/ })).toBeChecked()
    expect(screen.getByRole("radio", { name: "1 hour" })).toBeChecked()
    expect(screen.getByLabelText(/^Reason/)).toHaveValue("transit is full")
    await settle()
    expect(controller.calls("POST", CHANGE)).toHaveLength(1)
    controller.route("POST", CHANGE, () => json(rule({ announcement_outcome: "unconfirmed" }), 202))
    click("button", "Continue")
    await settle()
    click("button", "Save change")
    expect(await screen.findAllByText("Change saved, not confirmed yet")).not.toHaveLength(0)
    expect(bodies(CHANGE).map((body) => body.expected_updated_at)).toEqual(["2026-12-26T00:00:00.000001Z", "2026-12-26T00:00:09.000002Z"])
  })

  it.each<[string, () => Response]>([
    ["creation_unknown", () => json({ code: "creation_unknown", error: "commit reply lost" }, 503)],
    ["an HTML 503", () => new Response("<html></html>", { status: 503, headers: { "content-type": "text/html" } })],
    ["an HTML 409", () => new Response("<html></html>", { status: 409, headers: { "content-type": "text/html" } })],
    ["a 409 with an unreadable body", () => new Response("{", { status: 409, headers: { "content-type": "application/json" } })],
    ["a 409 with an unknown code", () => json({ code: "edge_conflict", error: "conflict" }, 409)],
  ])("does not offer to send again after %s", async (_, answer) => {
    controller.route("POST", CHANGE, answer)
    await openChange()
    click("checkbox", /^transit-a/)
    click("radio", "1 hour")
    type(/^Reason/, "transit is full")
    click("button", "Continue")
    await settle()
    click("button", "Save change")
    expect(await screen.findByText("Nobody knows whether this was saved.")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Save change" })).not.toBeInTheDocument()
    await settle()
    expect(controller.calls("POST", CHANGE)).toHaveLength(1)
  })
})

describe("the settings before the confirmation", () => {
  const SETTINGS = "/v1/config/settings"
  const without = (name: string) => json({ settings: { pop: "test-pop", mode: "enforced", blackhole: { enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: PROVIDERS.filter((provider) => provider.name !== name) } }, loaded_at: ago(1) })

  const fillForm = () => {
    click("checkbox", /^transit-a/)
    click("radio", "1 hour")
    type(/^Reason/, "transit is full")
  }

  const FORMS = [
    ["create", CREATE, "Blackhole it", async () => {
      renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
      await screen.findByRole("group", { name: "Transit providers" })
      type(/^Address/, HOST)
      fillForm()
    }],
    ["change", CHANGE, "Save change", async () => {
      await openRule()
      fireEvent.click(await screen.findByRole("button", { name: "Change" }))
      await screen.findByRole("dialog", { name: "Change the blackhole" })
      fillForm()
    }],
  ] as const

  const finish = async (path: string, send: string) => {
    if (path === CREATE) type(/to confirm/, HOST)
    click("button", send)
    await waitFor(() => expect(controller.calls("POST", path)).toHaveLength(1))
  }

  describe.each(FORMS)("of a %s", (_, path, send, fill) => {
    beforeEach(() => controller.route("POST", path, () => json(rule(), path === CREATE ? 201 : 200)))

    it("are waited for", async () => {
      await fill()
      const answer = deferred<Response>()
      controller.route("GET", SETTINGS, () => answer.promise)
      click("button", "Continue")
      await settle()
      expect(screen.getByRole("button", { name: "Checking…" })).toHaveAttribute("aria-disabled", "true")
      expect(screen.queryByRole("button", { name: send })).not.toBeInTheDocument()
      answer.resolve(without("transit-a"))
      await waitFor(() => expect(screen.getByRole("button", { name: send })).toBeDisabled())
      expect(screen.getByRole("alert")).toHaveTextContent("transit-a is not in the configuration any more.")
      expect(screen.queryByText(/could not be read again/)).not.toBeInTheDocument()
    })

    it("do not hold back an answer to an attack when they fail", async () => {
      await fill()
      controller.route("GET", SETTINGS, () => failure(500))
      click("button", "Continue")
      expect(await screen.findByText("The configuration could not be read again. The controller still checks this request.")).toBeInTheDocument()
      await finish(path, send)
    })

    it("do not hold it back for more than 3 seconds, and still count when they come late", async () => {
      await fill()
      const answer = deferred<Response>()
      controller.route("GET", SETTINGS, () => answer.promise)
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] })

      try {
        click("button", "Continue")
        await act(() => vi.advanceTimersByTimeAsync(2_900))
        expect(screen.queryByRole("button", { name: send })).not.toBeInTheDocument()
        await act(() => vi.advanceTimersByTimeAsync(200))
      } finally {
        vi.useRealTimers()
      }

      expect(screen.getByRole("button", { name: send })).toBeInTheDocument()
      expect(screen.getByText(/could not be read again/)).toBeInTheDocument()
      answer.resolve(without("transit-a"))
      expect(await screen.findByRole("alert")).toHaveTextContent("transit-a is not in the configuration any more.")
      // The note goes in a later render than the new settings come.
      await waitFor(() => expect(screen.queryByText(/could not be read again/)).not.toBeInTheDocument())
    })

    it.each([
      ["the form changed", () => type(/^Reason/, "another one")],
      ["it was closed", () => click("button", "Cancel")],
    ])("change nothing after %s", async (_, leave) => {
      await fill()
      const answer = deferred<Response>()
      controller.route("GET", SETTINGS, () => answer.promise)
      click("button", "Continue")
      await settle()
      leave()
      // The form of a change is opened again before the answer comes.
      const opener = screen.queryByRole("button", { name: "Change" })

      if (opener) fireEvent.click(opener)
      await settle()
      expect(screen.getByRole("button", { name: "Continue" })).toBeInTheDocument()
      answer.resolve(without("transit-a"))
      await settle()
      await settle()
      expect(screen.queryByRole("button", { name: send })).not.toBeInTheDocument()
      expect(screen.queryByText(/not in the configuration any more/)).not.toBeInTheDocument()
    })
  })
})

describe("a change that is not possible any more", () => {
  /** At the button that saves, with a provider and an hour. */
  const confirmChange = async () => {
    const view = await openRule()
    fireEvent.click(await screen.findByRole("button", { name: "Change" }))
    await screen.findByRole("dialog", { name: "Change the blackhole" })
    click("checkbox", /^transit-a/)
    click("radio", "1 hour")
    type(/^Reason/, "transit is full")
    click("button", "Continue")
    // The settings are read again here.
    await settle()

    return view
  }

  it("is one request for a double click", async () => {
    controller.route("POST", CHANGE, () => deferred<Response>().promise)
    await confirmChange()
    await clickTwice("Save change")
    expect(controller.calls("POST", CHANGE)).toHaveLength(1)
  })

  const on = { enabled: true, leased: true, max_ttl_seconds: 7200, upstreams: PROVIDERS }

  it.each<[string, () => void, string]>([
    ["the role", () => signIn(controller, "credentials", operatorResponse("operator")), "Only an Admin can change a blackhole."],
    ["the configuration", () => configure({ ...on, enabled: false, leased: false, upstreams: [] }), "The configuration does not allow this change any more."],
    ["the list of providers", () => configure({ ...on, upstreams: PROVIDERS.slice(1) }), "transit-a is not in the configuration any more. Choose again without it."],
    ["the longest time", () => configure({ ...on, max_ttl_seconds: 600 }), "The chosen end is not possible any more. Go back and choose again."],
    ["the rule", () => hold(rule({ status: "withdrawn", withdrawn_at: ago(1) })), "The rule has ended."],
    ["the clock of the controller", () => recordControllerTime(ago(-1300), performance.now()), "The rule has ended."],
  ])("says so when %s changed", async (_, change, reason) => {
    const { mutate } = await confirmChange()
    change()
    fireEvent(window, new Event("focus"))
    await act(async () => { await mutate()(() => true) })
    expect(await screen.findByText(reason, undefined, { timeout: 3000 })).toBeInTheDocument()
    expect(screen.getByRole("dialog")).not.toHaveTextContent("(0 minutes)")
    expect(screen.getByRole("button", { name: "Save change" })).toBeDisabled()
    fireEvent.submit(screen.getByRole("dialog").querySelector("form")!)
    await settle()
    expect(controller.calls("POST", CHANGE)).toHaveLength(0)
  })

  it("reads the configuration again before the operator confirms", async () => {
    await openRule()
    fireEvent.click(await screen.findByRole("button", { name: "Change" }))
    await screen.findByRole("dialog", { name: "Change the blackhole" })
    configure({ ...on, upstreams: PROVIDERS.slice(1) })
    click("checkbox", /^transit-a/)
    click("radio", "1 hour")
    type(/^Reason/, "transit is full")
    click("button", "Continue")
    await settle()
    expect(await screen.findByRole("alert")).toHaveTextContent("transit-a is not in the configuration any more.")
  })

  it("is said at once when a provider of the rule is gone", async () => {
    configure({ ...on, upstreams: PROVIDERS.slice(1) })
    hold(rule({ upstreams: [{ name: "transit-a", selected: true, state: "sent_to_edge_router" }] }))
    await openRule()
    fireEvent.click(await screen.findByRole("button", { name: "Change" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("This rule cannot be changed: transit-a is not in the configuration any more. Withdraw the rule instead.")
    expect(screen.queryByRole("button", { name: "Continue" })).not.toBeInTheDocument()
  })

  it("says that the rule has ended when it ended since the last second", async () => {
    await confirmChange()
    // No tick of the clock comes between the end and the click.
    recordControllerTime(ago(-1300), performance.now())
    click("button", "Save change")
    expect(screen.getByRole("alert")).toHaveTextContent(/^The rule has ended\.$/)
    expect(controller.calls("POST", CHANGE)).toHaveLength(0)
  })

  it("is not offered after the end of the rule, whatever its status says", async () => {
    hold(rule({ expires_at: ago(5) }))
    await openRule()
    expect(screen.queryByRole("button", { name: "Change" })).not.toBeInTheDocument()
  })
})

describe("the state of the transit providers", () => {
  it("names each with its reason, and never says that one of them drops anything", async () => {
    hold(rule({ upstreams: LINES }))
    await openRule("operator")
    const section = screen.getByRole("region", { name: "Transit providers" })
    expect(within(section).getAllByRole("listitem").map((line) => [line.textContent, line.querySelector("[data-tone]")?.getAttribute("data-tone")])).toEqual([
      ["transit-a Sent to edge routerDrop not confirmed.", "ok"],
      ["transit-b Waiting for session", "warn"],
      ["transit-c UnknownEdge router 198.51.100.9 is not a peer of the speaker. Check edge_routers.", "muted"],
      ["transit-d Not selectedThe attack can still fill this link.", "muted"],
    ])
    expect(section).toHaveTextContent("Less traffic in your detector does not prove that the attack has ended.")
    expect(document.body).not.toHaveTextContent(/is dropped|blocked|active at/i)
  })

  it("says after the end what prefixd cannot confirm", async () => {
    hold(rule({ status: "withdrawn", withdrawn_at: ago(5), upstreams: [{ name: "transit-a", selected: true, warning: "withdrawn here. 198.51.100.9 was not connected and may still send this route to transit-a. Check the router." }] }))
    signIn(controller, "credentials", operatorResponse("admin"))
    await act(async () => {
      renderApp(<Suspense fallback={null}><MitigationDetailPage params={Promise.resolve({ id: ID })} /></Suspense>, { url: `/mitigations/${ID}` })
    })
    const section = await screen.findByRole("region", { name: "Transit providers" })
    expect(section).toHaveTextContent("may still send this route to transit-a. Check the router.")
    expect(section).toHaveTextContent("prefixd confirms a withdrawal only at its own speaker.")
    expect(section).not.toHaveTextContent(/Sent|Unknown/)
    expect(screen.queryByRole("button", { name: "Change" })).not.toBeInTheDocument()
  })

  it("is unknown when it could not be read again", async () => {
    hold(rule({ upstreams: LINES }))
    const { mutate } = await openRule()
    controller.route("GET", DETAIL, () => failure(500))
    await act(async () => { await mutate()(["mitigation", ID]) })
    const section = screen.getByRole("region", { name: "Transit providers" })
    await waitFor(() => expect(section).toHaveTextContent("Could not be read now"))
    expect(within(section).getAllByRole("listitem").map((line) => line.textContent)).toEqual(["transit-a Unknown", "transit-b Unknown", "transit-c Unknown", "transit-d Not selectedThe attack can still fill this link."])
    expect(section.querySelector("[data-tone='ok']")).toBeNull()
    expect(section).toHaveTextContent("This address can be offline for its users too. Less traffic in your detector does not prove that the attack has ended.")
  })

  it("is unknown when the controller sends none", async () => {
    hold(rule({ upstreams: [{ name: "transit-a", selected: true }] }))
    await openRule()
    expect(screen.getByRole("region", { name: "Transit providers" })).toHaveTextContent("transit-a Unknown")
  })

  it("says for a dry run that nothing was sent", async () => {
    hold(rule({ origin_mode: "dry-run", upstreams: [{ name: "transit-a", selected: true }, { name: "transit-b", selected: false }] }))
    await openRule()
    const section = screen.getByRole("region", { name: "Transit providers" })
    expect(within(section).getAllByRole("listitem").map((line) => line.textContent)).toEqual(["transit-a Not sent", "transit-b Not selected"])
    expect(section).toHaveTextContent("nothing was sent to a provider")
    expect(section).not.toHaveTextContent("offline for its users")
  })

  it("is being checked until the first answer is there", async () => {
    hold(rule({ upstreams: [{ name: "transit-a", selected: true }] }))
    controller.route("GET", DETAIL, () => deferred<Response>().promise)
    signIn(controller, "credentials", operatorResponse("operator"))
    renderApp(<RulesView />, { url: `/mitigations?id=${ID}` })
    expect(await screen.findByRole("region", { name: "Transit providers" })).toHaveTextContent("transit-a Checking")
    expect(screen.getAllByText(/^transit-a:/)[0]).toHaveTextContent("transit-a: checking")
  })

  it("follows the newer of the list and the record", async () => {
    const newer = "2026-12-26T00:00:09.000002Z"
    const one: UpstreamLine[] = [{ name: "transit-a", selected: true, state: "sent_to_edge_router" }, { name: "transit-b", selected: false, state: "not_selected" }]
    const both: UpstreamLine[] = [{ name: "transit-a", selected: true }, { name: "transit-b", selected: true }]
    const linesOf = () => within(screen.getByRole("region", { name: "Transit providers" })).getAllByRole("listitem").map((line) => line.textContent)

    // Another Admin added transit-b, and only the list has it yet.
    hold(rule({ upstreams: one }), rule({ updated_at: newer, upstreams: both }))
    signIn(controller, "credentials", operatorResponse("admin"))
    const { mutate } = renderApp(<RulesView />, { url: `/mitigations?id=${ID}` })
    await screen.findByRole("region", { name: "Transit providers" })
    await settle()
    expect(controller.calls("GET", DETAIL)).not.toHaveLength(0)
    expect(linesOf()).toEqual(["transit-a Checking", "transit-b Checking"])
    expect(screen.getAllByText(/^2 providers:/)[0]).toHaveTextContent("2 providers: checking")
    click("button", "Change")
    const dialog = await screen.findByRole("dialog", { name: "Change the blackhole" })
    expect(within(dialog).getByRole("checkbox", { name: /^transit-b/ })).toHaveAccessibleName("transit-b is on the rule")
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))

    const readAgain = async (answer: () => Response) => {
      controller.route("GET", DETAIL, answer)
      await act(async () => { await mutate()(["mitigation", ID]).catch(() => {}) })
      await settle()
    }

    await readAgain(() => failure(500))
    expect(linesOf()).toEqual(["transit-a Unknown", "transit-b Unknown"])
    await readAgain(() => json(rule({ updated_at: newer, upstreams: both.map((line) => ({ ...line, state: "sent_to_edge_router" })) })))
    expect(linesOf()).toEqual(["transit-a Sent to edge router", "transit-b Sent to edge router"])
    // Now the record is the newer one.
    await readAgain(() => json(rule({ updated_at: "2026-12-26T00:00:20.000003Z", upstreams: [...both, { name: "transit-c", selected: true }].map((line) => ({ ...line, state: "waiting_for_session" })) })))
    expect(linesOf()).toEqual(["transit-a Waiting for session", "transit-b Waiting for session", "transit-c Waiting for session"])
    expect(screen.getAllByText(/^3 providers:/)[0]).toHaveTextContent("3 providers: waiting")
    click("button", "Change")
    expect(within(await screen.findByRole("dialog", { name: "Change the blackhole" })).getByRole("checkbox", { name: /^transit-c/ })).toHaveAccessibleName("transit-c is on the rule")
  })

  it("stands shortly in the list, the worst one first", async () => {
    const names = LINES.map(({ name, selected }) => ({ name, selected }))
    hold(rule({ upstreams: LINES }), rule({ upstreams: names }))
    signIn(controller, "credentials", operatorResponse("operator"))
    renderApp(<RulesView />, { url: "/mitigations" })
    expect((await screen.findAllByText(/^3 providers:/))[0]).toHaveTextContent("3 providers: 1 unknown")
  })

  it("is said before a withdrawal too", () => {
    renderApp(<WithdrawnRule rule={rule({ upstreams: LINES })} />, { withoutAuth: true })
    expect(screen.getByText(/^prefixd confirms the withdrawal only at its own speaker\./)).toBeInTheDocument()
  })
})

it("shows blackholes as off in a disabled entry where the settings have them off", async () => {
  configure({ enabled: false, leased: false, max_ttl_seconds: 3600, upstreams: [] })
  signIn(controller, "credentials", operatorResponse("admin"))
  renderApp(<RulesView />, { url: "/mitigations" })
  fireEvent.click(await screen.findByRole("button", { name: "Add by hand" }))
  expect(await screen.findByRole("menuitem", { name: /^Custom rule/ })).toBeInTheDocument()
  const item = await screen.findByRole("menuitem", { name: /^Blackhole an address/ })
  expect(item).toHaveAttribute("aria-disabled", "true")
  expect(item).toHaveTextContent("Off in prefixd.yaml")
  expect(within(item).getByRole("link", { name: /How to turn it on/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/reference/configuration.md#blackhole")
})
