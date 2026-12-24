import { Suspense, useState, type ReactElement } from "react"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import InventoryPage from "@/app/(dashboard)/inventory/page"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { ControllerStrip } from "@/components/dashboard/controller-strip"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { RulesView } from "@/components/dashboard/rules-view"
import { ScrubbersContent } from "@/components/dashboard/scrubbers-content"
import { useNowView } from "@/components/dashboard/now-provider"
import type { SignalGroup } from "@/lib/api"
import { diversion } from "./support/diverted-indicator"
import { serveDetectorReads } from "./support/detectors"
import { deferred, json, operatorResponse, signIn, useFakeController } from "./support/fake-controller"
import { at, customer, entry, renderLive, report, rule, serveInventory } from "./support/inventory"
import { itemButton } from "./support/list-page"
import { choose } from "./support/native-select"

// A read that gets no answer fails only after a minute. What it brought before is old long before that.

const controller = useFakeController()
const ADDRESS = "203.0.113.20"
const attack = { state: "open", coverage: "none", rules_refused: 0, rules_live: 0, closes_at: at(3000) } as const
const group: SignalGroup = { group_id: "group", victim_ip: ADDRESS, vector: "udp_flood", created_at: at(-60), window_expires_at: at(3000), derived_confidence: 0.4, source_count: 1, status: "open", corroboration_met: false, playbook_name: null }
const waiting = { signal_id: "s-1", source: "cpu", vector: null, pop: "iad1", customer_id: null, service_id: null, interface: null, confidence: 0.5, ingested_at: at(-9), expires_at: at(3000) }
const profiles = { enabled: true, profiles: { a: { armed: true, ready: true, readiness: "ready", observed_at: null, latch_reason: null } }, configuration: [{ id: "a", revision: "v1", ipv4_target: "192.0.2.99", ipv6_target: null }] }

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  serveInventory(controller, { customers: [customer("acme", ["203.0.113.0/24"])], rules: [rule("one", ADDRESS)], reports: [report("one", ADDRESS, { source: "fastnetmon", attack })], safelist: [entry("192.0.2.1/32")] })
  controller.route("GET", "/v1/mitigations/one", () => json(rule("one", ADDRESS)))
  controller.route("GET", "/v1/pops", () => json([]))
  controller.route("GET", "/v1/signal-groups", () => json({ groups: [group], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/diversions", () => json([diversion({ status: "active", customer_id: "acme" }, "203.0.113.21/32")]))
  controller.route("GET", "/v1/scrubbers", () => json(profiles))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, window_seconds: 300, min_sources: 1, confidence_threshold: 0.5, default_weight: 1, sources: { fastnetmon: { weight: 1, type: "detector", confidence_mapping: {} }, cpu: { weight: 1, type: "telemetry", confidence_mapping: {}, mode: "corroborating", match_dimensions: ["pop"] } } }, loaded_at: at(0), revision: "c" }))
})

const hang = (path: string) => controller.route("GET", path, () => deferred<Response>().promise)

const wait = async (seconds: number) => {
  for (let second = 0; second < seconds; second++) await act(() => vi.advanceTimersByTimeAsync(1_000))
}

const clocked = (test: () => Promise<void>) => async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })

  try {
    await test()
  } finally {
    vi.useRealTimers()
  }
}

const details = () => screen.getByRole("complementary", { name: "Details" })

describe("a read that does not answer", () => {
  it("does not leave a report with an attack that is open", clocked(async () => {
    renderLive(<EventsContentLive />, "/events?id=one")
    await waitFor(() => expect(within(details()).getByText("This attack is still open and has no live rule.")).toBeInTheDocument())
    hang("/v1/events")
    await wait(25)
    expect(within(details()).getByText("It was open when this report was last read.")).toBeInTheDocument()
    expect(screen.queryByText("Add a rule by hand if it still needs one.")).not.toBeInTheDocument()
    expect(screen.getByText("The reports could not be read again.")).toBeInTheDocument()
  }))

  it("does not leave a count of the open attacks", clocked(async () => {
    renderLive(<GroupsTab />, "/correlation?tab=groups")
    expect(await screen.findByText(/1 waits for more reports/)).toBeInTheDocument()
    hang("/v1/signal-groups")
    await wait(25)
    expect(screen.getByText(/How many wait for more reports is not known/)).toBeInTheDocument()
    expect(screen.getByText("The attacks could not be read again.")).toBeInTheDocument()
  }))

  it("does not leave a diversion as active", clocked(async () => {
    renderLive(<ScrubbersContent />, "/scrubbers")
    expect(await screen.findByText("Active")).toBeInTheDocument()
    hang("/v1/diversions")
    await wait(25)
    expect(screen.getByText("Active when last read")).toBeInTheDocument()
    expect(screen.getByText("The scrubbers could not be read again, so their state now is not known.")).toBeInTheDocument()
  }))

  it("does not leave a scrubber as ready", clocked(async () => {
    renderLive(<ScrubbersContent />, "/scrubbers")
    const card = await screen.findByRole("region", { name: "Scrubbers" })
    expect(await within(card).findByText("Ready")).toBeInTheDocument()
    hang("/v1/scrubbers")
    await wait(25)
    expect(within(card).queryByText("Ready")).not.toBeInTheDocument()
    expect(screen.getByText("The scrubbers could not be read again, so their state now is not known.")).toBeInTheDocument()
  }))

  it("does not leave the rules without a word about diversions", clocked(async () => {
    renderLive(<RulesView />, "/mitigations")
    await screen.findByText(ADDRESS)
    hang("/v1/diversions")
    await wait(25)
    expect(screen.getByText(/^Diversion state unknown\./)).toBeInTheDocument()
  }))

  it("does not leave a customer with a diversion or a last report", clocked(async () => {
    renderLive(<InventoryPage />, "/inventory?id=acme")
    await screen.findByRole("complementary", { name: "Details" })
    await wait(2)
    expect(within(details()).getByText("Diversion to scrubber-a: active")).toBeInTheDocument()
    expect(screen.queryByText("The reports could not be read.")).not.toBeInTheDocument()
    hang("/v1/diversions")
    hang("/v1/events")
    await wait(50)
    expect(within(details()).getByText("Whether an address is diverted to a scrubber is not known.")).toBeInTheDocument()
    expect(screen.getByText("The reports could not be read.")).toBeInTheDocument()
  }))

  it("does not leave the rule of a diverted address without a word", clocked(async () => {
    controller.route("GET", "/v1/diversions", () => json([diversion({}, `${ADDRESS}/32`)]))
    await act(async () => { renderLive(<Suspense fallback={null}><MitigationDetailPage params={Promise.resolve({ id: "one" })} /></Suspense>, "/mitigations/one") })
    expect(await screen.findByRole("link", { name: /^Diverted through/ })).toBeInTheDocument()
    hang("/v1/diversions")
    await wait(25)
    expect(screen.getByText("Diversion state unknown")).toBeInTheDocument()
  }))

  it("does not say beside the owner of an address that it is protected", clocked(async () => {
    controller.route("GET", "/v1/safelist", () => json([entry("203.0.113.1/32")]))
    renderLive(<InventoryPage />, "/inventory?q=203.0.113.1")
    expect(await screen.findByText(/It is a protected address/)).toBeInTheDocument()
    hang("/v1/safelist")
    await wait(25)
    expect(screen.getByText(/Whether it is a protected address is not known/)).toBeInTheDocument()
  }))

  it("does not leave an answer about a protected address as one about now", clocked(async () => {
    renderLive(<AdminPage />, "/admin?tab=safelist&q=192.0.2.1")
    expect(await screen.findByRole("button", { name: /^Remove/ })).toBeInTheDocument()
    hang("/v1/safelist")
    await wait(25)
    expect(screen.getByText(/This is from an earlier read/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /^Remove/ })).not.toBeInTheDocument()
  }))

  it("does not leave the rows of other filters as current", clocked(async () => {
    renderLive(<RulesView />, "/mitigations")
    await screen.findByText(ADDRESS)
    await wait(31)
    expect(itemButton("one").closest("tr")).toHaveTextContent("Active")
    hang("/v1/mitigations")
    await choose(screen.getByRole("combobox", { name: "Status" }), "Any status")
    await wait(25)
    expect(screen.getByText("The rules could not be read again.")).toBeInTheDocument()
    expect(itemButton("one").closest("tr")).toHaveTextContent("Out of date")
  }))

  it("is made good by a list of the protected addresses that the page asks for itself", clocked(async () => {
    renderLive(<AdminPage />, "/admin?tab=safelist")
    await screen.findByRole("button", { name: /^Remove/ })
    fireEvent.click(screen.getByRole("button", { name: "Protect an address" }))
    const dialog = await screen.findByRole("dialog", { name: "Protect an address" })
    fireEvent.change(within(dialog).getByLabelText("Address or prefix"), { target: { value: "192.0.2.9" } })
    hang("/v1/safelist")
    await wait(25)
    expect(screen.getByText("The protected addresses could not be read again.")).toBeInTheDocument()
    controller.route("POST", "/v1/safelist", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    controller.route("GET", "/v1/safelist", () => {
      hang("/v1/safelist")

      return json([entry("192.0.2.1/32"), entry("192.0.2.9/32")])
    })
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Protect it" })) })
    await waitFor(() => expect(screen.getAllByRole("button", { name: /^Remove/ })).toHaveLength(2))
    expect(screen.queryByText("The protected addresses could not be read again.")).not.toBeInTheDocument()
  }))

  it("does not leave a silent detector as one without any report", clocked(async () => {
    const answer = (query: URLSearchParams) => (query.get("source") ? [] : [report("one", ADDRESS, { source: "kentik" })])
    serveDetectorReads(controller)
    controller.route("GET", "/v1/events", ({ query }) => json({ events: answer(query), count: 1, next_cursor: null, has_more: false }))
    renderLive(<CorrelationPage />, "/correlation")
    await waitFor(() => expect(itemButton("fastnetmon").closest("li")).toHaveTextContent("No report stored"))
    controller.route("GET", "/v1/events", ({ query }) => (query.get("source") ? deferred<Response>().promise : json({ events: answer(query), count: 1, next_cursor: null, has_more: false })))
    await wait(50)
    expect(itemButton("fastnetmon").closest("li")).toHaveTextContent("Not known")
    expect(itemButton("fastnetmon").closest("li")).not.toHaveTextContent("No report stored")
    expect(screen.getByText("Not everything that the detectors reported could be read.")).toBeInTheDocument()
  }))

  it("does not leave a detector with its last reports", clocked(async () => {
    serveDetectorReads(controller, [report("one", ADDRESS, { source: "fastnetmon", attack })])
    renderLive(<CorrelationPage />, "/correlation?id=fastnetmon")
    await waitFor(() => expect(within(details()).getByText(ADDRESS)).toBeInTheDocument())
    hang("/v1/events")
    await wait(50)
    expect(within(details()).getByText("Its reports could not be read")).toBeInTheDocument()
    expect(itemButton("fastnetmon").closest("li")).toHaveTextContent("Not known")
    expect(screen.getByText("Not everything that the detectors reported could be read.")).toBeInTheDocument()
  }))

  it("does not leave a detector with signals that wait", clocked(async () => {
    serveDetectorReads(controller)
    controller.route("GET", "/v1/signals/corroborator/cache", () => json({ total: 1, by_source: [], signals: [waiting] }))
    renderLive(<CorrelationPage />, "/correlation?id=cpu")
    await waitFor(() => expect(within(details()).getByText(/^Any attack at/)).toBeInTheDocument())
    expect(itemButton("cpu").closest("li")).toHaveTextContent("No signal kept")
    hang("/v1/signals/corroborator/cache")
    hang("/v1/signals/corroborator/activity")
    await wait(50)
    expect(within(details()).getByText("Its waiting signals could not be read")).toBeInTheDocument()
    expect(itemButton("cpu").closest("li")).not.toHaveTextContent("No signal kept")
  }))
})

describe("a rule whose page answers while the live rules do not", () => {
  const openRule = async () => {
    await act(async () => { renderLive(<Suspense fallback={null}><MitigationDetailPage params={Promise.resolve({ id: "one" })} /></Suspense>, "/mitigations/one") })
    await wait(31)

    return screen.findByRole("region", { name: "What is proven" })
  }

  it("is compared with the speaker", clocked(async () => {
    controller.route("GET", "/v1/mitigations", ({ query }) => (query.has("victim_ip") ? json({ mitigations: [], count: 0, next_cursor: null, has_more: false }) : deferred<Response>().promise))
    expect(await openRule()).toHaveTextContent("Yes, a matching rule")
  }))

  it("is not called missing by a read from before the rule", clocked(async () => {
    controller.route("GET", "/v1/mitigations", ({ query }) => (query.has("victim_ip") ? json({ mitigations: [], count: 0, next_cursor: null, has_more: false }) : deferred<Response>().promise))
    controller.route("GET", "/v1/speaker/routes", () => json({ backend: "mock", read_at: at(-700), observation_scope: "adapter_local_flow_spec", routes: [] }))
    expect(await openRule()).toHaveTextContent("Checking")
  }))
})

describe("a page that comes back into view", () => {
  const show = async (state: DocumentVisibilityState) => {
    vi.spyOn(document, "visibilityState", "get").mockReturnValue(state)
    await act(async () => { document.dispatchEvent(new Event("visibilitychange")) })
  }

  let end = deferred<void>()

  beforeEach(() => { end = deferred<void>() })
  // The API client shares a request that is under way, also with the next test.
  afterEach(() => { end.resolve() })

  /** Every answer takes this long from now on. */
  const delay = (ms: number) => {
    const answer = globalThis.fetch
    vi.stubGlobal("fetch", async (...request: Parameters<typeof fetch>) => {
      await (ms === Infinity ? end.promise : new Promise((resolve) => { setTimeout(resolve, ms) }))

      return answer(...request)
    })
  }

  // The rule that ends while nobody looks must not be one that needs somebody for a moment. Then it turns out that it was extended.
  const PLACES: [string, ReactElement, string, string, () => HTMLElement][] = [
    ["Rules", <RulesView key="rules" />, "/mitigations", "The active rules could not be read again.", () => itemButton("one").closest("tr")!],
    ["Protected addresses", <AdminPage key="admin" />, "/admin?tab=safelist", "The protected addresses could not be read again.", () => screen.getByRole("list", { name: "Protected addresses" })],
  ]

  const LiveRules = () => <output aria-label="Live rules">{useNowView().status}</output>

  const leave = async (page: ReactElement, url: string) => {
    let live = rule("one", ADDRESS, { expires_at: at(60) })
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [live], count: 1, next_cursor: null, has_more: false }))
    renderLive(<><ControllerStrip /><LiveRules />{page}</>, url)
    await wait(35)
    await show("hidden")
    await wait(100)
    live = { ...live, expires_at: at(900), updated_at: at(-10) }
  }

  it.each(PLACES)("says nothing of a failed read while the answers are on their way (%s)", (_, page, url, banner, place) => clocked(async () => {
    await leave(page, url)
    delay(300)
    await show("visible")

    for (let step = 0; step < 10; step++) {
      expect(screen.queryByText(banner)).not.toBeInTheDocument()
      expect(screen.queryByText(/has not answered|Controller health is stale/)).not.toBeInTheDocument()
      expect(place()).toHaveTextContent(url === "/mitigations" ? /^Active/ : /^192/)
      expect(screen.getByLabelText("Live rules")).toHaveTextContent("current")
      await act(() => vi.advanceTimersByTimeAsync(100))
    }
  })())

  it.each(PLACES)("says so after 3 seconds without an answer (%s)", (_, page, url, banner) => clocked(async () => {
    await leave(page, url)
    delay(Infinity)
    await show("visible")
    await wait(2)
    expect(screen.queryByText(banner)).not.toBeInTheDocument()
    await wait(3)
    expect(screen.getByText(banner)).toBeInTheDocument()
    expect(screen.getByText(/has not answered/)).toBeInTheDocument()
    expect(screen.getByLabelText("Live rules")).toHaveTextContent("stale")
  })())

  it("is no different for a list that somebody opens again", clocked(async () => {
    const Tabs = () => {
      const [isOpen, setIsOpen] = useState(true)

      return <><button type="button" onClick={() => setIsOpen(!isOpen)}>Other page</button>{isOpen ? <GroupsTab /> : null}</>
    }

    renderLive(<Tabs />, "/correlation?tab=groups")
    await waitFor(() => expect(itemButton("group")).toBeInTheDocument())
    fireEvent.click(screen.getByRole("button", { name: "Other page" }))
    await wait(60)
    hang("/v1/signal-groups")
    fireEvent.click(screen.getByRole("button", { name: "Other page" }))
    expect(itemButton("group")).toBeInTheDocument()
    await wait(2)
    expect(screen.queryByText("The attacks could not be read again.")).not.toBeInTheDocument()
    await wait(3)
    expect(screen.getByText("The attacks could not be read again.")).toBeInTheDocument()
  }))
})
