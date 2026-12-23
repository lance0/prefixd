import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import type { CorrelationConfig, DetectorWatch, Event, SourceConfig } from "@/lib/api"
import { recentEvent } from "./support/correlation"
import { inDetails } from "./support/config-drafts"
import { serveDetectorReads } from "./support/detectors"
import { confirmSaveReview, deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"

const controller = useFakeController()
const CORRELATION = "/v1/config/correlation"

const config: CorrelationConfig = {
  enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.5, default_weight: 1,
  sources: {
    fastnetmon: { weight: 1, type: "detector", confidence_mapping: { ban: 0.9 } },
    netflow: { weight: 0.5, type: "telemetry", confidence_mapping: {} },
    cpu: { weight: 1, type: "telemetry", confidence_mapping: {}, mode: "corroborating", match_dimensions: ["pop", "customer_id"] },
  },
  webhook_adapters: [{ name: "radware", description: "", enabled: false, auth: { type: "hmac", secret_env: "PREFIXD_WEBHOOK_RADWARE", header: "X-Signature", algorithm: "sha256" }, fields: { victim_ip: "$.ip" } }],
}

const reports: Event[] = [{ ...recentEvent, event_id: "e-2" }, { ...recentEvent, event_id: "k-1", source: "kentik" }, recentEvent]

const serve = (own: Partial<CorrelationConfig> = {}) => controller.route("GET", CORRELATION, () => json({ config: { ...config, ...own }, loaded_at: "2026-12-23T08:00:00Z", revision: "rev-a" }))
const playbooks = (list: object[]) => controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: list, total_playbooks: list.length, loaded_at: "2026-12-23T08:00:00Z", revision: "p" }))

const HEALTH = {
  status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 300, bgp_sessions: {},
  active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials", bgp_session_up: false,
}
const WATCH = (own: Partial<DetectorWatch> = {}): DetectorWatch => ({
  source: "fastnetmon", interval_seconds: 90, watch_elapsed_seconds: 30, last_heartbeat_age_seconds: 12,
  liveness: "current", traffic: "not_monitored", traffic_age_seconds: null, reset_reason: null, ...own,
})
const serveHealth = (watches?: DetectorWatch[]) => controller.route("GET", "/v1/health/detail", () => json({
  ...HEALTH, detector_watches: watches,
}))
const source = (own: Partial<SourceConfig> = {}): SourceConfig => ({ weight: 1, type: "detector", confidence_mapping: {}, ...own })
const heartbeatDetails = () => within(details()).getByRole("region", { name: "Heartbeat" })

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  windowWidth(1440)
  serve()
  serveDetectorReads(controller, reports)
  serveHealth([])
  playbooks([])
})

async function open(url = "/correlation") {
  const app = renderApp(<CorrelationPage />, { url })
  await waitFor(() => expect(itemIds().length).toBeGreaterThan(0))
  await settle()
  await settle()

  return app
}

const row = (name: string) => itemButton(name).closest("li")!
const details = () => screen.getByRole("complementary", { name: "Details" })

describe("the list of the detectors", () => {
  it("tells one that reports, one without a report, and one that is not set up apart", async () => {
    await open()
    expect(itemIds()).toEqual(["cpu", "fastnetmon", "netflow", "radware", "kentik"])
    expect(row("fastnetmon")).toHaveTextContent("In 24 hours: 2")
    expect(row("fastnetmon")).toHaveTextContent("Counts: In full")
    expect(row("netflow")).toHaveTextContent("No report stored")
    expect(row("netflow")).toHaveTextContent("Counts: 50%")
    expect(row("radware")).toHaveTextContent("Webhook off")
    expect(row("cpu")).toHaveTextContent("No signal kept")
    expect(row("cpu")).toHaveTextContent("Counts: Only confirms")
    expect(row("kentik")).toHaveTextContent("Not set up")
    expect(screen.getByText(/5 detectors/)).toHaveTextContent("5 detectors, 2 reported in the last 24 hours, 1 not set up")
  })

  it("does not take a failed read for silence", async () => {
    controller.route("GET", "/v1/events", () => failure(503))
    await open()
    expect(row("fastnetmon")).toHaveTextContent("Not known")
    expect(row("fastnetmon")).not.toHaveTextContent(/No report|None/)
    expect(screen.getByText("Not everything that the detectors reported could be read.")).toBeVisible()
    expect(screen.queryByText(/earlier read/)).not.toBeInTheDocument()
    expect(screen.queryByText(/none reported/)).not.toBeInTheDocument()
    fireEvent.click(itemButton("fastnetmon"))
    expect(details()).toHaveTextContent("Not known when it last reported")
  })

  it("does not take a report of last week for one of today, once the day can't be read again", async () => {
    const old = { ...recentEvent, source: "netflow", event_id: "e-old", ingested_at: new Date(Date.now() - 7 * 86_400_000).toISOString() }
    serveDetectorReads(controller, [...reports, old])
    // The controller filters by time, the fake one does not.
    controller.route("GET", "/v1/events", ({ query }) => json({ events: query.get("source") === "netflow" ? [old] : query.get("source") ? [] : reports, count: 1, next_cursor: null, has_more: false }))
    const { mutate } = await open()
    await waitFor(() => expect(row("netflow")).toHaveTextContent("7d ago"))
    expect(row("netflow")).toHaveTextContent("None")
    controller.route("GET", "/v1/events", () => failure(503))
    await mutate()("detector-day").catch(() => {})
    expect(await screen.findByText("Not everything that the detectors reported could be read.")).toBeVisible()
    expect(row("netflow")).not.toHaveTextContent(/1 or more|7d ago/)
    expect(row("netflow")).toHaveTextContent("Not known")
  })

  it("does not take deleted signals of a confirming one for silence, nor count the rest", async () => {
    serve({ sources: { cpu: config.sources.cpu }, webhook_adapters: [] })
    serveDetectorReads(controller)
    await open("/correlation?id=cpu")
    await waitFor(() => expect(row("cpu")).toHaveTextContent("No signal kept"))
    expect(row("cpu")).toHaveTextContent("In 24 hours: Not known")
    expect(screen.queryByText(/none reported/)).not.toBeInTheDocument()
    expect(details()).toHaveTextContent("So it may have reported, and the controller does not tell.")
  })

  it("shows the last signal of a confirming one, without a number", async () => {
    serveDetectorReads(controller, reports)
    controller.route("GET", "/v1/signals/corroborator/activity", () => json({ sources: [{ source: "cpu", count: 12, last_seen: new Date(Date.now() - 60_000).toISOString() }] }))
    await open("/correlation?id=cpu")
    await waitFor(() => expect(details()).toHaveTextContent("Last known signal 1m ago"))
    expect(row("cpu")).not.toHaveTextContent("12")
    expect(screen.getByText(/5 detectors/)).toHaveTextContent("3 reported in the last 24 hours")
  })

  it("says that the numbers are cut off, and from when they count", async () => {
    controller.route("GET", "/v1/events", ({ query }) => json({ events: query.get("source") ? [] : reports, count: 3, next_cursor: "next", has_more: true }))
    await open()
    expect(row("fastnetmon")).toHaveTextContent("2 or more")
    expect(screen.getByText(/Counted from the newest 3 reports, since/)).toHaveTextContent("A detector that is not set up can be missing here.")
  })

  it("is empty only when nothing is set up and nothing reported", async () => {
    serve({ sources: {}, webhook_adapters: [] })
    serveDetectorReads(controller)
    renderApp(<CorrelationPage />, { url: "/correlation" })
    expect(await screen.findByText("No detectors")).toBeVisible()
    await settle()
    expect(screen.getByText(/None is set up, and none reported in the last 24 hours\./)).toBeVisible()
  })

  it("shows that it loads", async () => {
    controller.route("GET", CORRELATION, () => deferred<Response>().promise)
    renderApp(<CorrelationPage />, { url: "/correlation" })
    expect(screen.getByRole("status", { name: "Loading the detectors" })).toBeInTheDocument()
    expect(screen.queryByText("No detectors")).not.toBeInTheDocument()
  })

  it("keeps the last settings and says so when they cannot be read again", async () => {
    const { mutate } = await open()
    controller.route("GET", CORRELATION, () => failure(503))
    await mutate()("correlation-config").catch(() => {})
    expect(await screen.findByText("The settings could not be read again.")).toBeVisible()
    expect(itemButton("fastnetmon")).toBeVisible()
  })
})

describe("the details of a detector", () => {
  it("open from the address, move with j and give the focus back", async () => {
    await open("/correlation?id=cpu")
    expect(details()).toHaveTextContent("The same POP or customer")
    itemButton("cpu").focus()
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "j" })
    expect(window.location.search).toBe("?id=fastnetmon")
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })
    expect(window.location.search).toBe("")
    expect(itemButton("fastnetmon")).toHaveFocus()
  })

  it("say how much it counts, what it reported and which playbooks ask for it", async () => {
    playbooks([{ name: "for-fnm", match: { vector: "udp_flood", source: "fastnetmon" }, steps: [] }, { name: "other", match: { vector: "udp_flood" }, steps: [] }])
    await open("/correlation?id=fastnetmon")
    await settle()
    expect(details()).toHaveTextContent("Its report alone makes no rule. Two detectors must agree.")
    expect(details()).toHaveTextContent(/In its own messages, ban.is.90%/)
    expect(within(details()).getByRole("region", { name: "What it reported last" })).toHaveTextContent("203.0.113.10")
    expect(within(details()).getAllByRole("link", { name: /203\.0\.113\.10/ })[0]).toHaveAttribute("href", "/events?id=e-2")
    expect(within(details()).getByRole("link", { name: "for-fnm" })).toHaveAttribute("href", "/config?id=for-fnm")
    expect(within(details()).queryByRole("link", { name: "other" })).not.toBeInTheDocument()
    expect(within(details()).getByRole("link", { name: /Guide for FastNetMon/ })).toHaveAttribute("href", expect.stringContaining("/how-to/detectors/fastnetmon.md"))
  })

  it.each([
    ["outgoing_only", "Outgoing attack"],
    ["not_owned", "Not a customer address"],
  ] as const)("say in words what came of a report that is %s", async (outcome, words) => {
    controller.route("GET", "/v1/events", () => json({ events: reports.map((report) => ({ ...report, outcome })), count: 3, next_cursor: null, has_more: false }))
    await open("/correlation?id=fastnetmon")
    await settle()
    const last = within(details()).getByRole("region", { name: "What it reported last" })
    expect(last).toHaveTextContent(words)
    expect(last).not.toHaveTextContent(outcome)
  })

  it("say what stops it from counting", async () => {
    await open("/correlation?id=radware")
    expect(details()).toHaveTextContent("Its webhook is off")
    fireEvent.click(itemButton("kentik"))
    expect(details()).toHaveTextContent("It reports, and prefixd takes its reports with the default weight.")
  })

  it("say when nobody has the name", async () => {
    await open("/correlation?id=gone")
    expect(details()).toHaveTextContent("No detector with this name is set up")
  })
})

describe("detector heartbeats", () => {
  const watched = (own: Partial<SourceConfig> = {}) => source({ heartbeat_interval_seconds: 90, ...own })

  it.each([
    { controller: "current", watches: [] },
    { controller: "legacy", watches: undefined },
  ])("leaves the report-only view intact without watches on a $controller controller", async ({ watches }) => {
    serveHealth(watches)
    await open("/correlation?id=fastnetmon")

    expect(details()).toHaveTextContent("Last report")
    expect(screen.queryByText("Last heartbeat")).not.toBeInTheDocument()
    expect(row("fastnetmon")).not.toHaveTextContent(/heartbeat/i)
    expect(within(details()).queryByRole("region", { name: "Heartbeat" })).not.toBeInTheDocument()
    expect(screen.getByText(/silence alone is no fault/)).toBeVisible()
  })

  it("keeps a configured watch visible when the first health read fails", async () => {
    serve({ sources: { fastnetmon: watched() } })
    controller.route("GET", "/v1/health/detail", () => failure(503))
    await open("/correlation?id=fastnetmon")

    expect(screen.getByText("Last heartbeat")).toBeInTheDocument()
    expect(row("fastnetmon")).toHaveTextContent("Last heartbeat: Not known")
    expect(heartbeatDetails()).toHaveTextContent("The controller's health could not be read or is old.")
    expect(screen.queryByText(/silence alone is no fault/)).not.toBeInTheDocument()
  })

  it("lists watched detectors that never called in and shows each heartbeat state next to the last report", async () => {
    serve({
      sources: {
        fastnetmon: watched({ confidence_mapping: { ban: 0.9 }, heartbeat_traffic: true }),
        netflow: watched({ weight: 0.5, heartbeat_interval_seconds: 60, heartbeat_traffic: true }),
        silent: watched({ heartbeat_interval_seconds: 60 }),
        quiet: watched({ heartbeat_interval_seconds: 60 }),
        standby: watched({ heartbeat_interval_seconds: 60, heartbeat_traffic: true }),
        blind: watched({ heartbeat_interval_seconds: 60 }),
        configonly: watched({ heartbeat_interval_seconds: 60, heartbeat_traffic: true }),
        idle: source(),
      },
      webhook_adapters: [],
    })
    serveDetectorReads(controller, [recentEvent])
    serveHealth([
      WATCH({ traffic: "current", traffic_age_seconds: 20 }),
      WATCH({ source: "netflow", interval_seconds: 60, watch_elapsed_seconds: 10, last_heartbeat_age_seconds: null, liveness: "waiting", traffic: "waiting" }),
      WATCH({ source: "silent", interval_seconds: 60, watch_elapsed_seconds: 150, last_heartbeat_age_seconds: 120, liveness: "silent", traffic: "unobserved", traffic_age_seconds: 40 }),
      WATCH({ source: "quiet", interval_seconds: 60, watch_elapsed_seconds: 20, last_heartbeat_age_seconds: 5 }),
      WATCH({ source: "standby", interval_seconds: 60, watch_elapsed_seconds: null, last_heartbeat_age_seconds: null, liveness: "unknown", traffic: "unobserved", reset_reason: "standby" }),
      WATCH({ source: "blind", interval_seconds: 60, watch_elapsed_seconds: null, last_heartbeat_age_seconds: null, liveness: "unknown", traffic: "unobserved", reset_reason: "credential_store_unavailable" }),
    ])
    await open("/correlation?id=fastnetmon")
    await waitFor(() => expect(heartbeatDetails()).toHaveTextContent(/Checked in 12.s ago/))

    expect(row("fastnetmon")).toHaveTextContent(/12.s ago/)
    expect(row("fastnetmon")).toHaveTextContent(/Traffic 20.s ago/)
    expect(row("fastnetmon")).toHaveTextContent("In 24 hours: 1")
    expect(row("fastnetmon")).not.toHaveTextContent(/No beat yet|Silent/)
    expect(row("netflow")).toHaveTextContent("No beat yet")
    expect(row("netflow")).toHaveTextContent("Traffic: none yet")
    expect(row("netflow")).not.toHaveTextContent(/Silent/)
    expect(row("silent")).toHaveTextContent(/Silent for 2.min/)
    expect(row("silent")).toHaveTextContent("Traffic: not observed")
    expect(row("quiet")).toHaveTextContent(/5.s ago/)
    expect(row("quiet")).toHaveTextContent("No report stored")
    expect(row("quiet")).toHaveTextContent(/Last heartbeat: 5.s ago/)
    expect(row("quiet")).not.toHaveTextContent(/Silent|No beat yet/)
    expect(row("standby")).toHaveTextContent("Not known")
    expect(row("blind")).toHaveTextContent("Not known")
    expect(row("configonly")).toHaveTextContent("Not active yet")
    expect(row("idle")).toHaveTextContent("Off")

    // The heartbeat is separate from the last report, and says how long the watch and controller have run.
    expect(details()).toHaveTextContent(/Last report/)
    const fastnetmonHeartbeat = heartbeatDetails()
    expect(fastnetmonHeartbeat).toHaveTextContent(/Checked in 12.s ago/)
    expect(fastnetmonHeartbeat).toHaveTextContent(/A beat at least every 1.min 30.s/)
    expect(fastnetmonHeartbeat).toHaveTextContent(/Last progress 20.s ago/)
    expect(fastnetmonHeartbeat).toHaveTextContent(/Watch time\s*30.s/)
    expect(fastnetmonHeartbeat).toHaveTextContent(/Controller uptime\s*5m/)
    expect(fastnetmonHeartbeat.querySelector('[data-tone="ok"]')).toBeInTheDocument()
    expect(screen.getByText(/No attack reports can mean a quiet link/)).toBeVisible()

    fireEvent.click(itemButton("netflow"))
    expect(heartbeatDetails()).toHaveTextContent("No beat yet")
    expect(heartbeatDetails()).toHaveTextContent("Waiting for the first traffic progress")
    expect(heartbeatDetails()).not.toHaveTextContent(/Last progress/)

    fireEvent.click(itemButton("quiet"))
    expect(heartbeatDetails()).toHaveTextContent(/Checked in 5.s ago/)
    expect(heartbeatDetails().querySelector('[data-tone="ok"]')).toBeInTheDocument()

    fireEvent.click(itemButton("silent"))
    expect(heartbeatDetails()).toHaveTextContent(/Silent for 2.min/)
    expect(heartbeatDetails()).toHaveTextContent("Not observed")
    expect(heartbeatDetails()).toHaveTextContent(/Last progress was 40.s ago/)
    expect(heartbeatDetails()).toHaveTextContent("Not checked while the detector is silent.")
    expect(heartbeatDetails().querySelector('[data-tone="ok"]')).not.toBeInTheDocument()

    fireEvent.click(itemButton("standby"))
    expect(heartbeatDetails()).toHaveTextContent("This controller is on standby. Watches start over after a takeover; no earlier beat counts.")
    expect(heartbeatDetails()).toHaveTextContent("Starts over after reset")
    expect(heartbeatDetails().querySelector('[data-tone="ok"]')).not.toBeInTheDocument()

    fireEvent.click(itemButton("blind"))
    expect(heartbeatDetails()).toHaveTextContent(/token store/)

    fireEvent.click(itemButton("configonly"))
    expect(heartbeatDetails()).toHaveTextContent("Watch not active yet")
    expect(heartbeatDetails()).toHaveTextContent("A heartbeat is configured, but the controller has not listed this watch.")

    fireEvent.click(itemButton("idle"))
    expect(heartbeatDetails()).toHaveTextContent("Not watched")
    expect(heartbeatDetails()).toHaveTextContent("No heartbeat is set for this detector.")
  })

  it("shows stale traffic while the detector still beats", async () => {
    serve({
      sources: {
        staling: watched({ heartbeat_traffic: true }),
        staleStart: watched({ heartbeat_traffic: true }),
      },
      webhook_adapters: [],
    })
    serveDetectorReads(controller, [])
    serveHealth([
      WATCH({ source: "staling", traffic: "stale", traffic_age_seconds: 130 }),
      WATCH({ source: "staleStart", traffic: "stale", traffic_age_seconds: null }),
    ])
    await open("/correlation?id=staling")
    await waitFor(() => expect(row("staling")).toHaveTextContent(/12.s ago/))
    await waitFor(() => expect(heartbeatDetails()).toHaveTextContent(/No traffic progress for 2.min 10.s/))

    expect(row("staling")).toHaveTextContent(/12.s ago/)
    expect(row("staling")).not.toHaveTextContent(/Silent/)
    expect(row("staling")).toHaveTextContent(/Traffic: no progress for 2.min 10.s/)
    expect(heartbeatDetails()).toHaveTextContent(/No traffic progress for 2.min 10.s/)
    expect(within(heartbeatDetails()).getByText(/No traffic progress for 2.min 10.s/)).toHaveClass("text-warning")

    expect(row("staleStart")).toHaveTextContent("Traffic: no progress since start")
    fireEvent.click(itemButton("staleStart"))
    expect(heartbeatDetails()).toHaveTextContent("No traffic progress since the watch started")
    expect(within(heartbeatDetails()).getByText("No traffic progress since the watch started")).toHaveClass("text-warning")
    expect(heartbeatDetails()).not.toHaveTextContent(/Last progress|No traffic progress for \d/)
  })

  it("lists a watched source that health reports but the controls and reports do not have", async () => {
    serve({ sources: { netflow: config.sources.netflow }, webhook_adapters: [] })
    serveDetectorReads(controller, [])
    serveHealth([WATCH({ source: "mystery", watch_elapsed_seconds: 10, last_heartbeat_age_seconds: null, liveness: "waiting" })])
    await open("/correlation?id=mystery")
    await waitFor(() => expect(itemIds()).toContain("mystery"))
    await waitFor(() => expect(heartbeatDetails()).toHaveTextContent("No beat yet"))

    expect(itemIds()).toContain("mystery")
    expect(row("mystery")).toHaveTextContent("No beat yet")
    expect(heartbeatDetails()).toHaveTextContent("No beat yet")
    expect(screen.queryByText("No detector with this name is set up")).not.toBeInTheDocument()
  })

  it("says not available for an older controller without detector watches", async () => {
    serve({ sources: { fastnetmon: watched(), netflow: config.sources.netflow }, webhook_adapters: [] })
    serveHealth(undefined)
    await open("/correlation?id=fastnetmon")
    await waitFor(() => expect(heartbeatDetails()).toHaveTextContent("Not available"))

    expect(row("fastnetmon")).toHaveTextContent("Not available")
    expect(row("fastnetmon")).not.toHaveTextContent(/\bOff\b|healthy/)
    expect(heartbeatDetails()).toHaveTextContent("Not available")
    expect(heartbeatDetails()).toHaveTextContent("This controller does not report detector heartbeats.")
    expect(heartbeatDetails().querySelector('[data-tone="ok"]')).not.toBeInTheDocument()
  })

  it("does not take a watch record with a missing field for current", async () => {
    serve({ sources: { fastnetmon: watched() }, webhook_adapters: [] })
    controller.route("GET", "/v1/health/detail", () => json({
      ...HEALTH, detector_watches: [{ ...WATCH(), last_heartbeat_age_seconds: undefined }],
    }))
    await open("/correlation?id=fastnetmon")
    await waitFor(() => expect(heartbeatDetails()).toHaveTextContent("The controller reported a watch that this page cannot read."))

    expect(row("fastnetmon")).toHaveTextContent("Not known")
    expect(heartbeatDetails()).toHaveTextContent("The controller reported a watch that this page cannot read.")
    expect(heartbeatDetails().querySelector('[data-tone="ok"]')).not.toBeInTheDocument()
  })

  it("stops showing a heartbeat as current after its health read fails, and restores it on recovery", async () => {
    serve({ sources: { fastnetmon: watched({ heartbeat_traffic: true }) }, webhook_adapters: [] })
    serveHealth([WATCH({ traffic: "current", traffic_age_seconds: 20 })])
    const { mutate } = await open("/correlation?id=fastnetmon")
    await waitFor(() => expect(heartbeatDetails()).toHaveTextContent(/Checked in 12.s ago/))
    expect(heartbeatDetails()).toHaveTextContent(/Checked in 12.s ago/)
    expect(heartbeatDetails().querySelector('[data-tone="ok"]')).toBeInTheDocument()

    controller.route("GET", "/v1/health/detail", () => failure(503))
    await mutate()("health-detail").catch(() => {})
    await settle()
    await settle()
    const failed = heartbeatDetails()
    expect(failed).toHaveTextContent("Not known")
    expect(failed).toHaveTextContent("The controller's health could not be read or is old.")
    expect(failed).not.toHaveTextContent(/Checked in|Last progress/)
    expect(failed.querySelector('[data-tone="ok"]')).not.toBeInTheDocument()
    expect(row("fastnetmon")).toHaveTextContent("Not known")
    expect(row("fastnetmon")).not.toHaveTextContent(/12.s ago|Traffic 20/)

    serveHealth([WATCH({ traffic: "current", traffic_age_seconds: 20 })])
    await mutate()("health-detail")
    await settle()
    await settle()
    expect(heartbeatDetails()).toHaveTextContent(/Checked in 12.s ago/)
  })

  it("stops showing a heartbeat as current when health is old with a prior good answer", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval", "Date", "performance"] })
    try {
      const flush = async () => { await act(async () => { await vi.advanceTimersByTimeAsync(0) }) }
      serve({ sources: { fastnetmon: watched() }, webhook_adapters: [] })
      serveHealth([WATCH()])
      renderApp(<CorrelationPage />, { url: "/correlation?id=fastnetmon" })
      for (let turn = 0; turn < 8 && !screen.queryByText(/Checked in 12.s ago/); turn++) await flush()
      expect(heartbeatDetails()).toHaveTextContent(/Checked in 12.s ago/)
      expect(heartbeatDetails().querySelector('[data-tone="ok"]')).toBeInTheDocument()

      // The next health read does not answer, so the earlier answer becomes old.
      controller.route("GET", "/v1/health/detail", () => deferred<Response>().promise)
      await act(async () => { await vi.advanceTimersByTimeAsync(15_000) })
      await flush()
      const old = heartbeatDetails()
      expect(old).toHaveTextContent("Not known")
      expect(old).not.toHaveTextContent(/Checked in/)
      expect(old.querySelector('[data-tone="ok"]')).not.toBeInTheDocument()
      expect(row("fastnetmon")).not.toHaveTextContent(/12.s ago/)
    } finally {
      vi.useRealTimers()
    }
  })
})

describe("when the detectors agree", () => {
  it("stands in words, with the playbooks that have their own setting", async () => {
    playbooks([{ name: "strict", match: { vector: "udp_flood" }, steps: [], correlation: { min_sources: 3, confidence_threshold: 0.8 } }])
    await open()
    expect(screen.getByText(/^Two detectors must agree within 5.min$/)).toBeVisible()
    expect(await screen.findByRole("link", { name: "strict" })).toBeVisible()
    expect(screen.getByRole("region", { name: "Playbooks with their own setting" })).toHaveTextContent("3 detectors, 80% confidence")
  })

  it("says that correlation is off, and that weights then do nothing", async () => {
    serve({ enabled: false })
    await open("/correlation?id=netflow")
    expect(screen.getByText("One report is enough")).toBeVisible()
    expect(row("netflow")).toHaveTextContent("Counts: In full")
    expect(details()).toHaveTextContent("Weights do nothing while correlation is off")
    fireEvent.click(itemButton("cpu"))
    expect(details()).toHaveTextContent("So its confirming signals are refused.")
  })

  it("warns when there are fewer detectors than must agree", async () => {
    serve({ sources: { fastnetmon: config.sources.fastnetmon }, webhook_adapters: [] })
    serveDetectorReads(controller, [recentEvent])
    await open()
    expect(screen.getByText("Only one detector is known")).toBeVisible()
    // A detector without settings counts as well.
    expect(screen.getByText("Until more of them report, only a playbook with its own setting can make a rule.")).toBeVisible()
  })
})

describe("who can change it", () => {
  it.each(["viewer", "operator"] as const)("is not a %s", async (role) => {
    signIn(controller, "credentials", operatorResponse(role))
    await open("/correlation?id=fastnetmon")
    expect(screen.queryByRole("button", { name: /^(Add|Edit|Remove|Change|Set up)/ })).not.toBeInTheDocument()
  })
})

describe("changing it", () => {
  it("sends a weight as typed, and everything else exactly as it came", async () => {
    controller.route("PUT", CORRELATION, (request) => json({ config: JSON.parse(request.body ?? "").config, loaded_at: "x", revision: "rev-b" }))
    serve({ confidence_threshold: 0.6000000238418579 })
    await open()
    await inDetails("netflow", "Edit")
    const dialog = within(screen.getByRole("dialog"))
    fireEvent.change(dialog.getByLabelText("Weight"), { target: { value: "0.7" } })
    fireEvent.click(dialog.getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", CORRELATION)[0].body ?? "")
    expect(sent.revision).toBe("rev-a")
    expect(sent.config).toEqual({ ...config, confidence_threshold: 0.6000000238418579, sources: { ...config.sources, netflow: { ...config.sources.netflow, weight: 0.7, mode: "primary", match_dimensions: [] } } })
  })

  it("does not round what nobody typed", async () => {
    const sources = { ...config.sources, netflow: { ...config.sources.netflow, weight: 0.30000001192092896 } }
    controller.route("PUT", CORRELATION, (request) => json({ config: JSON.parse(request.body ?? "").config, loaded_at: "x", revision: "rev-b" }))
    serve({ confidence_threshold: 0.6000000238418579, sources })
    await open()
    fireEvent.click(screen.getByRole("button", { name: "Change when detectors agree" }))
    expect(screen.getByLabelText("Confidence")).toHaveValue(60)
    fireEvent.change(screen.getByLabelText("Detectors", { selector: "input" }), { target: { value: "3" } })
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    expect(JSON.parse(controller.calls("PUT", CORRELATION)[0].body ?? "").config).toEqual({ ...config, min_sources: 3, confidence_threshold: 0.6000000238418579, sources })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())

    await inDetails("netflow", "Edit")
    expect(screen.getByLabelText("Weight")).toHaveValue(0.3)
    fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "manual" } })
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(2))
    expect(JSON.parse(controller.calls("PUT", CORRELATION)[1].body ?? "").config.sources.netflow).toMatchObject({ type: "manual", weight: 0.30000001192092896 })
  })

  it("puts a refusal at its field, and keeps what is typed", async () => {
    controller.route("PUT", CORRELATION, () => json({ code: "validation_failed", error: "invalid", details: { errors: ["min_sources must be at most the number of detectors", "sources are locked"] } }, 400))
    await open()
    fireEvent.click(screen.getByRole("button", { name: "Change when detectors agree" }))
    fireEvent.change(screen.getByLabelText("Detectors", { selector: "input" }), { target: { value: "9" } })
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }))
    confirmSaveReview()
    expect(await screen.findByText("min_sources must be at most the number of detectors")).toHaveAttribute("id", `${screen.getByLabelText("Detectors", { selector: "input" }).id}-error`)
    expect(screen.getByText("sources are locked").closest("[role=alert]")).toBeInTheDocument()
    expect(screen.getByLabelText("Detectors", { selector: "input" })).toHaveValue(9)
  })

  it("sets up one that only reports, under its own name", async () => {
    controller.route("PUT", CORRELATION, (request) => json({ config: JSON.parse(request.body ?? "").config, loaded_at: "x", revision: "rev-b" }))
    await open()
    await inDetails("kentik", "Set up")
    const dialog = within(screen.getByRole("dialog", { name: "Set up kentik" }))
    expect(dialog.queryByLabelText("Name")).not.toBeInTheDocument()
    fireEvent.click(dialog.getByRole("button", { name: "Add" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    expect(Object.keys(JSON.parse(controller.calls("PUT", CORRELATION)[0].body ?? "").config.sources)).toContain("kentik")
  })

  it("hides the form behind the review from a screen reader", async () => {
    await open()
    fireEvent.click(screen.getByRole("button", { name: "Change when detectors agree" }))
    fireEvent.change(screen.getByLabelText("Detectors", { selector: "input" }), { target: { value: "3" } })
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    expect(screen.getAllByRole("dialog")).toHaveLength(1)
  })
})
