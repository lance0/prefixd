// @vitest-environment node

import { describe, expect, it } from "vitest"
import type { CorrelationConfig, DetectorWatch, Event, SourceConfig, WebhookAdapter } from "@/lib/api"
import { activityOf, agreementWords, aloneWords, connectionOf, countWords, detectorsOf, heartbeatOf, heartbeatShortWords, heartbeatWords, kindWords, shownNumber, trafficShortWords, trafficWords, watchEvidenceOf, weightWords, type Detector, type DetectorReads } from "@/lib/detectors"
import { secondsWords } from "@/lib/playbook-words"

const NOW = Date.parse("2026-12-23T12:00:00Z")
const DAY_START = NOW - 86_400_000
const settings: SourceConfig = { weight: 1, type: "detector", confidence_mapping: {} }
const confirming: SourceConfig = { ...settings, type: "telemetry", mode: "corroborating", match_dimensions: ["pop"] }
const webhook: WebhookAdapter = { name: "radware", description: "", enabled: true, auth: { type: "bearer" }, fields: { victim_ip: "$.ip" } }
const config: CorrelationConfig = { enabled: true, window_seconds: 300, min_sources: 2, confidence_threshold: 0.6, default_weight: 1, sources: { zeta: settings, cpu: confirming, radware: settings }, webhook_adapters: [webhook, { ...webhook, name: "alpha" }] }
const one = (own: Partial<Detector> = {}): Detector => ({ name: "zeta", settings, webhook: null, ...own })

const report = (source: string, hoursAgo: number, raw: Event["raw_details"] = null): Event => ({
  event_id: `${source}-${hoursAgo}`, external_event_id: null, action: "ban", source, raw_details: raw,
  event_timestamp: "2026-12-23T00:00:00Z", ingested_at: new Date(NOW - hoursAgo * 3_600_000).toISOString(),
  victim_ip: "203.0.113.10", vector: "udp_flood", protocol: 17, bps: null, pps: null, top_dst_ports_json: "[]", confidence: null,
})

const reads = (events: Event[], more = false, newest: DetectorReads["newest"] = new Map()): DetectorReads => ({ day: { events, count: events.length, next_cursor: null, has_more: more }, newest, confirming: [] })
const activity = (detector: Detector, from: DetectorReads) => activityOf(detector, from, DAY_START)

describe("the list of the detectors", () => {
  it("has each name once, those that are set up first, and then those that only report", () => {
    const list = detectorsOf(config, ["kentik", "zeta", "kentik", "constructor"])
    expect(list.map(({ name }) => name)).toEqual(["alpha", "cpu", "radware", "zeta", "constructor", "kentik"])
    expect(list.map(kindWords)).toEqual(["Webhook", "Telemetry", "Detector, webhook", "Detector", "Not set up", "Not set up"])
    expect(list[4]?.settings).toBeNull()
  })
})

describe("what a detector reported", () => {
  it("counts exactly when the day is complete, and at least when it is cut off", () => {
    const events = [report("zeta", 1), report("other", 2), report("zeta", 3)]
    expect(activity(one(), reads(events))).toMatchObject({ last: { kind: "at", at: events[0]?.ingested_at }, count: 2, bound: "exact" })
    expect(countWords(activity(one(), reads(events, true)))).toBe("2 or more")
  })

  it("tells none, never stored and not known apart", () => {
    const old = report("zeta", 72)
    expect(activity(one(), reads([], false, new Map([["zeta", old]])))).toMatchObject({ last: { kind: "at", at: old.ingested_at }, count: 0 })
    expect(activity(one(), reads([], false, new Map([["zeta", null]])))).toMatchObject({ last: { kind: "none" }, count: 0 })
    // The list was cut off, and its newest report has not been read.
    expect(activity(one(), reads([], true, undefined))).toMatchObject({ last: { kind: "unknown" }, count: null })
    expect(activity(one(), { day: undefined, newest: undefined, confirming: undefined })).toMatchObject({ last: { kind: "unknown" }, count: null })
  })

  it("counts a report from today that the cut list does not have", () => {
    expect(countWords(activity(one(), reads([], true, new Map([["zeta", report("zeta", 20)]]))))).toBe("1 or more")
    expect(countWords(activity(one(), reads([], true, new Map([["zeta", report("zeta", 30)]]))))).toBe("None")
  })

  it("knows of a confirming one only what is kept, and never how many came", () => {
    const cpu = one({ name: "cpu", settings: confirming })
    expect(activity(cpu, reads([]))).toMatchObject({ last: { kind: "not kept" }, isRecent: false, count: null })
    expect(activity(cpu, { ...reads([]), confirming: undefined })).toMatchObject({ last: { kind: "unknown" }, count: null })
    const seen = { ...reads([]), confirming: [{ source: "cpu", count: 4, last_seen: "2026-12-23T11:00:00Z" }] }
    expect(activity(cpu, seen)).toMatchObject({ last: { kind: "at" }, isRecent: true, count: null })
  })

  it("says about the direction only what the reports or the way in tell", () => {
    const direction = (raw: Event["raw_details"], detector = one()) => activity(detector, reads(raw === undefined ? [] : [report("zeta", 1, raw)])).direction
    expect(direction({ _prefixd: { direction: "outgoing" } })).toBe("outgoing")
    expect(direction({ _prefixd: { direction: "incoming" } })).toBe("given")
    expect(direction(null)).toBe("missing")
    expect(activity(one(), reads([])).direction).toBe("unknown")
    expect(activity(one({ webhook }), reads([])).direction).toBe("missing")
  })
})

describe("the words for what they need", () => {
  it("say how many must agree, and what that means for one", () => {
    const { lead, rest } = agreementWords(config)
    expect(lead).toMatch(/^Two detectors must agree within 5.min$/)
    expect(rest.join(" ")).toBe("They must report the same attack, with 60% confidence together. A single detector makes no rule. A report without a confidence counts as 0%.")
    expect(aloneWords(one(), config)).toBe("Its report alone makes no rule. Two detectors must agree.")
    expect(aloneWords(one({ settings: confirming }), config)).toMatch(/^It never starts a rule\./)
  })

  it("say when one is enough, and when correlation is off", () => {
    const single = { ...config, min_sources: 1 }
    expect(agreementWords(single).lead).toBe("One detector is enough")
    expect(aloneWords(one(), single)).toBe("Its report alone is enough with 60% confidence or more.")
    expect(aloneWords(one({ settings: { ...settings, weight: 0 } }), single)).toMatch(/counts for nothing/)
    expect(aloneWords(one(), { ...single, confidence_threshold: 0 })).toBe("Its report alone is enough.")
    expect(agreementWords({ ...config, enabled: false }).rest.join(" ")).toMatch(/Correlation is off/)
    expect(aloneWords(one(), { ...config, enabled: false })).toBe("One report of it is enough.")
  })

  it("show a weight that the controller keeps as a single float", () => {
    expect(shownNumber(0.800000011920929)).toBe(0.8)
    expect(weightWords(0.800000011920929)).toBe("80%")
    expect(weightWords(1)).toBe("In full")
    expect(weightWords(0)).toBe("Nothing")
    expect(weightWords(1.5)).toBe("150%")
  })
})

describe("detector heartbeat evidence", () => {
  const watched: SourceConfig = { ...settings, heartbeat_interval_seconds: 90 }
  const trafficWatch: SourceConfig = { ...watched, heartbeat_traffic: true }
  const watch = (own: Partial<DetectorWatch> = {}): DetectorWatch => ({
    source: "zeta", interval_seconds: 90, watch_elapsed_seconds: 30, last_heartbeat_age_seconds: 12,
    liveness: "current", traffic: "not_monitored", traffic_age_seconds: null, reset_reason: null, ...own,
  })
  const current = (watches: DetectorWatch[], uptimeSeconds: number | null = 300) => ({ kind: "current" as const, watches: new Map(watches.map((watch) => [watch.source, watch])), uptimeSeconds })
  const at = (source: SourceConfig, evidence: Parameters<typeof heartbeatOf>[1]) => heartbeatOf(one({ settings: source }), evidence)

  it("never calls an older controller off or healthy when the field is missing", () => {
    expect(watchEvidenceOf({ status: "healthy", version: "old", pop: "test", uptime_seconds: 20, bgp_sessions: {}, active_mitigations: 0, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials", bgp_session_up: false }, true, false)).toEqual({ kind: "unavailable" })
    const heartbeat = at(watched, { kind: "unavailable" })
    expect(heartbeat).toMatchObject({ state: "unavailable", watch: null, interval: 90, uptimeSeconds: null })
    expect(heartbeatWords(heartbeat)).toEqual({ tone: "muted", lead: "Not available", rest: "This controller does not report detector heartbeats." })
    expect(heartbeatShortWords(heartbeat)).toBe("Not available")
  })

  it("separates off, configured without a watch, and a watch that never called in", () => {
    const off = at(settings, current([]))
    expect(off).toMatchObject({ state: "off", watch: null, interval: null, expectsTraffic: false, uptimeSeconds: 300 })
    expect(heartbeatShortWords(off)).toBe("Off")
    expect(trafficWords(off)).toBeNull()

    const configured = at(trafficWatch, current([]))
    expect(configured).toMatchObject({ state: "inactive", reason: "config_only", interval: 90, expectsTraffic: true })
    expect(heartbeatShortWords(configured)).toBe("Not active yet")
    expect(trafficWords(configured)).toMatchObject({ tone: "muted", lead: "Not active yet" })

    const waiting = at(trafficWatch, current([watch({ liveness: "waiting", last_heartbeat_age_seconds: null, watch_elapsed_seconds: 10, traffic: "waiting" })]))
    expect(waiting).toMatchObject({ state: "waiting", reason: null, expectsTraffic: true })
    expect(heartbeatShortWords(waiting)).toBe("No beat yet")
    expect(heartbeatWords(waiting).lead).toBe("No beat yet")
    expect(heartbeatWords(waiting).rest).toContain(secondsWords(90))
    expect(heartbeatWords(waiting).tone).not.toBe("ok")
    expect(trafficWords(waiting)).toMatchObject({ tone: "muted", lead: "Waiting for the first traffic progress" })
    expect(trafficShortWords(waiting)).toBe("Traffic: none yet")
  })

  it("shows a healthy current beat in green and a silent watch as overdue", () => {
    const onTime = at(trafficWatch, current([watch({ traffic: "current", traffic_age_seconds: 20 })]))
    expect(onTime).toMatchObject({ state: "current", reason: null, uptimeSeconds: 300 })
    expect(heartbeatWords(onTime)).toMatchObject({ tone: "ok", lead: `Checked in ${secondsWords(12)} ago` })
    expect(heartbeatShortWords(onTime)).toBe(`${secondsWords(12)} ago`)
    expect(trafficWords(onTime)).toMatchObject({ tone: "ok", lead: `Last progress ${secondsWords(20)} ago` })
    expect(trafficShortWords(onTime)).toBe(`Traffic ${secondsWords(20)} ago`)

    const late = at(trafficWatch, current([watch({ liveness: "silent", last_heartbeat_age_seconds: 120, watch_elapsed_seconds: 150, traffic: "unobserved", traffic_age_seconds: 40 })]))
    expect(late).toMatchObject({ state: "silent" })
    expect(heartbeatWords(late)).toMatchObject({ tone: "warn", lead: `Silent for ${secondsWords(120)}` })
    expect(heartbeatShortWords(late)).toBe(`Silent for ${secondsWords(120)}`)
    expect(trafficWords(late)).toMatchObject({ tone: "muted", lead: "Not observed" })
    expect(trafficWords(late)?.rest).toContain(secondsWords(40))
    expect(trafficWords(late)?.rest).toContain("silent")

    const never = at(watched, current([watch({ liveness: "silent", last_heartbeat_age_seconds: null, watch_elapsed_seconds: 120 })]))
    expect(never).toMatchObject({ state: "silent" })
    expect(heartbeatShortWords(never)).toBe("Silent since start")
    expect(heartbeatWords(never).lead).toBe("No beat since the watch started")
  })

  it("reports stale traffic without calling a beating detector silent, and never invents a fallback age", () => {
    const stale = at(trafficWatch, current([watch({ traffic: "stale", traffic_age_seconds: 130 })]))
    expect(stale).toMatchObject({ state: "current", expectsTraffic: true })
    expect(heartbeatShortWords(stale)).toBe(`${secondsWords(12)} ago`)
    expect(trafficWords(stale)).toMatchObject({ tone: "warn", lead: `No traffic progress for ${secondsWords(130)}` })
    expect(trafficShortWords(stale)).toBe(`Traffic: no progress for ${secondsWords(130)}`)

    const noFirstProgress = at(trafficWatch, current([watch({ traffic: "stale", traffic_age_seconds: null })]))
    expect(trafficWords(noFirstProgress)).toMatchObject({ tone: "warn", lead: "No traffic progress since the watch started" })
    expect(trafficShortWords(noFirstProgress)).toBe("Traffic: no progress since start")

    const notWatched = at(watched, current([watch()]))
    expect(trafficWords(notWatched)).toBeNull()
    expect(trafficShortWords(notWatched)).toBeNull()
  })

  it("reports standby, token store loss and a reset as unknown with the reason", () => {
    const standby = at(trafficWatch, current([watch({ liveness: "unknown", reset_reason: "standby", watch_elapsed_seconds: null, last_heartbeat_age_seconds: null, traffic: "unobserved", traffic_age_seconds: null })]))
    expect(standby).toMatchObject({ state: "unknown", reason: "standby", uptimeSeconds: 300 })
    expect(heartbeatShortWords(standby)).toBe("Not known")
    expect(heartbeatWords(standby).lead).toBe("Not known")
    expect(heartbeatWords(standby).rest).toContain("standby")
    expect(heartbeatWords(standby).tone).not.toBe("ok")
    expect(trafficWords(standby)?.rest).toContain("standby")

    const blind = at(trafficWatch, current([watch({ liveness: "unknown", reset_reason: "credential_store_unavailable", watch_elapsed_seconds: null, last_heartbeat_age_seconds: null, traffic: "unobserved" })]))
    expect(blind).toMatchObject({ state: "unknown", reason: "credential_store_unavailable" })
    expect(heartbeatWords(blind).rest).toContain("token store")
    expect(trafficWords(blind)?.rest).toContain("token")

    const reset = at(watched, current([watch({ liveness: "unknown", reset_reason: "restarted", watch_elapsed_seconds: null, last_heartbeat_age_seconds: null })]))
    expect(reset).toMatchObject({ state: "unknown", reason: "reset" })
    expect(heartbeatWords(reset).rest).toContain("reset")
  })

  it("does not show an old or failed health read as current, even with a prior good watch", () => {
    const old = at(trafficWatch, { kind: "unknown", loading: false })
    expect(old).toMatchObject({ state: "unknown", reason: "read", watch: null, uptimeSeconds: null, isLoading: false })
    expect(heartbeatShortWords(old)).toBe("Not known")
    expect(heartbeatWords(old).tone).not.toBe("ok")
    expect(trafficWords(old)).toMatchObject({ tone: "muted", lead: "Not known" })

    const loading = at(watched, { kind: "unknown", loading: true })
    expect(loading).toMatchObject({ state: "unknown", isLoading: true })
    expect(watchEvidenceOf(undefined, false, true)).toEqual({ kind: "unknown", loading: true })
    expect(watchEvidenceOf(undefined, true, false)).toEqual({ kind: "unknown", loading: false })
  })

  it("refuses a watch record with a missing or inconsistent field", () => {
    const malformed = (broken: unknown) => at(watched, current([broken as DetectorWatch]))
    const expectUnknown = (broken: unknown) => {
      const heartbeat = malformed(broken)
      expect(heartbeat).toMatchObject({ state: "unknown", reason: "malformed", watch: null })
      expect(heartbeatWords(heartbeat).tone).not.toBe("ok")
      expect(heartbeatShortWords(heartbeat)).toBe("Not known")
    }

    expectUnknown({ ...watch(), liveness: undefined })
    expectUnknown({ ...watch(), liveness: "running" })
    expectUnknown({ ...watch(), traffic: "unknown" })
    expectUnknown({ ...watch(), traffic: undefined })
    expectUnknown({ ...watch(), last_heartbeat_age_seconds: undefined })
    expectUnknown({ ...watch(), reset_reason: undefined })
    expectUnknown({ ...watch(), interval_seconds: 0 })
    // A current beat past the limit, or without an age, is not current.
    expectUnknown({ ...watch(), liveness: "current", last_heartbeat_age_seconds: null })
    expectUnknown({ ...watch(), liveness: "current", last_heartbeat_age_seconds: 90 })
    // A missing beat is not overdue before the interval or without a start.
    expectUnknown({ ...watch(), liveness: "waiting", last_heartbeat_age_seconds: 5 })
    expectUnknown({ ...watch(), liveness: "silent", last_heartbeat_age_seconds: 10 })
    expectUnknown({ ...watch(), liveness: "silent", last_heartbeat_age_seconds: null, watch_elapsed_seconds: 10 })
    expectUnknown({ ...watch(), reset_reason: "standby" })
    expectUnknown({ ...watch(), traffic: "current", traffic_age_seconds: null })
    expectUnknown({ ...watch(), traffic: "current", traffic_age_seconds: 90 })
    expectUnknown({ ...watch(), traffic: "stale", traffic_age_seconds: 10 })
    expectUnknown({ ...watch(), traffic: "not_monitored", traffic_age_seconds: 5 })
  })

  it("includes a watched source from health that the settings and reports do not have", () => {
    const list = detectorsOf({ ...config, sources: { zeta: settings }, webhook_adapters: [] }, [], ["mystery", "zeta", "mystery"])
    expect(list.map(({ name }) => name)).toEqual(["zeta", "mystery"])
    const row = list.find(({ name }) => name === "mystery")!
    expect(row).toMatchObject({ settings: null, webhook: null })
    expect(heartbeatOf(row, current([watch({ source: "mystery", liveness: "waiting", last_heartbeat_age_seconds: null, watch_elapsed_seconds: 10 })]))).toMatchObject({ state: "waiting" })
  })
})

it("knows where each kind of detector sends its reports", () => {
  expect(connectionOf(one({ settings: confirming })).route).toBe("/v1/signals/corroborator")
  expect(connectionOf(one({ name: "fastnetmon" })).route).toBe("/v1/signals/fastnetmon")
  expect(connectionOf(one({ name: "alertmanager" })).route).toBe("/v1/signals/alertmanager")
  expect(connectionOf(one({ name: "radware", webhook })).route).toBe("/v1/signals/webhook/radware")
  expect(connectionOf(one({ name: "my-wanguard", webhook })).guide.label).toBe("Guide for Wanguard")
  // The name of a route is free for a webhook.
  expect(connectionOf(one({ name: "fastnetmon", webhook }))).toMatchObject({ route: "/v1/signals/webhook/fastnetmon", guide: { label: "Guide for webhooks" } })
  expect(connectionOf(one({ name: "script" })).route).toBe("/v1/events")
})
