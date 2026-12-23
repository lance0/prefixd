// @vitest-environment node

import { describe, expect, it } from "vitest"
import type { CorrelationConfig, Event, SourceConfig, WebhookAdapter } from "@/lib/api"
import { activityOf, agreementWords, aloneWords, connectionOf, countWords, detectorsOf, kindWords, shownNumber, weightWords, type Detector, type DetectorReads } from "@/lib/detectors"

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
