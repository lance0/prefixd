import type { ReactElement } from "react"
import { beforeEach, expect } from "vitest"
import { waitFor } from "@testing-library/react"
import type { ConfigPlaybooksResponse, CorrelationConfig, Event, SignalGroup } from "@/lib/api"
import { type FakeController, deferred, json, renderApp, settle, signIn } from "./fake-controller"

export const sampleGroups: SignalGroup[] = [
  {
    group_id: "grp-1",
    victim_ip: "203.0.113.10",
    vector: "udp_flood",
    created_at: new Date(Date.now() - 300000).toISOString(),
    window_expires_at: new Date(Date.now() + 300000).toISOString(),
    derived_confidence: 0.88,
    source_count: 2,
    status: "open",
    corroboration_met: true,
  },
  {
    group_id: "grp-2",
    victim_ip: "198.51.100.25",
    vector: "syn_flood",
    created_at: new Date(Date.now() - 600000).toISOString(),
    window_expires_at: new Date(Date.now() - 100000).toISOString(),
    derived_confidence: 0.45,
    source_count: 1,
    status: "expired",
    corroboration_met: false,
  },
]

export const sampleConfig: CorrelationConfig = {
  enabled: true,
  window_seconds: 300,
  min_sources: 2,
  confidence_threshold: 0.5,
  default_weight: 1.0,
  sources: {
    fastnetmon: { weight: 1.0, type: "detector", confidence_mapping: {} },
    alertmanager: { weight: 0.8, type: "telemetry", confidence_mapping: {} },
  },
}

export const samplePlaybooks: ConfigPlaybooksResponse = {
  playbooks: [{ name: "udp_flood_default", match: { vector: "udp_flood" }, steps: [] }],
  total_playbooks: 1,
  loaded_at: new Date().toISOString(),
  revision: "test-playbooks-revision",
}

// fastnetmon reported recently; alertmanager is configured but has not been seen.
export const recentEvent: Event = {
  event_id: "event-1", external_event_id: null, pop: "iad1", action: "ban", source: "fastnetmon",
  event_timestamp: new Date().toISOString(), ingested_at: new Date().toISOString(),
  victim_ip: "203.0.113.10", vector: "udp_flood", protocol: 17,
  bps: null, pps: null, top_dst_ports_json: "[]", confidence: 0.95,
}

export type Answer<T> = T | Response | "pending"

/** A signal group as JSON: serde_json writes a non-finite derived confidence as null. */
export type WireSignalGroup = Omit<SignalGroup, "derived_confidence"> & { derived_confidence: number | null }

function answer<T>(value: Answer<T>): Response | Promise<Response> {
  return value === "pending" ? deferred<Response>().promise : value instanceof Response ? value : json(value)
}

export function serveConfig(controller: FakeController, config: Answer<CorrelationConfig>) {
  controller.route("GET", "/v1/config/correlation", () =>
    config === "pending" || config instanceof Response ? answer(config) : json({ config, loaded_at: new Date().toISOString() }))
}

export function serveEvents(controller: FakeController, events: Event[]) {
  controller.route("GET", "/v1/events", () => json({ events, count: events.length, next_cursor: null, has_more: false }))
}

export function serveGroups(controller: FakeController, groups: Answer<WireSignalGroup[]>, hasMore = false) {
  controller.route("GET", "/v1/signal-groups", () =>
    groups === "pending" || groups instanceof Response
      ? answer(groups)
      : json({ groups, count: groups.length, next_cursor: hasMore ? "abc" : null, has_more: hasMore }))
}

export function setupCorrelation(controller: FakeController) {
  // Auth disabled: every permission is granted, as for an admin.
  beforeEach(() => {
    signIn(controller, "none", null)
    serveConfig(controller, sampleConfig)
    serveEvents(controller, [recentEvent])
    controller.route("GET", "/v1/config/playbooks", () => json(samplePlaybooks))
  })
}

export function correlationTools(controller: FakeController) {
  /** Renders a tab once its requests have answered or are still in flight. */
  async function show(ui: ReactElement, path: string) {
    const view = renderApp(ui, { url: "/correlation" })
    await waitFor(() => expect(controller.calls("GET", path).length).toBeGreaterThan(0))
    await settle()
    await settle()

    return view
  }

  return {
    serveConfig: (config: Answer<CorrelationConfig>) => serveConfig(controller, config),
    serveEvents: (events: Event[]) => serveEvents(controller, events),
    serveGroups: (groups: Answer<WireSignalGroup[]>, hasMore = false) => serveGroups(controller, groups, hasMore),
    show,
  }
}
