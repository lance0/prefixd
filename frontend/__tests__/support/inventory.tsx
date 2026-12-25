import type { ReactElement } from "react"
import { vi } from "vitest"
import { NowProvider } from "@/components/dashboard/now-provider"
import { WebSocketProvider } from "@/components/websocket-provider"
import type { ConfigCustomer, ConfigService, Event, Mitigation, SafelistEntry } from "@/lib/api"
import { type FakeController, json, renderApp } from "./fake-controller"
import { windowWidth } from "./list-page"

export const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString()

export const service = (service_id: string, ips: string[], allowed_ports: ConfigService["allowed_ports"] = {}): ConfigService => ({
  service_id, name: `Service ${service_id}`, assets: ips.map((ip) => ({ ip, role: "web" })), allowed_ports,
})

export const customer = (customer_id: string, prefixes: string[], services: ConfigService[] = []): ConfigCustomer => ({ customer_id, name: `Name ${customer_id}`, prefixes, services })

export const entry = (prefix: string, own: Partial<SafelistEntry> = {}): SafelistEntry => ({ prefix, reason: "Router", added_by: "alice", added_at: at(-600), expires_at: null, ...own })

export function rule(id: string, victim_ip: string, own: Partial<Mitigation> = {}): Mitigation {
  return {
    mitigation_id: id, scope_hash: id, status: "active", customer_id: "acme", service_id: null, pop: "iad1", victim_ip, vector: "udp_flood",
    action_type: "discard", rate_bps: null, dst_prefix: `${victim_ip}/32`, protocol: 17, dst_ports: [53], created_at: at(-600), updated_at: at(-600),
    expires_at: at(900), withdrawn_at: null, withdrawal_pending: null, triggering_event_id: id, last_event_id: id, reason: "", acknowledged_at: null,
    acknowledged_by: null, origin_mode: "enforced", ...own,
  }
}

export const report = (event_id: string, victim_ip: string, own: Partial<Event> = {}): Event => ({
  event_id, external_event_id: null, pop: "iad1", source: "edge-sflow", event_timestamp: at(-60), ingested_at: at(-60), victim_ip, vector: "udp_flood",
  action: "ban", protocol: 17, bps: 5e9, pps: 1, top_dst_ports_json: "[]", confidence: 0.8, outcome: "mitigated", ...own,
})

interface Served {
  customers?: ConfigCustomer[]
  safelist?: SafelistEntry[]
  rules?: Mitigation[]
  reports?: Event[]
  hasMoreReports?: boolean
}

/** Everything that the pages of the customers and of the protected addresses read. */
export function serveInventory(controller: FakeController, { customers = [], safelist = [], rules = [], reports = [], hasMoreReports = false }: Served) {
  windowWidth(1440)
  vi.stubGlobal("WebSocket", class { static OPEN = 1; readyState = 0; close() {} })
  const list = (name: string, rows: object[], has_more = false) => json({ [name]: rows, count: rows.length, next_cursor: null, has_more })
  controller.route("GET", "/v1/config/inventory", () => json({ customers, total_customers: customers.length, total_services: 0, total_assets: 0, loaded_at: "2026-12-23T08:00:00Z" }))
  controller.route("GET", "/v1/safelist", () => json(safelist))
  controller.route("GET", "/v1/mitigations", () => list("mitigations", rules))
  controller.route("GET", "/v1/events", () => list("events", reports, hasMoreReports))
  controller.route("GET", "/v1/signal-groups", () => list("groups", []))
  controller.route("GET", "/v1/diversions", () => json([]))
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  controller.route("GET", "/v1/health/detail", () => json({ status: "healthy", mode: "enforced", version: "test", pop: "iad1", uptime_seconds: 1, bgp_sessions: {}, active_mitigations: 2, database: "connected", gobgp: { status: "connected" }, auth_mode: "credentials" }))
  controller.route("GET", "/v1/speaker/routes", () => json({
    backend: "mock", read_at: at(0), observation_scope: "adapter_local_flow_spec",
    routes: rules.map(({ dst_prefix }) => ({ nlri: { dst_prefix, src_prefix: null, protocol: 17, dst_ports: [53] }, actions: [{ action_type: "discard" }] })),
  }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], total_playbooks: 0, loaded_at: at(0), revision: "p" }))
}

/** With the live rules, as the frame of the dashboard has them. */
export const renderLive = (page: ReactElement, url: string) => renderApp(<WebSocketProvider><NowProvider><main id="main-content" tabIndex={-1}>{page}</main></NowProvider></WebSocketProvider>, { url })
