import type { Mitigation, ScrubberDiversion } from "@/lib/api"
import type { FakeController } from "./fake-controller"

export function diversion(overrides: Partial<ScrubberDiversion> = {}, dst = "203.0.113.20/32"): ScrubberDiversion {
  return {
    id: "operation-1", pop: "iad1", profile: { id: "scrubber-a", revision: "v1" },
    rule: { nlri: { dst_prefix: dst, protocol: 6, dst_ports: [443] }, target: "192.0.2.99", owner: "owner", revision: 1 },
    expires_at: "2030-01-01T00:00:00Z", status: "active", dry_run: false, withdrawal_reason: null, last_error: null,
    ...overrides,
  }
}

export const mitigation: Mitigation = {
  mitigation_id: "mit-1", scope_hash: "scope-1", status: "withdrawn", customer_id: "acme", service_id: null, pop: "iad1",
  victim_ip: "203.0.113.20", vector: "syn_flood", action_type: "discard", rate_bps: null,
  dst_prefix: "203.0.113.20/32", protocol: 6, dst_ports: [443],
  created_at: "2026-11-14T10:00:00Z", updated_at: "2026-11-14T10:00:00Z", expires_at: "2026-11-14T11:00:00Z",
  withdrawn_at: "2026-11-14T10:30:00Z", triggering_event_id: "event-1", last_event_id: "event-1", reason: "flood",
  acknowledged_at: null, acknowledged_by: null,
}

export function serveDiversions(controller: FakeController, response: () => Response) {
  controller.route("GET", "/v1/diversions", response)
}
