import type { Event, Mitigation } from "@/lib/api"
import { type ApiHandler, type FakeController, json, operatorResponse, signIn } from "./fake-controller"

export function serveMitigations(controller: FakeController, answer: ApiHandler) {
  signIn(controller, "credentials", operatorResponse("operator"))
  controller.route("GET", "/v1/mitigations", answer)
}

export const loaded = (mitigations: Mitigation[]) => ({ query }: { query: URLSearchParams }) => {
  const q = query.get("q")?.toLowerCase() ?? ""
  const matching = mitigations.filter((row) => [row.victim_ip, row.vector, row.customer_id ?? "", row.mitigation_id].some((value) => value.toLowerCase().includes(q)))
  const start = Number(query.get("cursor") ?? 0)
  const limit = Number(query.get("limit") ?? 100)
  const rows = matching.slice(start, start + limit)
  const hasMore = start + rows.length < matching.length

  return json({ mitigations: rows, count: rows.length, next_cursor: hasMore ? String(start + limit) : null, has_more: hasMore })
}

export const paginationEvents: Event[] = Array.from({ length: 41 }, (_, index) => ({
  event_id: `event-${index + 1}`, external_event_id: null, pop: "iad1", action: "ban",
  source: index === 0 ? "suricata" : "fastnetmon",
  event_timestamp: new Date(Date.UTC(2026, 9, 22, 12) - index * 1000).toISOString(),
  ingested_at: new Date(Date.UTC(2026, 9, 22, 12) - index * 1000).toISOString(),
  victim_ip: `203.0.113.${index + 1}`, vector: index === 0 ? "syn_flood" : "udp_flood",
  protocol: 17, bps: 1000, pps: 10, top_dst_ports_json: "[]", confidence: 0.9,
}))
