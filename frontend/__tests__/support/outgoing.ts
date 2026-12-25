import type { AttackSender, OutgoingReportResponse, SentAttack } from "@/lib/api"

export const sentAttack = (first_at: string, own: Partial<SentAttack> = {}): SentAttack => ({
  first_at, last_at: first_at, kinds: ["udp_flood"], max_bps: 100_000_000, max_pps: 200_000, reports: 1, sources: ["edge-detector"], pops: ["iad1"], ...own,
})

/** Counted from its attacks, the newest first, as the controller does. */
export function sender(address: string, attacks: SentAttack[], own: Partial<AttackSender> = {}): AttackSender {
  return {
    address, customer_id: "cust_example", customer_name: "Example Customer", attack_count: attacks.length,
    day_count: new Set(attacks.map(({ first_at }) => first_at.slice(0, 10))).size,
    max_bps: Math.max(...attacks.map(({ max_bps }) => max_bps)), max_pps: Math.max(...attacks.map(({ max_pps }) => max_pps)),
    first_at: attacks.at(-1)!.first_at, last_at: attacks[0].last_at, attacks, ...own,
  }
}

export const PERIOD = { start: "2026-11-25T08:00:00Z", end: "2026-12-25T08:00:00Z" }

export const FIVE = [
  sentAttack("2026-12-24T21:14:03.120482Z", { last_at: "2026-12-24T21:46:10.004211Z", reports: 2 }), sentAttack("2026-12-24T09:02:00Z", { max_bps: 80_000_000, max_pps: 160_000 }),
  sentAttack("2026-12-20T10:00:00Z"), sentAttack("2026-12-20T03:00:00Z"), sentAttack("2026-12-02T10:00:00Z"),
]

export const outgoing = (senders: AttackSender[], own: Partial<OutgoingReportResponse> = {}): OutgoingReportResponse => ({ ...PERIOD, complete: true, senders, ...own })
