import { describe, expect, it } from "vitest"
import type { ConfigPlaybook } from "@/lib/api"
import { answeredBy, secondsWords, thenWords, whenWords } from "@/lib/playbook-words"

const plain = (text: string) => text.replaceAll("\u00a0", " ")
const names = new Map([["acme", "Acme Ltd"], ["acme dns", "Name servers"]])
const step = { action: "police", rate_bps: 50_000_000, ttl_seconds: 900 } as const

describe("a playbook in one line", () => {
  it.each<[ConfigPlaybook["match"], string]>([
    [{ vector: "udp_flood" }, "UDP flood"],
    [{ vector: "udp_flood", scope: "host", min_bps: 5e9 }, "UDP flood of 5 Gbps or more"],
    [{ vector: "syn_flood", min_bps: 0, min_pps: 500_000 }, "SYN flood of 0 bps and 500K pps or more"],
    [{ vector: "udp_flood", scope: "prefix", source: "fastnetmon" }, "UDP flood on a network, reported by fastnetmon"],
    [{ vector: "udp_flood", customer_id: "acme", service_id: "dns", require_top_ports: true }, "UDP flood, for Acme Ltd, Name servers, with known ports"],
    [{ vector: "udp_flood", customer_id: "gone" }, "UDP flood, for gone"],
  ])("says when it answers: %j", (match, words) => {
    expect(plain(whenWords(match, names))).toBe(words)
  })

  it.each<[Pick<ConfigPlaybook, "steps" | "mode">, string]>([
    [{ steps: [step] }, "Limit to 50 Mbps for 15 min"],
    [{ steps: [step], mode: "observe" }, "Would limit to 50 Mbps for 15 min"],
    // prefixd runs only the first step.
    [{ steps: [{ action: "discard", ttl_seconds: 5400 }, step] }, "Drop for 1 h 30 min"],
    [{ steps: [{ action: "blackhole", ttl_seconds: 45 }] }, "Blackhole the address for 45 s"],
    [{ steps: [{ ttl_seconds: 60, rules: [{ match: {}, action: "discard" }, { match: { fragment: "non_first" }, action: "discard" }, { match: {}, action: "police", rate_bps: 5e6 }] }] }, "Drop, limit to 5 Mbps for 1 min"],
    [{ steps: [] }, "Nothing"],
  ])("says what it does: %j", (playbook, words) => {
    expect(plain(thenWords(playbook))).toBe(words)
  })

  it("names a time exactly", () => {
    expect([0, 59, 3600, 90_061, Number.NaN].map((seconds) => plain(secondsWords(seconds)))).toEqual(["0 s", "59 s", "1 h", "1 d 1 h 1 min 1 s", "an unknown time"])
  })
})

it("does not count a report twice that failed and was tried again", () => {
  expect(answeredBy({ events: 10, real_outcomes: { mitigated: 4, extended: 2 } })).toEqual({ count: 6, isExact: true })
  expect(answeredBy({ events: 5, real_outcomes: { mitigated: 4, failed: 2 } })).toEqual({ count: 5, isExact: false })
  expect(answeredBy({ events: 5, real_outcomes: { failed: 2 } })).toEqual({ count: 2, isExact: true })
})
