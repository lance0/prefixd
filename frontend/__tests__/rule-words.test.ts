import { describe, expect, it } from "vitest"
import type { Mitigation } from "@/lib/api"
import { durationWords, ruleWords, timeLeftWords } from "@/lib/rule-words"

const base: Parameters<typeof ruleWords>[0] = { action_type: "police", rate_bps: 50_000_000, dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53] }
const plain = (value: string) => value.replaceAll("\u00a0", " ")

const RULES: [string, Partial<Mitigation>][] = [
  ["Limit UDP port 53 to 50 Mbps", {}],
  ["Limit TCP ports 80, 443 to 20 Mbps", { protocol: 6, dst_ports: [80, 443], rate_bps: 20_000_000 }],
  ["Limit UDP ports 1, 2, 3 to 50 Mbps", { dst_ports: [1, 2, 3] }],
  ["Limit UDP on 12 ports to 50 Mbps", { dst_ports: Array.from({ length: 12 }, (_, port) => port + 1) }],
  ["Limit UDP source port 123 to 50 Mbps", { dst_ports: [], src_ports: [123] }],
  ["Limit UDP from 4 source ports to 50 Mbps", { dst_ports: [], src_ports: [19, 53, 123, 389] }],
  ["Limit all UDP to 50 Mbps", { dst_ports: [] }],
  ["Limit UDP port 53, rate not reported", { rate_bps: null }],
  ["Drop UDP port 53", { action_type: "discard", rate_bps: null }],
  ["Drop all UDP", { action_type: "discard", dst_ports: [] }],
  ["Drop all traffic", { action_type: "discard", dst_ports: [], protocol: null }],
  ["Drop traffic to port 53", { action_type: "discard", protocol: null }],
  ["Drop traffic from source port 53", { action_type: "discard", protocol: null, dst_ports: [], src_ports: [53] }],
  ["Drop ICMP", { action_type: "discard", dst_ports: [], protocol: 1 }],
  ["Drop IP protocol 89", { action_type: "discard", dst_ports: [], protocol: 89 }],
  ["Drop everything", { action_type: "blackhole", dst_ports: [], protocol: null }],
  ["Mark UDP port 53 as DSCP 8", { action_type: "mark", dscp: 8 }],
  ["Mark UDP port 53 as DSCP 0", { action_type: "mark", dscp: 0 }],
  ["Mark UDP port 53, DSCP not reported", { action_type: "mark", dscp: null }],
]

const blue = { name: "blue", identity: { family: "ipv4", rd: "64500:1" }, route_targets: [] } as const satisfies Mitigation["vpn_scope"]
const discard: Partial<Mitigation> = { action_type: "discard", dst_ports: [], protocol: null }
const anywhere: Partial<Mitigation> = { ...discard, dst_prefix: "" }

/** Where a rule applies must be in the sentence: two such rules have the same address, "any". */
const PLACES: [string, Partial<Mitigation>][] = [
  ["Limit UDP port 53 from 198.51.100.0/24 to 50 Mbps", { src_prefix: "198.51.100.0/24" }],
  ["Limit UDP port 53 in VPN blue to 50 Mbps", { vpn_scope: blue }],
  ["Drop traffic from 198.51.100.0/24 to any destination in VPN blue", { ...anywhere, src_prefix: "198.51.100.0/24", vpn_scope: blue }],
  ["Drop traffic from 2001:db8:1::/64 to any destination in VPN blue", { ...anywhere, src_prefix: "2001:db8:1::/64", vpn_scope: blue }],
  ["Drop traffic from 198.51.100.0/24 to any destination", { ...anywhere, src_prefix: "198.51.100.0/24" }],
  ["Drop non-first UDP fragments", { ...discard, protocol: 17, fragment: "non_first" }],
  ["Drop non-first fragments", { ...discard, fragment: "non_first" }],
  ["Drop UDP port 53, more conditions", { ...discard, protocol: 17, dst_ports: [53], fragment: "non_first" }],
]

const FURTHER: [string, Partial<Mitigation>][] = [
  ["packet length", { packet_length: { min: 0, max: 100 } }],
  ["set TCP flags", { tcp_flags: { set: ["syn"] } }],
  ["clear TCP flags", { tcp_flags: { not_set: ["ack"] } }],
  ["source ports beside destination ports", { src_ports: [123] }],
]

describe("rule words", () => {
  it.each(RULES)("%s", (text, overrides) => {
    expect(plain(ruleWords({ ...base, ...overrides }))).toBe(text)
  })

  it.each(PLACES)("names the place or the part: %s", (text, overrides) => {
    expect(plain(ruleWords({ ...base, ...overrides }))).toBe(text)
  })

  it.each(FURTHER)("says that a rule with %s has more conditions", (_name, overrides) => {
    expect(plain(ruleWords({ ...base, ...overrides }))).toBe("Limit UDP port 53 to 50 Mbps, more conditions")
  })

  it("adds nothing for matches that are present but empty", () => {
    expect(plain(ruleWords({ ...base, src_ports: [], src_prefix: null, fragment: null, packet_length: null, tcp_flags: { set: [], not_set: [] }, vpn_scope: null }))).toBe("Limit UDP port 53 to 50 Mbps")
  })

  it("keeps the rate and its unit on one line", () => {
    expect(ruleWords(base)).toContain("50\u00a0Mbps")
  })
})

describe("time words", () => {
  const now = Date.parse("2026-12-01T12:00:00Z")
  const left = (seconds: number) => plain(timeLeftWords(new Date(now + seconds * 1000).toISOString(), now))

  it.each([
    [-1, "Time is up"], [0, "Time is up"], [1, "0:01"], [59, "0:59"], [61, "1:01"], [299, "4:59"],
    [300, "5 min"], [359, "5 min"], [5399, "89 min"], [5400, "1 h"], [61_200, "17 h"],
  ])("%i seconds left reads %s", (seconds, text) => {
    expect(left(seconds)).toBe(text)
  })

  it("does not guess an unreadable end", () => {
    expect(timeLeftWords("", now)).toBe("Unknown")
  })

  it.each([[-5_000, "0 seconds"], [1_000, "1 second"], [59_999, "59 seconds"], [60_000, "1 minute"], [7_200_000, "2 hours"], [172_800_000, "2 days"]])("%i ms is %s", (ms, text) => {
    expect(durationWords(ms)).toBe(text)
  })
})
