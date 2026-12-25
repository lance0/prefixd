import { describe, expect, it } from "vitest"
import { customerText, SENT_CSV, sentCsvRows } from "@/lib/outgoing"
import { FIVE, PERIOD, sender, sentAttack } from "./support/outgoing"

const TEXT = `Subject: Unusual traffic from your internet connection

Hello,

we noticed unusual traffic from your connection. Between November 25 and December 25, 2026, the address 203.0.113.10 sent what looks like attack traffic to other networks 5 times, on 3 different days. The last time was on December 24 at 21:14 UTC.

This usually does not mean that you did anything wrong. Often a device was infected and nobody noticed, for example a camera, a router, a TV box or a computer.

What usually helps:

1. Unplug devices that you don't know or no longer use.
2. Install the updates for your router, cameras and computers.
3. Change passwords that are still the original ones, starting with the router.
4. Run a virus scan on your computers.

We only see the address, not which device or person used it. If several people share your connection, please ask them too. If you were sending a lot of data on purpose, for example a large backup, just let us know.

For a technician: UDP flood, up to 100 Mbit/s and 200,000 packets per second.

If you need help, reply to this message.

Kind regards
`

const one = sentAttack("2026-12-24T21:14:03Z")

describe("the text for the customer", () => {
  it("says how often, on how many days and when last", () => {
    expect(customerText(sender("203.0.113.10", FIVE), PERIOD)).toBe(TEXT)
  })

  it("says once for one attack", () => {
    expect(customerText(sender("203.0.113.10", [one]), PERIOD)).toBe(TEXT.replace("5 times, on 3 different days. The last time was on December 24 at 21:14 UTC.", "once, on December 24 at 21:14 UTC."))
  })

  it("does not call one day different days", () => {
    expect(customerText(sender("203.0.113.10", FIVE.slice(0, 2)), PERIOD)).toContain("networks 2 times, on one day. The last time was on December 24 at 21:14 UTC.")
  })

  it.each([["unknown"], ["=HYPERLINK(1)"]])("leaves out the kind %s", (kind) => {
    expect(customerText(sender("203.0.113.10", [{ ...one, kinds: [kind] }]), PERIOD)).toContain("\nFor a technician: up to 100 Mbit/s and 200,000 packets per second.\n")
  })

  it("explains an open service, and names every kind once", () => {
    const kinds = [{ ...one, kinds: ["udp_amplification", "unknown"] }, { ...one, kinds: ["syn_flood", "udp_amplification"] }]
    expect(customerText(sender("203.0.113.10", kinds), PERIOD)).toContain("For a technician: UDP amplification, SYN flood, up to 100 Mbit/s and 200,000 packets per second. A service on your side, such as DNS or time (NTP), may answer requests from everyone and be misused.\n")
  })

  it.each([
    [{ start: "2026-12-05T23:59:59Z", end: "2027-01-04T00:00:00Z" }, "Between December 5, 2026 and January 4, 2027, the address"],
    [{ start: "2026-09-26T00:00:00Z", end: "2026-12-25T00:00:00Z" }, "Between September 26 and December 25, 2026, the address"],
  ])("names the period %j in UTC", (period, words) => {
    expect(customerText(sender("203.0.113.10", [one]), period)).toContain(words)
  })

  it.each([[640_000, "640 kbit/s"], [1_250_000_000, "1.3 Gbit/s"], [900, "900 bit/s"]])("writes %d as %s", (max_bps, words) => {
    expect(customerText(sender("203.0.113.10", [{ ...one, max_bps }]), PERIOD)).toContain(`up to ${words} and`)
  })
})

describe("the CSV", () => {
  it("has one row for each attack, in UTC", () => {
    const attacks = [{ ...FIVE[0], kinds: ["syn_flood", "udp_flood"] }, FIVE[1]]
    const rows = sentCsvRows(sender("2001:db8::7", attacks), PERIOD)
    expect(rows.map((row) => Object.fromEntries(row.map((cell, index) => [SENT_CSV[index], cell])))).toEqual([
      {
        address: "2001:db8::7", period_start_utc: PERIOD.start, period_end_utc: PERIOD.end, attack_first_report_utc: "2026-12-24T21:14:03.120482Z",
        attack_last_report_utc: "2026-12-24T21:46:10.004211Z", kind: "syn_flood udp_flood", highest_bits_per_second: "100000000", highest_packets_per_second: "200000", reports: "2",
      },
      {
        address: "2001:db8::7", period_start_utc: PERIOD.start, period_end_utc: PERIOD.end, attack_first_report_utc: "2026-12-24T09:02:00Z",
        attack_last_report_utc: "2026-12-24T09:02:00Z", kind: "udp_flood", highest_bits_per_second: "80000000", highest_packets_per_second: "160000", reports: "1",
      },
    ])
  })
})
