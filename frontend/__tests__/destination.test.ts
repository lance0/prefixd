import { describe, expect, it } from "vitest"
import { canonicalAddress, mitigationTargetHref, parseDestination } from "@/lib/destination"

describe("manual destination parsing", () => {
  it.each([
    ["203.0.113.10", "203.0.113.10/32"],
    ["203.0.112.0/22", "203.0.112.0/22"],
    ["2001:DB8:1234:0000::/48", "2001:db8:1234::/48"],
    ["2001:db8::1", "2001:db8::1/128"],
    ["::ffff:192.0.2.0/120", "::ffff:c000:200/120"],
    ["::/0", "::/0"],
    ["0.0.0.0/0", "0.0.0.0/0"],
  ])("preserves the exact scope of %s", (input, prefix) => {
    expect(parseDestination(input)).toMatchObject({ prefix, networkAligned: true })
  })

  it.each([
    ["203.0.113.10/22", "203.0.112.0/22"],
    ["2001:db8:1234::1/48", "2001:db8:1234::/48"],
    ["192.0.2.1/0", "0.0.0.0/0"],
  ])("identifies host bits in %s without silently widening it", (input, prefix) => {
    expect(parseDestination(input)).toMatchObject({ prefix, networkAligned: false })
  })

  it.each(["", "203.0.113.1/33", "2001:db8::/129", "1:2:3/64", "1::2::3/64", "1.2.3.999/24", "192.0.2.01", "192.0.2.0/", "192.0.2.0/-1", "192.0.2.0/24/0", "fe80::1%eth0/128"])("refuses invalid destination %s", input => {
    expect(parseDestination(input)).toBeNull()
  })

  // The same cases as in src/domain/destination.rs, and text that is no address.
  it.each([
    ["2001:0db8:0113::0010", "2001:db8:113::10"], ["2001:0DB8:0113:0000:0000:0000:0000:0010", "2001:db8:113::10"], ["2001:DB8:113::10/128", "2001:db8:113::10"],
    ["::ffff:203.0.113.10", "203.0.113.10"], ["::FFFF:CB00:710A", "203.0.113.10"], ["203.0.113.10/32", "203.0.113.10"], ["203.0.113.10", "203.0.113.10"],
    ["2001:0DB8:0001::/48", "2001:db8:1::/48"], ["203.0.112.0/22", "203.0.112.0/22"], ["203.0.113.1/24", "203.0.113.1/24"], ["198.51.100.0/24 → any", "198.51.100.0/24 → any"],
  ])("has one spelling for %s", (input, expected) => {
    expect(canonicalAddress(input)).toBe(expected)
  })

  it("links only single destinations to address history", () => {
    expect(mitigationTargetHref({ victim_ip: "203.0.112.0/22" })).toBeNull()
    expect(mitigationTargetHref({ victim_ip: "any" })).toBeNull()
    expect(mitigationTargetHref({ victim_ip: "203.0.113.10" })).toBe("/ip-history?ip=203.0.113.10")
  })
})
