// @vitest-environment node

import { readFileSync } from "node:fs"
import { describe, expect, it } from "vitest"
import type { ConfigCustomer } from "@/lib/api"
import { containsNetwork, overlap, parseNetwork, type Network } from "@/lib/destination"
import { ownerOf, ownershipOf } from "@/lib/ownership"
import { effectsOf, protectionOf } from "@/lib/safelist"
import { at, customer, entry, rule, service } from "./support/inventory"

function net(text: string): Network {
  const network = parseNetwork(text)

  if (!network) throw new Error(`${text} is no network`)

  return network
}

const owner = (customers: ConfigCustomer[], text: string) => ownerOf(ownershipOf(customers), net(text))

describe("networks", () => {
  it("reads an address as a network of one, and refuses what is none", () => {
    expect(parseNetwork("203.0.113.10")).toMatchObject({ ipv6: false, length: 32 })
    expect(parseNetwork(" 2001:db8::/48 ")).toMatchObject({ ipv6: true, length: 48 })

    for (const text of ["", "203.0.113", "203.0.113.0/33", "acme", "203.0.113.10/", "2001:db8::/129"]) expect(parseNetwork(text)).toBeNull()
  })

  it("compares across lengths, and never IPv4 with IPv6", () => {
    expect(containsNetwork(net("10.0.0.0/8"), net("10.255.255.255"))).toBe(true)
    expect(containsNetwork(net("10.0.0.0/8"), net("11.0.0.0"))).toBe(false)
    expect(containsNetwork(net("10.1.0.0/16"), net("10.0.0.0/8"))).toBe(false)
    expect(overlap(net("10.1.0.0/16"), net("10.0.0.0/8"))).toBe(true)
    expect(overlap(net("0.0.0.0/0"), net("::/0"))).toBe(false)
  })
})

describe("whose an address is", () => {
  const acme = customer("acme", ["203.0.113.0/24", "2001:db8:10::/48"], [service("web", ["203.0.113.20", "198.51.100.200"])])
  const borealis = customer("borealis", ["198.51.100.0/24"])

  it("takes the service before the prefix, also when the address is in the prefix of another customer", () => {
    expect(owner([borealis, acme], "203.0.113.20")).toMatchObject({ kind: "one", customer: acme, service: { service_id: "web" }, prefix: "203.0.113.0/24", others: [] })
    expect(owner([borealis, acme], "198.51.100.200")).toMatchObject({ kind: "one", customer: acme, service: { service_id: "web" }, prefix: null, others: [borealis] })
    expect(owner([borealis, acme], "203.0.113.21")).toMatchObject({ kind: "one", customer: acme, service: null })
    expect(owner([borealis, acme], "2001:db8:10::5")).toMatchObject({ kind: "one", customer: acme })
    expect(owner([borealis, acme], "192.0.2.1")).toEqual({ kind: "none" })
  })

  it("takes the longest prefix, not the first customer in the file", () => {
    const wide = customer("wide", ["203.0.0.0/16"])
    for (const customers of [[wide, acme], [acme, wide]]) {
      expect(owner(customers, "203.0.113.21")).toMatchObject({ kind: "one", customer: acme, prefix: "203.0.113.0/24", others: [wide] })
    }
  })

  it("takes two entries with one ID for one customer, which the first one describes", () => {
    const more = customer("acme", ["203.0.113.0/25"], [service("mail", ["203.0.113.30"])])
    expect(owner([acme, more], "203.0.113.0/24")).toMatchObject({ kind: "one", customer: acme })
    expect(owner([acme, more], "203.0.113.30")).toMatchObject({ kind: "one", customer: acme, service: null, others: [] })
  })

  it("counts an address of a network for each customer that lists it", () => {
    const early = customer("early", [], [service("vpn", ["203.0.113.20"])])
    expect(owner([early, acme], "203.0.113.20")).toMatchObject({ customer: acme })
    expect(owner([early, acme], "203.0.113.0/24")).toEqual({ kind: "parts", customers: [acme, early] })
  })

  it("gives a network to a customer only when no one else has a part of it", () => {
    expect(owner([acme, borealis], "203.0.113.0/25")).toMatchObject({ kind: "one", customer: acme })
    // An address of acme is inside.
    expect(owner([acme, borealis], "198.51.100.0/24")).toEqual({ kind: "parts", customers: [borealis, acme] })
    expect(owner([acme, borealis], "198.51.100.0/25")).toMatchObject({ kind: "one", customer: borealis })
    expect(owner([acme, borealis], "203.0.0.0/16")).toEqual({ kind: "parts", customers: [acme] })
    expect(owner([acme, borealis], "192.0.2.0/24")).toEqual({ kind: "none" })
  })
})

describe("shared table of ownership cases", () => {
  interface SharedCase {
    name: string
    customers: ConfigCustomer[]
    query: string
    kind: string
    customer_id?: string | null
    service_id?: string | null
    owner_ids?: string[]
  }

  const cases = JSON.parse(readFileSync(new URL("../../tests/fixtures/ownership_cases.json", import.meta.url), "utf8")) as SharedCase[]

  for (const test of cases) {
    it(test.name, () => {
      const result = ownerOf(ownershipOf(test.customers), net(test.query))
      expect(result.kind).toBe(test.kind)
      if (result.kind === "one") {
        expect(result.customer.customer_id).toBe(test.customer_id)
        expect(result.service?.service_id ?? null).toBe(test.service_id ?? null)
      } else if (result.kind === "parts") {
        expect(result.customers.map(({ customer_id }) => customer_id).sort()).toEqual([...(test.owner_ids ?? [])].sort())
      }
    })
  }
})

describe("protected addresses", () => {
  const entries = [entry("10.0.0.0/8"), entry("192.0.2.1/32")]

  it("tells all of a network, a part of it and none of it apart", () => {
    expect(protectionOf(entries, net("10.1.2.3"))).toEqual({ kind: "all", entries: [entries[0]], isTogether: false })
    expect(protectionOf(entries, net("192.0.2.0/24"))).toEqual({ kind: "part", entries: [entries[1]], isTogether: false })
    expect(protectionOf(entries, net("203.0.113.1"))).toEqual({ kind: "none", entries: [], isTogether: false })
  })

  it("adds entries up, and finds the gap between them", () => {
    const [a, b, c] = [entry("192.0.2.128/25"), entry("192.0.2.0/26"), entry("192.0.2.64/26")]
    expect(protectionOf([a, b, c], net("192.0.2.0/24"))).toEqual({ kind: "all", entries: [a, b, c], isTogether: true })
    expect(protectionOf([a, b], net("192.0.2.0/24"))).toMatchObject({ kind: "part", isTogether: false })
    expect(protectionOf([a, c], net("192.0.2.0/24"))).toMatchObject({ kind: "part" })
    expect(protectionOf([entry("::/1"), entry("8000::/1")], net("::/0"))).toMatchObject({ kind: "all", isTogether: true })
  })

  it("withdraws blackholes and rules for networks here, and nothing else", () => {
    const host = rule("host", "203.0.113.10")
    const blackhole = rule("blackhole", "203.0.113.11", { action_type: "blackhole" })
    const inner = rule("inner", "203.0.113.128", { dst_prefix: "203.0.113.128/25" })
    const outer = rule("outer", "203.0.0.0", { dst_prefix: "203.0.0.0/16", status: "escalated" })
    const away = rule("away", "203.0.113.12", { action_type: "blackhole", pop: "fra1" })
    const anywhere = rule("anywhere", "any", { dst_prefix: "", src_prefix: "198.51.100.0/24" })
    const over = rule("over", "203.0.113.13", { action_type: "blackhole", expires_at: at(-5) })
    const gone = rule("gone", "203.0.113.14", { action_type: "blackhole", status: "withdrawn" })
    const other = rule("other", "198.51.100.1", { action_type: "blackhole" })
    expect(effectsOf(net("203.0.113.0/24"), [host, blackhole, inner, outer, away, anywhere, over, gone, other], "iad1", Date.now())).toEqual({
      ended: [blackhole, inner, outer], staying: [host, anywhere], elsewhere: [away],
    })
  })
})
