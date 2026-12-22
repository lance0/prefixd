import { describe, expect, it } from "vitest"
import { findDiversion } from "@/components/dashboard/diverted-indicator"
import { diversion } from "./support/diverted-indicator"

describe("findDiversion", () => {
  const vpn = { family: "ipv4" as const, rd: "64500:40" }

  it.each([
    ["a bare address", "203.0.113.20", [diversion()], "operation-1"],
    ["a host CIDR", "203.0.113.20/32", [diversion()], "operation-1"],
    ["another host", "203.0.113.21", [diversion()], undefined],
    ["a covering prefix", "203.0.113.0/24", [diversion()], undefined],
    ["an equivalent IPv6 spelling", "2001:DB8:0::20", [diversion({}, "2001:db8::20/128")], "operation-1"],
    ["a withdrawn diversion", "203.0.113.20", [diversion({ status: "withdrawn" })], undefined],
    ["a simulation", "203.0.113.20", [diversion({ status: "simulated", dry_run: true })], undefined],
    ["a pending diversion", "203.0.113.20", [diversion({ status: "pending" })], "operation-1"],
    ["a withdrawing diversion", "203.0.113.20", [diversion({ status: "withdrawing" })], "operation-1"],
  ])("matches %s", (_case, host, rows, id) => {
    expect(findDiversion(rows, host, null)?.id).toBe(id)
  })

  it("matches only the owning POP when a POP is given", () => {
    expect(findDiversion([diversion()], "203.0.113.20", null, "iad1")?.id).toBe("operation-1")
    expect(findDiversion([diversion()], "203.0.113.20", null, "fra1")).toBeUndefined()
    expect(findDiversion([diversion()], "203.0.113.20")?.id).toBe("operation-1")
  })

  it("keeps global and VPN routing apart unless any scope is asked for", () => {
    const scoped = diversion()

    scoped.rule.nlri.scope = vpn
    expect(findDiversion([scoped], "203.0.113.20", null)).toBeUndefined()
    expect(findDiversion([scoped], "203.0.113.20", vpn)?.id).toBe("operation-1")
    expect(findDiversion([scoped], "203.0.113.20", { ...vpn, rd: "64500:41" })).toBeUndefined()
    expect(findDiversion([scoped], "203.0.113.20")?.id).toBe("operation-1")
    expect(findDiversion([diversion()], "203.0.113.20", vpn)).toBeUndefined()
  })
})
