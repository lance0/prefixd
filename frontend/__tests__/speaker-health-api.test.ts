// @vitest-environment node

import { afterEach, describe, expect, it, vi } from "vitest"

afterEach(() => vi.unstubAllGlobals())

describe("health peer summary", () => {
  it.each([
    ["unsupported", {}, false], ["error", { router: "established" }, false],
    ["connected", {}, false], ["connected", { router: "established" }, true],
    ["connected", { router: "idle" }, false],
  ])("derives %s with %j peers safely", async (status, peers, expected) => {
    vi.resetModules()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      gobgp: { status }, bgp_sessions: peers,
    }))))
    const { getHealthDetail } = await import("@/lib/api")
    const result = await getHealthDetail()
    expect(result.bgp_session_up).toBe(expected)
    expect(result.speaker).toBeUndefined()
  })

  it.each([
    ["observed all enabled", { status: "observed", configured: 2, disabled: 1, established: 1, down: [] }, true],
    ["observed down peer", { status: "observed", configured: 2, disabled: 0, established: 1, down: [{ peer: "192.0.2.2", state: "active" }] }, false],
    ["all disabled", { status: "observed", configured: 1, disabled: 1, established: 0, down: [] }, false],
    ["unknown", { status: "unknown" }, false],
    ["no peers", { status: "no_peers", configured: 0, disabled: 0, established: 0, down: [] }, false],
  ])("uses router_sessions for %s", async (_label, routerSessions, expected) => {
    vi.resetModules()
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({
      gobgp: { status: "connected" }, bgp_sessions: { router: "active" }, router_sessions: routerSessions,
    }))))
    const { getHealthDetail } = await import("@/lib/api")
    const result = await getHealthDetail()
    expect(result.bgp_session_up).toBe(expected)
  })
})
