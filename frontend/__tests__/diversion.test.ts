import { describe, expect, it } from "vitest"
import type { ScrubberDiversion } from "@/lib/api"
import { byNeed, diversionWords, scrubberWords } from "@/lib/diversion"
import { at } from "./support/inventory"

const now = Date.now()

const row = (own: Partial<ScrubberDiversion> = {}): ScrubberDiversion => ({
  id: "d-1", pop: "iad1", profile: { id: "east", revision: "v1" }, rule: { nlri: { dst_prefix: "203.0.113.20/32", protocol: 6, dst_ports: [443] }, target: "192.0.2.99", owner: "o", revision: 1 },
  expires_at: at(600), status: "active", dry_run: false, withdrawal_reason: null, last_error: null, ...own,
})

const pair = { return_rule: { nlri: { dst_prefix: "", src_prefix: "203.0.113.20/32", protocol: 6, dst_ports: [], src_ports: [443] }, target: "192.0.2.99", owner: "o", revision: 1, export_community: "64496:100" } }

describe("the state of a diversion in words", () => {
  it.each<[string, Partial<ScrubberDiversion>, string, string, RegExp]>([
    ["runs", {}, "Active", "ok", /^The speaker has the rule\.$/],
    ["runs with a problem", { last_error: "renewal failed" }, "Active", "warn", /The speaker has the rule/],
    ["is past its time", { expires_at: at(-5) }, "Active", "warn", /can still be diverted/],
    ["starts", { status: "pending" }, "Starting", "warn", /may or may not be diverted yet/],
    ["ends", { status: "withdrawing" }, "Ending", "warn", /can still be diverted/],
    ["ends in both directions", { status: "withdrawing", ...pair }, "Ending", "warn", /in one direction or in both/],
    ["can't be ended", { status: "withdrawing", last_error: "timeout" }, "Ending, not confirmed", "bad", /could not be confirmed, and the controller keeps trying/],
    ["is over", { status: "withdrawn" }, "Ended", "muted", /no longer has the rule/],
    ["was only a simulation", { status: "simulated", dry_run: true }, "Simulation", "muted", /no traffic is diverted/],
  ])("one that %s", (_name, own, label, tone, sentence) => {
    const words = diversionWords(row(own), { now })
    expect(words).toMatchObject({ label, tone })
    expect(words.sentence).toMatch(sentence)
  })

  it("never calls a state that it does not know fine", () => {
    // SAFETY: a newer controller can send a state that this version does not know.
    const words = diversionWords(row({ status: "partially_returned" as ScrubberDiversion["status"] }), { now })
    expect(words).toMatchObject({ label: "Unknown state: partially_returned", tone: "warn" })
    expect(words.sentence).toContain("Traffic can be diverted")
  })

  it("does not give an old answer the color of one about now", () => {
    expect(diversionWords(row(), { now, isOld: true })).toMatchObject({ label: "Active when last read", tone: "muted" })
  })

  it("puts what needs a look first", () => {
    const rows = [row({ id: "fine" }), row({ id: "starts", status: "pending" }), row({ id: "stuck", status: "withdrawing", last_error: "x" })]
    expect(byNeed(rows, now).map(({ id }) => id)).toEqual(["stuck", "starts", "fine"])
  })
})

describe("the state of a scrubber in words", () => {
  it.each([
    [{ readiness: "ready", ready: true, armed: true }, "Ready", "ok"],
    [{ readiness: "ready", ready: true, armed: false }, "Ready, not armed", "warn"],
    [{ readiness: "not_ready", ready: false, armed: false }, "Not ready", "bad"],
    [{ readiness: "unknown", ready: false, armed: true }, "Not known if ready", "warn"],
    // Its last good answer is too old.
    [{ readiness: "ready", ready: false, armed: true }, "Not known if ready", "warn"],
  ] as const)("%j", (state, label, tone) => {
    expect(scrubberWords({ ...state, observed_at: null, latch_reason: null })).toMatchObject({ label, tone })
  })

  it("does not know the state of one that was not read", () => {
    expect(scrubberWords(undefined)).toMatchObject({ label: "State not known", tone: "warn" })
  })
})
