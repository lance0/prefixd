import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { RequireAuth } from "@/components/require-auth"
import type { ConfigPlaybook, EventPreview } from "@/lib/api"
import { confirmSaveReview, deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { windowWidth } from "./support/list-page"
import { editPlaybook, openPlaybook } from "./support/playbook-editor"

const controller = useFakeController()

const PLAYBOOKS = "/v1/config/playbooks"
const PREVIEW = "/v1/events/preview"
const STALE = "Something changed since this test. Test again."
const DROPPED = "Something changed while this test ran, so its answer was dropped. Test again."

// Nulls as the controller sends them, which Save sends back.
const playbook = (name: string): ConfigPlaybook => ({
  name,
  mode: "enforce",
  match: { vector: "udp_flood" },
  correlation: null,
  steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: 120, require_confidence_at_least: null }],
})

interface Loaded {
  revision: string
  loaded_at: string
  playbooks: ConfigPlaybook[]
}

let running: Loaded

function report(kind: "draft" | "loaded", winner = "edge"): EventPreview {
  return {
    notice: "Policy and current checks only. Ingest checks again.",
    pop: "pop1",
    mode: "dry-run",
    read_at: "2026-12-21T08:00:00Z",
    playbooks_version: "hash",
    inventory: { status: "owned", customer_id: "acme", service_id: null },
    policy: {
      kind,
      status: "selected",
      attempts: [{
        vector: "udp_flood", fallback_reason: null, selected: 2,
        entries: [
          { playbook: "big", result: "failed", failure: "missing_bps", shadowed_by: null },
          { playbook: winner, result: "selected", failure: null, shadowed_by: null },
          { playbook: "catch-all", result: "shadowed", failure: null, shadowed_by: 2 },
        ],
      }],
      rules: [{
        match_criteria: { dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53, 123] },
        action_type: "police", rate_bps: 8_333_332, ttl_seconds: 120, unban_hold_seconds: 0, check: "passed", code: null,
      }],
      omitted_dst_ports: [],
      disallowed_dst_ports: [],
      disallowed_protocol: null,
      correlation_enabled: false,
      corroborating_only: false,
      thresholds: null,
      code: null,
    },
    not_checked: ["quotas", "existing_rules"],
  }
}

const tests = () => controller.calls("POST", PREVIEW).map((request) => JSON.parse(request.body ?? ""))

beforeEach(() => {
  running = { revision: "rev-a", loaded_at: "2026-12-21T08:00:00Z", playbooks: [playbook("edge"), playbook("rest")] }
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: running.loaded_at }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", PLAYBOOKS, () => json(running))
  controller.route("PUT", PLAYBOOKS, (request) => {
    running = { ...running, revision: "rev-b", playbooks: JSON.parse(request.body ?? "").playbooks }

    return json(running)
  })
  controller.route("POST", "/v1/config/reload", () => {
    running = { ...running, loaded_at: "2026-12-21T09:00:00Z" }

    return json({ reloaded: ["playbooks"], restart_required: [], timestamp: running.loaded_at })
  })
  controller.route("POST", PREVIEW, (request) => json(report(JSON.parse(request.body ?? "").policy.kind)))
  vi.spyOn(window, "confirm").mockReturnValue(true)
})

const button = (name: string | RegExp) => screen.getByRole("button", { name })
const status = () => within(screen.getByRole("form", { name: "Sample report", hidden: true }).closest<HTMLElement>("[data-panel]")!).getByRole("status", { hidden: true })
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const openTest = () => fireEvent.click(button("Test a report"))
const press = () => fireEvent.click(button("Test"))

const open = async () => {
  windowWidth(1440)
  const app = renderApp(<RequireAuth><ConfigPage /></RequireAuth>, { url: "/config?tab=playbooks" })
  fireEvent.click(await screen.findByRole("button", { name: "Test a report" }))
  await screen.findByRole("form", { name: "Sample report" })
  type("Detector", "fastnetmon")
  type("Address or network", "203.0.113.10")

  return app
}

const editName = (value: string) => {
  if (!screen.queryByLabelText("Name")) {
    editPlaybook("edge")
    fireEvent.click(button("Test this draft"))
  }

  type("Name", value)
}

describe("testing a sample attack", () => {
  it("sends only measured values and shows the winner, its rules, then the others", async () => {
    await open()
    type("Bits/s (bps)", "0")
    type("Confidence (0–1)", "0.5")
    type("Destination ports", "53, 123")
    press()
    expect(await screen.findByText("Tested your draft")).toBeVisible()
    expect(tests()[0].event).toEqual({
      source: "fastnetmon", victim_ip: "203.0.113.10", vector: "udp_flood", bps: 0, confidence: 0.5, top_dst_ports: [53, 123],
    })
    expect(status()).toHaveTextContent("edge wins with 1 rule.")
    const rule = within(screen.getByRole("list", { name: "Rules" })).getByRole("listitem")
    expect(rule).toHaveTextContent("Limit to 8.3 Mbps for 2 min203.0.113.10/32 UDP dst 53, 123")
    expect(rule).toHaveTextContent("8,333,332 bps")
    const reasons = screen.getByRole("region", { name: "Playbooks tried for UDP flood" })
    expect(reasons).toHaveTextContent("needs a bit rate, and the sample has none")
    expect(reasons).toHaveTextContent("Would match, but #2 comes first")
    expect(rule.compareDocumentPosition(reasons)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
    expect(screen.getByText("Not checked: quotas, existing rules.")).toBeVisible()
    expect(screen.getByText("A made-up one, to see what would answer it. Nothing is saved or sent.")).toBeVisible()
  })

  it.each([
    ["Address or network", ""],
    ["Bits/s (bps)", "5 Mbps"],
    ["Source ports", "53; 123"],
  ])("does not send %s as %o", async (label, value) => {
    await open()
    type(label, value)
    press()
    await settle()
    expect(tests()).toEqual([])
  })

  it.each(["not_run", "something_new"])("never shows a rule check of %s as passed", async (check) => {
    controller.route("POST", PREVIEW, () => {
      const answer = report("draft")

      return json({ ...answer, policy: { ...answer.policy, rules: [{ ...answer.policy.rules[0], check }] } })
    })
    await open()
    press()
    expect(within(await screen.findByRole("list", { name: "Rules" })).getByText("Not checked")).toBeVisible()
    expect(screen.queryByText(/passed/)).toBeNull()
  })

  it("lists ports the service does not allow apart from those over the limit", async () => {
    controller.route("POST", PREVIEW, () => {
      const answer = report("draft")

      return json({ ...answer, policy: { ...answer.policy, omitted_dst_ports: [9], disallowed_dst_ports: [80, 123], disallowed_protocol: "udp" } })
    })
    await open()
    press()
    expect(await screen.findByText("Destination ports not allowed for UDP by this service's inventory: 80, 123")).toBeVisible()
    expect(screen.getByText("Destination ports left out, over the limit: 9")).toBeVisible()
  })

  it("shows reported port zero for the selected and observing playbooks", async () => {
    controller.route("POST", PREVIEW, () => {
      const answer = report("draft")

      return json({ ...answer, policy: {
        ...answer.policy,
        port_zero_reported: true,
        observed: [{
          playbook: "edge", status: "selected", code: null,
          thresholds: { min_sources: 1, confidence_threshold: 0.5, confidence_decay_half_life_seconds: null },
          rules: [], omitted_dst_ports: [], port_zero_reported: true,
        }],
      } })
    })
    await open()
    press()
    const [warning, reason] = [/^Port 0 was reported \(fragments or unknown ports\)\./, "Rules with destination ports don't cover later fragments."]
    await screen.findByRole("heading", { name: "Would have answered if enforced" })
    expect(screen.getAllByText(warning)).toHaveLength(2)
    const observed = screen.getByRole("heading", { name: "Would have answered if enforced" }).closest("section")
    expect(within(observed!).getByText(warning)).toBeVisible()
    expect(within(observed!).getByText(reason)).toBeVisible()
    expect(screen.getAllByText(reason)).toHaveLength(2)
  })

  it.each([
    ["no_allowed_ports", "edge wins, but this service's inventory allows none of the sample's destination ports for TCP. prefixd refuses such a ban. It never makes a rule for all ports instead."],
    ["too_many_ports", "edge wins, but its rules are refused: too many ports."],
  ])("explains a refusal with %s", async (code, message) => {
    controller.route("POST", PREVIEW, () => {
      const answer = report("draft")

      return json({ ...answer, policy: { ...answer.policy, status: "refused", code, rules: [], disallowed_dst_ports: [80], disallowed_protocol: "tcp" } })
    })
    await open()
    press()
    await waitFor(() => expect(status()).toHaveTextContent(message))
  })

  it("says when the sample is an outgoing attack", async () => {
    controller.route("POST", PREVIEW, () => {
      const answer = report("draft")

      return json({ ...answer, policy: { ...answer.policy, status: "outgoing_only", rules: [], attempts: [] } })
    })
    await open()
    press()
    await waitFor(() => expect(status()).toHaveTextContent("This sample is an outgoing attack, so no playbook was tried."))
  })

  it("asks for a retry when the controller does not answer", async () => {
    controller.route("POST", PREVIEW, () => { throw new TypeError("network down") })
    await open()
    press()
    expect(await screen.findByText("The controller did not answer. A test changes nothing, so you can try again.")).toBeVisible()
  })
})

describe("an amplification playbook without reflector ports", () => {
  const entry = (playbook: string, result: "failed" | "selected") => ({ playbook, result, failure: result === "failed" ? "vector" : null, shadowed_by: null })

  const answer = (policy: Partial<EventPreview["policy"]>, flood: "failed" | "selected") => json({
    ...report("draft"),
    policy: {
      ...report("draft").policy,
      attempts: [
        { vector: "udp_amplification", fallback_reason: null, selected: 1, entries: [entry("amp", "selected"), entry("flood", "failed")] },
        { vector: "udp_flood", fallback_reason: "no_reflector_ports", selected: flood === "selected" ? 2 : null, entries: [entry("amp", "failed"), entry("flood", flood)] },
      ],
      ...policy,
    },
  })

  it("explains that it matched but no rule follows", async () => {
    controller.route("POST", PREVIEW, () => answer({ status: "no_match", rules: [], code: "no_playbook" }, "failed"))
    await open()
    press()
    await waitFor(() => expect(status()).toHaveTextContent("No rule. amp matches, but the sample has no known reflector ports, and no UDP flood playbook matches."))
  })

  it("names only the fallback as the winner", async () => {
    controller.route("POST", PREVIEW, () => answer({}, "selected"))
    await open()
    press()
    await waitFor(() => expect(status()).toHaveTextContent("flood wins with 1 rule."))
    expect(screen.getByText("Matches, but makes no rule")).toBeVisible()
    expect(screen.getAllByText("Wins")).toHaveLength(1)
  })
})

describe("which playbooks were tested", () => {
  it("tests the loaded playbooks when asked, and says so", async () => {
    await open()
    editName("mine")
    fireEvent.click(screen.getByRole("radio", { name: "Loaded playbooks" }))
    press()
    expect(await screen.findByText("Tested the loaded playbooks")).toBeVisible()
    expect(tests()[0].policy).toEqual({ kind: "loaded" })
  })

  it("refuses an answer about the other playbooks", async () => {
    controller.route("POST", PREVIEW, () => json(report("loaded")))
    await open()
    press()
    expect(await screen.findByText(/did not say it tested the playbooks you chose/)).toBeVisible()
    expect(status()).not.toHaveTextContent("wins")
  })

  it("sends the form draft exactly as Save does", async () => {
    await open()
    editName("mine")
    press()
    await screen.findByText("Tested your draft")
    fireEvent.click(button(/Save all/))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", PLAYBOOKS)).toHaveLength(1))
    const saved = JSON.parse(controller.calls("PUT", PLAYBOOKS)[0].body ?? "").playbooks
    expect(saved[0]).toEqual({ ...playbook("edge"), name: "mine" })
    expect(tests()[0].policy).toEqual({ kind: "draft", playbooks: saved })
  })

  it("sends YAML the form cannot hold exactly as Apply does", async () => {
    await open()
    fireEvent.click(button("YAML"))
    type("Playbooks YAML", "playbooks:\n  - name: mine\n    mode: enforce\n    future: null\n    match: {vector: udp_flood}\n    steps: [{action: discard, ttl_seconds: 60}]\n")
    press()
    await screen.findByText("Tested your draft")
    fireEvent.click(button(/Apply/))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", PLAYBOOKS)).toHaveLength(1))
    const saved = JSON.parse(controller.calls("PUT", PLAYBOOKS)[0].body ?? "").playbooks
    expect(saved[0].future).toBeNull()
    expect(tests()[0].policy).toEqual({ kind: "draft", playbooks: saved })
  })

  it.each([
    ["form", () => editName(""), /name is required/],
    ["form minimum", () => { editPlaybook("edge"); openTest(); type("Minimum packets/s (pps)", "1k") }, /minimum rate must be digits only/],
    ["YAML", () => { fireEvent.click(button("YAML")); type("Playbooks YAML", "playbooks: [") }, /YAML parse error/],
    ["empty YAML", () => { fireEvent.click(button("YAML")); type("Playbooks YAML", "playbooks: []") }, /At least one playbook is required/],
  ])("shows the errors of an invalid draft (%s) and tests nothing", async (_name, breakDraft, message) => {
    await open()
    breakDraft()
    press()
    await settle()
    expect(tests()).toEqual([])
    expect(status()).toHaveTextContent("Your draft has errors, so it was not tested:")
    expect(status()).toHaveTextContent(message)
  })

  it("shows the controller's reasons when it refuses the draft", async () => {
    controller.route("POST", PREVIEW, () => json({
      code: "validation_failed", error: "invalid", details: { errors: ["playbooks[0].match.vector: invalid type or value"] },
    }, 400))
    await open()
    press()
    expect(await screen.findByText("playbooks[0].match.vector: invalid type or value")).toBeVisible()
    expect(tests()).toHaveLength(1)
  })
})

describe("a result belongs to one draft and one sample", () => {
  it.each<[string, () => void]>([
    ["an edit", () => editName("mine")],
    ["a reorder", () => { openPlaybook("edge"); fireEvent.click(button("Move edge down")); openTest() }],
    ["a view change", () => { fireEvent.click(button("YAML")) }],
    ["a reload", () => { fireEvent.click(button("Reload")) }],
    ["a reload whose playbooks cannot be read", () => {
      controller.route("GET", PLAYBOOKS, () => failure(500))
      fireEvent.click(button("Reload"))
    }],
    ["a sample edit", () => type("Detector", "other")],
    ["a change of playbooks to test", () => { fireEvent.click(screen.getByRole("radio", { name: "Loaded playbooks" })) }],
  ])("goes out of date after %s", async (_name, change) => {
    await open()
    press()
    await screen.findByText("Tested your draft")
    expect(status()).not.toHaveTextContent(STALE)
    change()
    await waitFor(() => expect(status()).toHaveTextContent(STALE))
  })

  it.each([
    ["a discard", "Discard"],
    ["a save", /Save all/],
  ])("goes out of date after %s", async (_name, action) => {
    await open()
    editName("mine")
    press()
    await screen.findByText("Tested your draft")
    expect(status()).not.toHaveTextContent(STALE)
    fireEvent.click(button(action))
    await waitFor(() => expect(status()).toHaveTextContent(STALE))
  })

  it.each([
    ["person", operatorResponse("admin", "bob")],
    ["role", operatorResponse("operator")],
  ])("is cleared when the %s changes", async (_what, operator) => {
    await open()
    press()
    await screen.findByText("Tested your draft")
    controller.route("GET", "/v1/auth/me", () => json(operator))
    fireEvent.focus(window)
    await waitFor(() => expect(screen.queryByText("Tested your draft")).toBeNull())
    fireEvent.click(await screen.findByRole("button", { name: "Test a report" }))
    expect(await screen.findByLabelText("Detector")).toHaveDisplayValue("")
  })

  it("drops a late reply, even when the draft is back to what was tested", async () => {
    const late = deferred<Response>()
    controller.route("POST", PREVIEW, () => late.promise)
    await open()
    editName("A")
    press()
    expect(await screen.findByText("Testing…")).toBeVisible()
    editName("B")
    editName("A")
    expect(status()).toHaveTextContent(DROPPED)
    await act(async () => { late.resolve(json(report("draft", "late-winner"))) })
    await settle()
    expect(screen.queryByText("late-winner")).toBeNull()
    expect(status()).toHaveTextContent(DROPPED)
  })

  it.each<[string, () => void, () => void]>([
    ["a save starts", () => editName("mine"), () => {
      controller.route("PUT", PLAYBOOKS, () => new Promise(() => {}))
      fireEvent.click(button(/Save all/))
    }],
    ["a reload starts", () => {}, () => {
      controller.route("POST", "/v1/config/reload", () => new Promise(() => {}))
      fireEvent.click(button("Reload"))
    }],
    ["an edit leaves the same YAML error", () => {
      fireEvent.click(button("YAML"))
      type("Playbooks YAML", "other: 1")
      fireEvent.click(screen.getByRole("radio", { name: "Loaded playbooks" }))
    }, () => type("Playbooks YAML", "other: 2")],
  ])("drops the answer of a running test as soon as %s", async (_name, prepare, change) => {
    const late = deferred<Response>()
    controller.route("POST", PREVIEW, () => late.promise)
    await open()
    prepare()
    press()
    expect(await screen.findByText("Testing…")).toBeVisible()
    change()
    expect(status()).toHaveTextContent(DROPPED)
    await act(async () => { late.resolve(json(report("draft"))) })
    await settle()
    expect(status()).toHaveTextContent(DROPPED)
  })

  it("goes out of date for an operator when someone else reloads", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    const app = await open()
    press()
    await screen.findByText("Tested the loaded playbooks")
    running = { ...running, loaded_at: "2026-12-21T09:00:00Z" }
    await act(async () => { await app.mutate()("config-playbooks") })
    expect(status()).toHaveTextContent(STALE)
  })

  it("goes out of date when a test overlaps a reload that fails", async () => {
    const reload = deferred<Response>()
    controller.route("POST", "/v1/config/reload", () => reload.promise)
    await open()
    fireEvent.click(button("Reload"))
    press()
    await screen.findByText("Tested your draft")
    expect(status()).not.toHaveTextContent(STALE)
    await act(async () => { reload.resolve(failure(500)) })
    await waitFor(() => expect(status()).toHaveTextContent(STALE))
  })

  it("keeps the newer answer when the older one arrives last", async () => {
    const replies = [deferred<Response>(), deferred<Response>()]
    let count = 0
    controller.route("POST", PREVIEW, () => replies[count++].promise)
    await open()
    press()
    await waitFor(() => expect(count).toBe(1))
    editName("mine")
    press()
    await waitFor(() => expect(count).toBe(2))
    await act(async () => { replies[1].resolve(json(report("draft", "newer"))) })
    expect(await screen.findAllByText("newer")).not.toHaveLength(0)
    await act(async () => { replies[0].resolve(json(report("draft", "older"))) })
    await settle()
    expect(screen.queryByText("older")).toBeNull()
    expect(screen.getAllByText("newer")).not.toHaveLength(0)
  })
})

describe("who can test", () => {
  it("lets operators test only the loaded playbooks", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    await open()
    expect(screen.queryByRole("radio")).toBeNull()
    press()
    expect(await screen.findByText("Tested the loaded playbooks")).toBeVisible()
    expect(tests()[0].policy).toEqual({ kind: "loaded" })
  })

  it("does not offer the test to viewers", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    renderApp(<RequireAuth><ConfigPage /></RequireAuth>, { url: "/config?tab=playbooks" })
    expect(await screen.findByRole("list", { name: /^Playbooks/ })).toBeVisible()
    await settle()
    expect(screen.queryByRole("button", { name: "Test a report" })).toBeNull()
  })
})
