import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import ConfigPage from "@/app/(dashboard)/config/page"
import { PlaybookEditor } from "@/components/dashboard/playbook-editor"
import { OBSERVING_LIVE_REPORTS_NOTE } from "@/components/dashboard/playbook-observe-summary"
import { PlaybookTest } from "@/components/dashboard/playbook-test"
import { PlaybookYamlEditor } from "@/components/dashboard/playbook-yaml-editor"
import type { ConfigPlaybook, ConfigPlaybooksResponse, ConfirmedTakeover, EventPreview, ObserveSwitchReport, PreviewRule } from "@/lib/api"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const PLAYBOOKS = "/v1/config/playbooks"
const PREVIEW = "/v1/events/preview"
const MIXED_SWITCH_MESSAGE = "Move one enforced playbook to observe at a time, and save policy, name or order changes separately."

function playbook(name: string, mode: "enforce" | "observe" = "enforce"): ConfigPlaybook {
  return {
    name,
    mode,
    match: { vector: "udp_flood" },
    correlation: null,
    steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: 120, require_confidence_at_least: null }],
  }
}

function file(playbooks: ConfigPlaybook[], revision = "rev-1"): ConfigPlaybooksResponse {
  return { playbooks, total_playbooks: playbooks.length, loaded_at: "2026-12-22T08:00:00Z", revision }
}

function switchReport(changes: Partial<ObserveSwitchReport> = {}): ObserveSwitchReport {
  return {
    playbook: "edge",
    may_take_over: [
      { playbook: "soft", action: "police" },
      { playbook: "catch-all", action: "discard" },
    ],
    may_match_nothing: true,
    needs_confirmation: true,
    live_rules: [{
      mitigation_id: "00000000-0000-4000-8000-000000000001",
      victim_ip: "203.0.113.10",
      action_type: "police",
      rate_bps: 8_000_000,
      expires_at: "2026-12-22T12:00:00Z",
    }],
    live_rule_count: 1,
    unattributed_rule_count: 0,
    ...changes,
  }
}

function setupConfig(loaded: ConfigPlaybooksResponse) {
  controller.route("GET", PLAYBOOKS, () => json(loaded))
  controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: loaded.loaded_at }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { webhook_adapters: [] }, loaded_at: loaded.loaded_at, revision: "correlation-1" }))
}

async function openConfig() {
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  await screen.findByText(/First match wins/)
}

interface PutBody {
  playbooks: ConfigPlaybook[]
  revision?: string
  check_only?: boolean
  confirm_takeover?: ConfirmedTakeover[]
}

function parsePut(body: string | null): PutBody {
  // SAFETY: only the dashboard writes this body; the test routes inspect its typed fields.
  return JSON.parse(body ?? "") as PutBody
}

async function startSwitch(loaded: ConfigPlaybooksResponse, put: (body: PutBody) => Response | Promise<Response>) {
  setupConfig(loaded)
  const sent: PutBody[] = []
  controller.route("PUT", PLAYBOOKS, (request) => {
    const body = parsePut(request.body)

    sent.push(body)

    return put(body)
  })
  await openConfig()
  fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
  fireEvent.click(screen.getByRole("radio", { name: /Observe/ }))
  fireEvent.click(screen.getByRole("button", { name: /Save all/ }))

  return sent
}

function previewReport(): EventPreview {
  const rule = (action: "police" | "discard"): PreviewRule => ({
    match_criteria: { dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53] },
    action_type: action,
    rate_bps: action === "police" ? 2_000_000 : null,
    ttl_seconds: 120,
    unban_hold_seconds: 0,
    check: "passed",
    code: null,
  })

  return {
    notice: "Policy and current checks only. Ingest checks again.",
    pop: "pop1",
    mode: "enforced",
    read_at: "2026-12-22T08:00:00Z",
    playbooks_version: "hash",
    inventory: { status: "owned", customer_id: "acme", service_id: null },
    policy: {
      kind: "loaded",
      status: "selected",
      attempts: [{
        vector: "udp_flood",
        fallback_reason: null,
        selected: 2,
        entries: [
          { playbook: "tuned", result: "observing", failure: null, shadowed_by: null },
          { playbook: "edge", result: "selected", failure: null, shadowed_by: null },
        ],
      }],
      rules: [rule("police")],
      omitted_dst_ports: [],
      disallowed_dst_ports: [],
      disallowed_protocol: null,
      correlation_enabled: false,
      corroborating_only: false,
      thresholds: null,
      code: null,
      observed: [
        {
          playbook: "tuned",
          status: "selected",
          code: null,
          thresholds: { min_sources: null, confidence_threshold: null, confidence_decay_half_life_seconds: null },
          rules: [rule("discard")],
          omitted_dst_ports: [],
        },
        {
          playbook: "huge",
          status: "too_large",
          code: null,
          thresholds: { min_sources: null, confidence_threshold: null, confidence_decay_half_life_seconds: null },
          rules: [],
          omitted_dst_ports: [],
        },
        {
          playbook: "scoped",
          status: "refused",
          code: "validation_failed",
          thresholds: { min_sources: null, confidence_threshold: null, confidence_decay_half_life_seconds: null },
          rules: [],
          omitted_dst_ports: [],
        },
      ],
    },
    not_checked: ["quotas"],
  }
}

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: "2026-12-22T08:00:00Z" }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { webhook_adapters: [] }, loaded_at: "2026-12-22T08:00:00Z", revision: "correlation-1" }))
})

afterEach(cleanup)

describe("playbook mode in the editor", () => {
  it("starts a new dashboard playbook at observe and explains both modes", async () => {
    const onSave = vi.fn<(playbooks: ConfigPlaybook[]) => Promise<void>>().mockResolvedValue(undefined)

    render(<PlaybookEditor playbooks={[playbook("edge")]} onSave={onSave} saving={false} />)
    fireEvent.click(screen.getByRole("button", { name: "Add playbook" }))
    expect(screen.getByRole("radio", { name: /Observe skips this playbook/ })).toBeChecked()
    expect(screen.getByText(/Enforce applies this playbook to new reports/)).toBeVisible()
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "draft_observe" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledOnce())
    const saved = onSave.mock.calls[0][0]
    expect(saved.map((entry) => entry.mode)).toEqual(["enforce", "observe"])
  })

  it("keeps an existing playbook's mode and sends mode for every playbook", async () => {
    const onSave = vi.fn<(playbooks: ConfigPlaybook[]) => Promise<void>>().mockResolvedValue(undefined)

    render(<PlaybookEditor playbooks={[playbook("edge"), playbook("tuned", "observe")]} onSave={onSave} saving={false} />)
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    expect(screen.getByRole("radio", { name: /^Enforce/ })).toBeChecked()
    fireEvent.change(screen.getByLabelText("Step 1 TTL (seconds)"), { target: { value: "60" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook tuned" }))
    expect(screen.getByRole("radio", { name: /^Observe/ })).toBeChecked()
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledOnce())
    const saved = onSave.mock.calls[0][0]
    expect(saved.map((entry) => entry.mode)).toEqual(["enforce", "observe"])
    expect(saved[0].steps[0].ttl_seconds).toBe(60)
  })

  it("shows the observe badge, count and live-report note without implying protection", async () => {
    setupConfig(file([playbook("edge"), playbook("tuned", "observe"), playbook("copy", "observe")]))
    await openConfig()
    expect(screen.getByText("2 playbooks observe only and install no rules.")).toBeVisible()
    expect(screen.getByText(OBSERVING_LIVE_REPORTS_NOTE)).toBeVisible()
    expect(screen.getAllByText("Observe")).toHaveLength(2)
    const tuned = screen.getByText("tuned").closest('[data-slot="card"]')!
    expect(tuned).toHaveTextContent("Observes only. Installs no rules.")
    expect(tuned.textContent).not.toMatch(/protect/i)
  })

  it.each(["operator", "viewer"] as const)("lets a %s see the mode but not change it", async (role) => {
    signIn(controller, "credentials", operatorResponse(role))
    setupConfig(file([playbook("edge"), playbook("tuned", "observe")]))
    await openConfig()
    expect(screen.getByText("1 playbook observes only and installs no rules.")).toBeVisible()
    expect(screen.getAllByText("Observe").length).toBeGreaterThan(0)
    expect(screen.queryByRole("radio")).not.toBeInTheDocument()
    expect(screen.getByText("tuned")).toBeVisible()
  })

  it("rejects an unknown mode in YAML", () => {
    render(<PlaybookYamlEditor playbooks={[playbook("edge")]} onSave={vi.fn()} saving={false} />)
    const textbox = screen.getByRole("textbox")

    if (!(textbox instanceof HTMLTextAreaElement)) throw new Error("expected YAML textarea")
    fireEvent.change(textbox, { target: { value: textbox.value.replace("mode: enforce", "mode: active") } })
    expect(screen.getByText('Playbook "edge": mode must be enforce or observe')).toBeVisible()
    expect(screen.getByRole("button", { name: "Apply" })).toBeDisabled()
  })

  it("round-trips mode between YAML and the form and saves it from YAML", async () => {
    const onSave = vi.fn<(playbooks: ConfigPlaybook[]) => Promise<void>>().mockResolvedValue(undefined)

    render(<PlaybookYamlEditor playbooks={[playbook("edge", "observe")]} onSave={onSave} saving={false} />)
    const textbox = screen.getByRole("textbox")

    if (!(textbox instanceof HTMLTextAreaElement)) throw new Error("expected YAML textarea")
    expect(textbox.value).toContain("mode: observe")
    fireEvent.change(textbox, { target: { value: textbox.value.replace("mode: observe", "mode: enforce") } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    await waitFor(() => expect(onSave).toHaveBeenCalledOnce())
    expect(onSave.mock.calls[0][0][0].mode).toBe("enforce")

    cleanup()
    setupConfig(file([playbook("edge"), playbook("tuned", "observe")]))
    await openConfig()
    fireEvent.click(screen.getByRole("button", { name: "YAML" }))
    const yamlBox = screen.getByLabelText("Playbooks YAML")

    if (!(yamlBox instanceof HTMLTextAreaElement)) throw new Error("expected YAML textarea")
    expect(yamlBox.value).toContain("mode: observe")
    fireEvent.change(yamlBox, { target: { value: yamlBox.value.replace("name: edge\n    mode: enforce", "name: edge\n    mode: observe") } })
    fireEvent.click(screen.getByRole("button", { name: "Form" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    expect(screen.getByRole("radio", { name: /^Observe/ })).toBeChecked()
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: "YAML" }))
    const roundTripped = screen.getByLabelText("Playbooks YAML")

    if (!(roundTripped instanceof HTMLTextAreaElement)) throw new Error("expected YAML textarea")
    expect(roundTripped.value).toContain("name: edge\n    mode: observe")
  })
})

describe("switching to observe", () => {
  it("checks first, shows takeovers and expiry, and sends exactly the checked confirmation", async () => {
    const loaded = file([playbook("edge"), playbook("soft"), playbook("catch-all")])

    const sent = await startSwitch(loaded, (body) => {
      if (body.check_only) return json({ ...loaded, observe_switches: [switchReport()] })
      const saved = { ...loaded, playbooks: body.playbooks, revision: "rev-2" }
      controller.route("GET", PLAYBOOKS, () => json(saved))

      return json(saved)
    })

    const dialog = await screen.findByRole("alertdialog", { name: 'Switch "edge" to observe?' })
    expect(sent).toHaveLength(1)
    expect(sent[0].check_only).toBe(true)
    expect(sent[0]).not.toHaveProperty("confirm_takeover")
    expect(sent[0].playbooks[0].mode).toBe("observe")

    const inside = within(dialog)
    expect(inside.getAllByText("soft").length).toBeGreaterThan(0)
    expect(inside.getAllByText("catch-all").length).toBeGreaterThan(0)
    expect(inside.getByText(/Some or all of these reports may match no enforced playbook/)).toBeVisible()
    expect(inside.getByText("203.0.113.10")).toBeVisible()
    expect(dialog.querySelector('time[datetime="2026-12-22T12:00:00Z"]')).not.toBeNull()
    const confirm = inside.getByRole("button", { name: "Save switch to observe" })
    expect(confirm).toBeDisabled()
    fireEvent.click(inside.getByRole("checkbox", { name: /Confirm that catch-all may discard reports from edge/ }))
    expect(confirm).toBeEnabled()
    fireEvent.click(confirm)
    await waitFor(() => expect(sent).toHaveLength(2))
    expect(sent[1].confirm_takeover).toEqual([{ playbook: "edge", takes_over: "catch-all", action: "discard" }])
    expect(sent[1]).not.toHaveProperty("check_only")
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(await screen.findByText("1 playbook observes only and installs no rules.")).toBeVisible()
  })

  it("shows the controller refusal for a mixed switch and keeps the draft", async () => {
    setupConfig(file([playbook("edge"), playbook("second")]))
    controller.route("PUT", PLAYBOOKS, () => json({
      code: "validation_failed",
      error: "validation failed",
      details: { errors: [MIXED_SWITCH_MESSAGE] },
    }, 400))
    await openConfig()
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "renamed" } })
    fireEvent.click(screen.getByRole("radio", { name: /^Observe/ }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(await screen.findByText(MIXED_SWITCH_MESSAGE)).toBeVisible()
    const calls = controller.calls("PUT", PLAYBOOKS)
    expect(calls).toHaveLength(1)
    expect(parsePut(calls[0].body).check_only).toBeUndefined()
    expect(screen.getByLabelText("Name")).toHaveValue("renamed")
  })

  it("saves a new observing playbook without a takeover dialog", async () => {
    const loaded = file([playbook("edge")])
    setupConfig(loaded)
    let savedBody: PutBody | null = null
    controller.route("PUT", PLAYBOOKS, (request) => {
      savedBody = parsePut(request.body)
      const saved = { ...loaded, playbooks: savedBody.playbooks, revision: "rev-2" }
      controller.route("GET", PLAYBOOKS, () => json(saved))

      return json(saved)
    })
    await openConfig()
    fireEvent.click(screen.getByRole("button", { name: "Add playbook" }))
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "new_observe" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(savedBody?.playbooks.map((entry) => entry.mode)).toEqual(["enforce", "observe"]))
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
  })

  it("shows the controller refusal for a second switch and keeps the draft", async () => {
    setupConfig(file([playbook("edge"), playbook("second")]))
    controller.route("PUT", PLAYBOOKS, () => json({
      code: "validation_failed",
      error: "validation failed",
      details: { errors: [MIXED_SWITCH_MESSAGE] },
    }, 400))
    await openConfig()
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    fireEvent.click(screen.getByRole("radio", { name: /^Observe/ }))
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook second" }))
    fireEvent.click(screen.getByRole("radio", { name: /^Observe/ }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(await screen.findByText(MIXED_SWITCH_MESSAGE)).toBeVisible()
    const calls = controller.calls("PUT", PLAYBOOKS)
    expect(calls).toHaveLength(1)
    expect(parsePut(calls[0].body).check_only).toBe(true)
    expect(screen.getByRole("radio", { name: /^Observe/ })).toBeChecked()
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
  })

  it("shows the controller refusal for mixed edits and keeps the draft", async () => {
    setupConfig(file([playbook("edge"), playbook("second")]))
    controller.route("PUT", PLAYBOOKS, () => json({
      code: "validation_failed",
      error: "validation failed",
      details: { errors: [MIXED_SWITCH_MESSAGE] },
    }, 400))
    await openConfig()
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    fireEvent.click(screen.getByRole("radio", { name: /^Observe/ }))
    fireEvent.change(screen.getByLabelText("Step 1 TTL (seconds)"), { target: { value: "60" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(await screen.findByText(MIXED_SWITCH_MESSAGE)).toBeVisible()
    const calls = controller.calls("PUT", PLAYBOOKS)
    expect(calls).toHaveLength(1)
    expect(parsePut(calls[0].body).check_only).toBe(true)
    expect(screen.getByRole("radio", { name: /^Observe/ })).toBeChecked()
    expect(screen.getByLabelText("Step 1 TTL (seconds)")).toHaveValue(60)
  })

  it("shows the new takeover list and asks again after takeover_unconfirmed", async () => {
    const loaded = file([playbook("edge"), playbook("soft"), playbook("catch-all"), playbook("wide")])

    const changed = switchReport({
      may_take_over: [
        { playbook: "catch-all", action: "discard" },
        { playbook: "wide", action: "blackhole" },
      ],
      live_rules: null,
      live_rule_count: null,
      unattributed_rule_count: null,
    })

    let saves = 0

    const sent = await startSwitch(loaded, (body) => {
      if (body.check_only) return json({ ...loaded, observe_switches: [switchReport()] })
      saves++

      if (saves === 1) {
        return json({
          code: "takeover_unconfirmed",
          error: "a discard or blackhole playbook may take over; list each takeover in confirm_takeover to save",
          details: { observe_switches: [changed] },
        }, 409)
      }

      const saved = { ...loaded, playbooks: body.playbooks, revision: "rev-2" }
      controller.route("GET", PLAYBOOKS, () => json(saved))

      return json(saved)
    })

    let dialog = await screen.findByRole("alertdialog", { name: 'Switch "edge" to observe?' })
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /catch-all/ }))
    fireEvent.click(within(dialog).getByRole("button", { name: "Save switch to observe" }))
    await screen.findByText("What may take over changed before the save. Review the new list and confirm again.")
    dialog = screen.getByRole("alertdialog")
    expect(within(dialog).getAllByText("wide").length).toBeGreaterThan(0)
    expect(within(dialog).getAllByText("catch-all").length).toBeGreaterThan(0)
    expect(within(dialog).getByText("Could not check the active rules that stay up.")).toBeVisible()
    const oldPairAgain = within(dialog).getByRole("checkbox", { name: /Confirm that catch-all may discard reports from edge/ })
    const next = within(dialog).getByRole("checkbox", { name: /Confirm that wide may blackhole reports from edge/ })
    expect(oldPairAgain).not.toBeChecked()
    expect(next).not.toBeChecked()
    expect(within(dialog).getByRole("button", { name: "Save switch to observe" })).toBeDisabled()
    fireEvent.click(oldPairAgain)
    expect(within(dialog).getByRole("button", { name: "Save switch to observe" })).toBeDisabled()
    fireEvent.click(next)
    fireEvent.click(within(dialog).getByRole("button", { name: "Save switch to observe" }))
    await waitFor(() => expect(sent).toHaveLength(3))
    expect(sent[2].confirm_takeover).toEqual([
      { playbook: "edge", takes_over: "catch-all", action: "discard" },
      { playbook: "edge", takes_over: "wide", action: "blackhole" },
    ])
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
  })

  it("closes on Escape and returns focus to the playbook save control", async () => {
    const loaded = file([playbook("edge"), playbook("soft")])

    const report = switchReport({
      may_take_over: [{ playbook: "soft", action: "police" }],
      needs_confirmation: false,
    })

    await startSwitch(loaded, () => json({ ...loaded, observe_switches: [report] }))
    const dialog = await screen.findByRole("alertdialog")
    expect(dialog).toHaveAccessibleName('Switch "edge" to observe?')
    fireEvent.keyDown(document.activeElement ?? dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(screen.getByRole("button", { name: /Save all/ })).toHaveFocus()
  })

  it("never shows null live rules as zero", async () => {
    const loaded = file([playbook("edge"), playbook("soft")])

    const report = switchReport({
      may_take_over: [{ playbook: "soft", action: "police" }],
      needs_confirmation: false,
      live_rules: null,
      live_rule_count: null,
      unattributed_rule_count: null,
    })

    await startSwitch(loaded, () => json({ ...loaded, observe_switches: [report] }))
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("Could not check the active rules that stay up.")).toBeVisible()
    expect(within(dialog).queryByText(/0 active/)).not.toBeInTheDocument()
    expect(within(dialog).queryByText(/No active rules/)).not.toBeInTheDocument()
  })

  it("clears the confirmation on an edit and asks again on the next save", async () => {
    const loaded = file([playbook("edge"), playbook("soft"), playbook("catch-all")])

    const sent = await startSwitch(loaded, (body) => {
      if (body.check_only) {
        if (body.playbooks[0].steps[0].ttl_seconds === 60) {
          return json({
            code: "validation_failed",
            error: "validation failed",
            details: { errors: [MIXED_SWITCH_MESSAGE] },
          }, 400)
        }

        return json({ ...loaded, observe_switches: [switchReport()] })
      }

      const saved = { ...loaded, playbooks: body.playbooks, revision: "rev-2" }
      controller.route("GET", PLAYBOOKS, () => json(saved))

      return json(saved)
    })

    const dialog = await screen.findByRole("alertdialog")
    const box = within(dialog).getByRole("checkbox", { name: /catch-all/ })
    fireEvent.click(box)
    expect(box).toBeChecked()
    fireEvent.change(screen.getByLabelText("Step 1 TTL (seconds)"), { target: { value: "60" } })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(await screen.findByText(MIXED_SWITCH_MESSAGE)).toBeVisible()
    expect(sent.filter((body) => body.check_only)).toHaveLength(2)
    fireEvent.change(screen.getByLabelText("Step 1 TTL (seconds)"), { target: { value: "120" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(sent.filter((body) => body.check_only)).toHaveLength(3))
    const reopened = await screen.findByRole("alertdialog")
    expect(within(reopened).getByRole("checkbox", { name: /catch-all/ })).not.toBeChecked()
  })

  it("clears the confirmation when a new revision arrives", async () => {
    const loaded = file([playbook("edge"), playbook("soft"), playbook("catch-all")])
    setupConfig(loaded)
    controller.route("PUT", PLAYBOOKS, (request) => {
      const body = parsePut(request.body)

      if (body.check_only) return json({ ...loaded, observe_switches: [switchReport()] })

      return json(loaded)
    })
    const app = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    await screen.findByRole("button", { name: "Edit playbook edge" })
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    fireEvent.click(screen.getByRole("radio", { name: /^Observe/ }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    const dialog = await screen.findByRole("alertdialog")
    fireEvent.click(within(dialog).getByRole("checkbox", { name: /catch-all/ }))
    controller.route("GET", PLAYBOOKS, () => json(file([playbook("edge"), playbook("soft"), playbook("catch-all")], "rev-2")))
    await act(async () => { await app.mutate()("config-playbooks") })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(await screen.findByText("This configuration changed while you were editing.")).toBeInTheDocument()
  })
})

describe("switching to enforce", () => {
  it("says new reports only and shows the controller's coverage refusal", async () => {
    const loaded = file([playbook("original"), playbook("edge", "observe")])
    setupConfig(loaded)
    controller.route("PUT", PLAYBOOKS, () => json({
      code: "validation_failed",
      error: "validation failed",
      details: { errors: ['playbook[1] ("edge") can never be selected: playbook[0] comes first'] },
    }, 400))
    await openConfig()
    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    expect(screen.getByText(/Enforce applies this playbook to new reports; an attack already running gets no rule if its detector keeps sending the same event ID/)).toBeVisible()
    fireEvent.click(screen.getByRole("radio", { name: /^Enforce/ }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(await screen.findByText('playbook[1] ("edge") can never be selected: playbook[0] comes first')).toBeVisible()
    expect(controller.calls("PUT", PLAYBOOKS)).toHaveLength(1)
    expect(parsePut(controller.calls("PUT", PLAYBOOKS)[0].body).check_only).toBeUndefined()
    expect(screen.getByRole("radio", { name: /^Enforce/ })).toBeChecked()
  })
})

describe("observing playbooks in the test panel and status page", () => {
  it("shows observing previews after the real result and handles too_large", async () => {
    controller.route("POST", PREVIEW, () => json(previewReport()))
    renderApp(<PlaybookTest loaded={file([playbook("edge"), playbook("tuned", "observe")])} />, { withoutAuth: true })
    fireEvent.click(screen.getByText("Test a sample attack"))
    await screen.findByRole("form", { name: "Sample attack" })
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "fastnetmon" } })
    fireEvent.change(screen.getByLabelText("Victim IP or prefix"), { target: { value: "203.0.113.10" } })
    fireEvent.click(screen.getByRole("button", { name: "Test" }))
    const heading = await screen.findByRole("heading", { name: "Would have answered if enforced" })
    const real = screen.getByRole("list", { name: "Rules" })
    expect(real.compareDocumentPosition(heading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByRole("list", { name: "Rules if tuned were enforced" })).toHaveTextContent("203.0.113.10/32")
    expect(screen.getAllByText(/Too large to list: its rules would take this answer over the 256-rule preview limit/)).toHaveLength(1)
    expect(screen.getByText("Refused: validation failed.")).toBeVisible()
    expect(screen.getByText("Observing; skipped for real decisions")).toBeVisible()
  })

  it("lists observing playbooks from health detail on the status page", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    controller.route("GET", "/v1/health/detail", () => json({
      status: "healthy",
      version: "0.30.0",
      pop: "edge-1",
      uptime_seconds: 3600,
      bgp_sessions: {},
      active_mitigations: 0,
      database: "connected",
      gobgp: { status: "connected" },
      auth_mode: "credentials",
      observing_playbooks: ["tuned", "copy"],
    }))
    controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
    controller.route("GET", "/v1/safelist", () => json([]))
    controller.route("GET", "/v1/pops", () => json([]))
    renderApp(<AdminPage />, { url: "/admin" })
    const list = await screen.findByRole("list", { name: "Observing playbooks" })
    expect(list).toHaveTextContent("tuned")
    expect(list).toHaveTextContent("copy")
  })
})
