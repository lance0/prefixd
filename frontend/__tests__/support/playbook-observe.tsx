import { cleanup, fireEvent, screen } from "@testing-library/react"
import { afterEach, beforeEach } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import type { ConfigPlaybook, ConfigPlaybooksResponse, ConfirmedTakeover, EventPreview, ObserveSwitchReport, PreviewRule } from "@/lib/api"
import { windowWidth } from "./list-page"
import { editPlaybook, findPlaybooks } from "./playbook-editor"
import { type FakeController, json, operatorResponse, renderApp, signIn } from "./fake-controller"

export const PLAYBOOKS = "/v1/config/playbooks"
export const PREVIEW = "/v1/events/preview"
export const MIXED_SWITCH_MESSAGE = "Move one enforced playbook to observe at a time, and save policy, name or order changes separately."

export function playbook(name: string, mode: "enforce" | "observe" = "enforce"): ConfigPlaybook {
  return {
    name,
    mode,
    match: { vector: "udp_flood" },
    correlation: null,
    steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: 120, require_confidence_at_least: null }],
  }
}

export function file(playbooks: ConfigPlaybook[], revision = "rev-1"): ConfigPlaybooksResponse {
  return { playbooks, total_playbooks: playbooks.length, loaded_at: "2026-12-22T08:00:00Z", revision }
}

export function switchReport(changes: Partial<ObserveSwitchReport> = {}): ObserveSwitchReport {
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

export interface PutBody {
  playbooks: ConfigPlaybook[]
  revision?: string
  check_only?: boolean
  confirm_takeover?: ConfirmedTakeover[]
}

export function parsePut(body: string | null): PutBody {
  // SAFETY: only the dashboard writes this body; the test routes inspect its typed fields.
  return JSON.parse(body ?? "") as PutBody
}

export function previewReport(): EventPreview {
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

export function setupPlaybookObserve(controller: FakeController) {
  beforeEach(() => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: "2026-12-22T08:00:00Z" }))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
    controller.route("GET", "/v1/config/correlation", () => json({ config: { webhook_adapters: [] }, loaded_at: "2026-12-22T08:00:00Z", revision: "correlation-1" }))
  })

  afterEach(cleanup)
}

export function playbookObserveTools(controller: FakeController) {
  function setupConfig(loaded: ConfigPlaybooksResponse) {
    controller.route("GET", PLAYBOOKS, () => json(loaded))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: loaded.loaded_at }))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
    controller.route("GET", "/v1/config/correlation", () => json({ config: { webhook_adapters: [] }, loaded_at: loaded.loaded_at, revision: "correlation-1" }))
  }

  async function openConfig() {
    windowWidth(1440)
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    await findPlaybooks()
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
    editPlaybook("edge")
    fireEvent.click(screen.getByRole("radio", { name: /Observe/ }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))

    return sent
  }

  return { setupConfig, openConfig, startSwitch }
}
