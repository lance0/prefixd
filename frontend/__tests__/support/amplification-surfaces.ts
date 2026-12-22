import { screen } from "@testing-library/react"
import { afterEach, beforeEach, expect, vi } from "vitest"
import type { RuleForm } from "@/components/dashboard/flowspec-rule-dialog"
import { updatePlaybooks, type ConfigPlaybook, type Mitigation } from "@/lib/api"
import { type FakeController, json } from "./fake-controller"

export const createdAt = new Date(Date.now() - 60_000).toISOString()

export function rule(id: string, fields: Partial<Mitigation>): Mitigation {
  return {
    mitigation_id: id, scope_hash: `scope-${id}`, status: "active",
    customer_id: null, service_id: null, pop: "test-pop", victim_ip: "203.0.113.10",
    vector: "udp_amplification", action_type: "discard", rate_bps: null,
    dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [], src_ports: [], fragment: null, packet_length: null,
    created_at: createdAt, updated_at: createdAt, expires_at: new Date(Date.now() + 300_000).toISOString(),
    withdrawn_at: null, triggering_event_id: "event-amp", last_event_id: "event-amp", reason: "reflection",
    acknowledged_at: null, acknowledged_by: null, origin_mode: "enforced",
    ...fields,
  }
}

export const sourcePortRule = rule("00000000-0000-4000-8000-000000000123", { src_prefix: "198.51.100.0/24", src_ports: [123, 389, 1900, 3702, 5353, 11211] })

export const fragmentRule = rule("00000000-0000-4000-8000-000000000012", { fragment: "non_first", action_type: "police", rate_bps: 20_000_000 })

export const lengthRule = rule("00000000-0000-4000-8000-000000000010", {
  src_ports: [11211], packet_length: { min: 1000, max: 65535 }, triggering_event_id: "event-other",
})

// jsdom lacks the pointer-capture and scrolling APIs Radix Select calls while opening.
const pointerApis = ["hasPointerCapture", "releasePointerCapture", "scrollIntoView"] as const
const originals = new Map(pointerApis.map((name) => [name, Object.getOwnPropertyDescriptor(Element.prototype, name)]))

export function installAmplificationEnvironment(controller: FakeController) {
  beforeEach(() => {
    for (const name of pointerApis) Object.defineProperty(Element.prototype, name, { configurable: true, value: vi.fn(() => false) })
    vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
    vi.stubGlobal("ResizeObserver", class {
      observe = vi.fn()
      unobserve = vi.fn()
      disconnect = vi.fn()
    })
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: createdAt }))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [sourcePortRule, fragmentRule, lengthRule], count: 3, next_cursor: null, has_more: false }))
  })

  afterEach(() => {
    for (const [name, descriptor] of originals) {
      if (descriptor) Object.defineProperty(Element.prototype, name, descriptor)
      else Reflect.deleteProperty(Element.prototype, name)
    }
  })
}

export const validForm: RuleForm = {
  victimIp: "203.0.113.10", protocol: "udp", action: "discard", rateBps: "", dstPorts: "", srcPorts: "123, 389",
  srcPrefix: "",
  nonFirstFragments: false, lengthMin: "", lengthMax: "", ttl: "300", reason: "reflection",
}

// Shaped like GET /v1/config/playbooks: a `rules` step has no action, unset options are null,
// and one step carries a key this dashboard does not know.
export const ampStep = {
  rate_bps: null, ttl_seconds: 300, require_confidence_at_least: null, require_persistence_seconds: null,
  rules: [
    { match: { src_ports: "from_event" as const }, action: "discard" as const },
    { match: { fragment: "non_first" as const }, action: "police" as const, rate_bps: 20_000_000 },
    { match: { src_ports: [11211], packet_length: { min: 1000, max: 65535 } }, action: "discard" as const },
  ],
  future_key: { kept: true },
}

export const loaded: ConfigPlaybook[] = [
  { name: "amp_reflection", mode: "enforce", match: { vector: "udp_amplification", require_top_ports: false }, correlation: null, steps: [ampStep] },
  {
    name: "volumetric_blackhole", mode: "enforce", match: { vector: "udp_flood", require_top_ports: false }, correlation: null,
    steps: [{ action: "blackhole", rate_bps: null, ttl_seconds: 600, require_confidence_at_least: null, require_persistence_seconds: null }],
  },
]

/** The YAML editor's textarea, checked rather than asserted. */
export function yamlText(): string {
  const textbox = screen.getByRole("textbox", { name: "Playbooks YAML" })

  if (!(textbox instanceof HTMLTextAreaElement)) throw new Error("expected the YAML textarea")

  return textbox.value
}

export const savePlaybooks = async (playbooks: ConfigPlaybook[]) => { await updatePlaybooks(playbooks, "amp-revision") }

export function amplificationTools(controller: FakeController) {
  function sentPlaybooks() {
    const puts = controller.calls("PUT", "/v1/config/playbooks")
    expect(puts).toHaveLength(1)

    return JSON.parse(puts[0].body ?? "").playbooks
  }

  return { sentPlaybooks }
}
