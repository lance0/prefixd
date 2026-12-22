import { describe, expect, it } from "vitest"
import type { ConfigPlaybook, CorrelationConfig } from "@/lib/api"
import { resolveCorroborationRequirement } from "@/lib/corroboration"

const config: CorrelationConfig = {
  enabled: true,
  window_seconds: 300,
  min_sources: 1,
  confidence_threshold: 0.5,
  default_weight: 1,
  sources: {},
}

const playbook: ConfigPlaybook = {
  name: "udp_guard",
  mode: "enforce",
  match: { vector: "udp_flood" },
  correlation: { min_sources: 2, confidence_threshold: 0.6 },
  steps: [],
}

describe("resolveCorroborationRequirement", () => {
  it("uses the playbook override for both settings", () => {
    expect(resolveCorroborationRequirement({
      playbookName: "udp_guard",
      playbooks: [playbook],
      correlationConfig: config,
    })).toEqual({ kind: "known", minSources: 2, confidenceThreshold: 0.6 })
  })

  it("falls back to the global value per unset override", () => {
    expect(resolveCorroborationRequirement({
      playbookName: "udp_guard",
      playbooks: [{ ...playbook, correlation: { min_sources: 3, confidence_threshold: null } }],
      correlationConfig: config,
    })).toEqual({ kind: "known", minSources: 3, confidenceThreshold: 0.5 })

    expect(resolveCorroborationRequirement({
      playbookName: "udp_guard",
      playbooks: [{ ...playbook, correlation: { min_sources: null, confidence_threshold: 0.7 } }],
      correlationConfig: config,
    })).toEqual({ kind: "known", minSources: 1, confidenceThreshold: 0.7 })

    expect(resolveCorroborationRequirement({
      playbookName: "udp_guard",
      playbooks: [{ ...playbook, correlation: null }],
      correlationConfig: config,
    })).toEqual({ kind: "known", minSources: 1, confidenceThreshold: 0.5 })
  })

  it("is its own case when correlation is off", () => {
    expect(resolveCorroborationRequirement({
      playbookName: "udp_guard",
      playbooks: [playbook],
      correlationConfig: { ...config, enabled: false },
    })).toEqual({ kind: "correlation_off" })
  })

  it("treats a zero threshold override as set", () => {
    expect(resolveCorroborationRequirement({
      playbookName: "udp_guard",
      playbooks: [{ ...playbook, correlation: { min_sources: null, confidence_threshold: 0 } }],
      correlationConfig: { ...config, confidence_threshold: 0.5 },
    })).toEqual({ kind: "known", minSources: 1, confidenceThreshold: 0 })
  })

  it.each([
    ["no playbook name", { playbookName: null, playbooks: [playbook] }],
    ["a missing playbook", { playbookName: "removed", playbooks: [playbook] }],
    ["an observing playbook", { playbookName: "udp_guard", playbooks: [{ ...playbook, mode: "observe" as const }] }],
    ["missing playbook configuration", { playbookName: "udp_guard", playbooks: undefined }],
    ["missing correlation configuration", { playbookName: "udp_guard", playbooks: [playbook], correlationConfig: undefined }],
  ])("is unknown for %s", (_label, input) => {
    expect(resolveCorroborationRequirement({ correlationConfig: config, ...input })).toEqual({ kind: "unknown" })
  })
})
