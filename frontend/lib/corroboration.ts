import type { ConfigPlaybook, CorrelationConfig } from "./api"
import { playbookMode } from "./playbook-mode"

export type CorroborationRequirement =
  | { kind: "known"; minSources: number; confidenceThreshold: number }
  | { kind: "correlation_off" }
  | { kind: "unknown" }

/**
 * Resolve the corroboration gate for a signal group the way the controller does:
 * the group's playbook override wins per setting, and an unset override falls
 * back to the global correlation config. The requirement is unknown whenever
 * the configuration or the group's playbook cannot establish it.
 */
export function resolveCorroborationRequirement({
  playbookName,
  playbooks,
  correlationConfig,
}: {
  playbookName?: string | null
  playbooks?: ConfigPlaybook[]
  correlationConfig?: CorrelationConfig
}): CorroborationRequirement {
  if (!correlationConfig) return { kind: "unknown" }

  if (!correlationConfig.enabled) return { kind: "correlation_off" }

  if (!playbookName || !playbooks) return { kind: "unknown" }

  const playbook = playbooks.find((candidate) => candidate.name === playbookName)

  if (!playbook || playbookMode(playbook) === "observe") return { kind: "unknown" }

  return {
    kind: "known",
    minSources: playbook.correlation?.min_sources ?? correlationConfig.min_sources,
    confidenceThreshold: playbook.correlation?.confidence_threshold ?? correlationConfig.confidence_threshold,
  }
}
