import type { ConfigPlaybook, CorrelationConfig } from "./api"
import { playbookMode } from "./playbook-mode"

export type CorroborationRequirement =
  | { known: true; minSources: number; confidenceThreshold: number }
  | { known: false }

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
  if (!playbookName || !playbooks || !correlationConfig) return { known: false }

  const playbook = playbooks.find((candidate) => candidate.name === playbookName)

  if (!playbook || playbookMode(playbook) === "observe") return { known: false }

  return {
    known: true,
    minSources: playbook.correlation?.min_sources ?? correlationConfig.min_sources,
    confidenceThreshold: playbook.correlation?.confidence_threshold ?? correlationConfig.confidence_threshold,
  }
}
