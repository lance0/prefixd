import type { Mitigation } from "./api"
import { formatConfidence } from "./confidence"

/** The lifecycle reason can change on withdrawal. Only legacy rows use group context. */
export function decisionReason({ policy_decision: decision, correlation }: Mitigation): string {
  if (decision?.status === "recorded") return decision.reason

  if (decision) return "The stored decision can’t be read."

  const missing = "Decision not recorded at admission."

  if (!correlation) return missing

  const summary = correlation.explanation ||
    `${correlation.corroboration_met ? "Corroborated" : "Pending"} · ${correlation.source_count} source${correlation.source_count === 1 ? "" : "s"} · ${formatConfidence(correlation.derived_confidence)} confidence`

  return `${missing} Current group: ${summary}`
}
