import type { Mitigation } from "./api"
import { formatConfidence } from "./confidence"

/** The lifecycle reason can change on withdrawal. Only legacy rows use group context. */
export function decisionReason({ policy_decision: decision, correlation }: Mitigation): string {
  if (decision?.status === "recorded") return decision.reason

  if (decision) return "The stored decision can’t be read."

  const missing = "The decision was not recorded when it was added."

  if (!correlation) return missing

  return `${missing} The attack now: ${correlation.source_count} detector${correlation.source_count === 1 ? "" : "s"}, ${formatConfidence(correlation.derived_confidence)} confidence, ${correlation.corroboration_met ? "which is enough" : "which is not enough"}.`
}
