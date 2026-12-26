import type { Mitigation } from "./api"
import { formatConfidence } from "./confidence"
import { addedByHand } from "./rule-row"

/** The lifecycle reason can change on withdrawal. Only legacy rows use group context. */
export function decisionReason(mitigation: Mitigation): string {
  const { policy_decision: decision, correlation } = mitigation

  if (decision?.status === "recorded") return decision.reason

  if (decision) return "The stored decision can’t be read."

  if (addedByHand(mitigation)) {
    const reason = mitigation.status === "withdrawn" ? "" : mitigation.reason.trim()

    return reason ? `Added by hand. ${reason}` : "Added by hand."
  }

  const missing = "The decision was not recorded when it was added."

  if (!correlation) return missing

  return `${missing} The attack now: ${correlation.source_count} detector${correlation.source_count === 1 ? "" : "s"}, ${formatConfidence(correlation.derived_confidence)} confidence, ${correlation.corroboration_met ? "which is enough" : "which is not enough"}.`
}
