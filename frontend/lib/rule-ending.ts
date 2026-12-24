import type { AttackRule } from "./api"

/** A stop that is this close stands out. The controller sends `attack.ending` at the same time. */
export const STOPS_SOON_MS = 15 * 60_000

/** Why nothing extends a rule (`RenewalBlockedReason`), and what a person can do. */
const BLOCKED = new Map([
  ["blackhole", "A blackhole is never extended. Add a rule by hand if it is still needed."],
  ["withdrawal_waiting", "Its removal is already waiting for this time. Add a rule by hand if it is still needed."],
  ["paused", "Automation is paused. Resume it before this time, or add a rule by hand."],
  ["safelisted", "Its address is on the list of protected addresses. Take it off if the rule is still needed."],
  ["ownership_conflict", "Another rule is for the same traffic, or it is not clear who owns this one. Keep only one of them."],
  ["policy_changed", "The playbooks do not ask for this rule any more. Change them back, or add a rule by hand."],
  ["no_renewing_attack", "No open attack extends this rule. Add a rule by hand if it is still needed."],
  ["limit_reached", "It cannot be extended any longer. Add a rule by hand if it is still needed."],
])

/** When a rule ends if nobody does anything. The current deadline of a rule that is extended moves all the time, so it is not told. */
export function endingOf({ expires_at: expires, automatic_stop_at: stop = expires, renewal_blocked_reason: reason }: AttackRule) {
  return {
    at: stop,
    isExtended: !reason && Date.parse(stop) > Date.parse(expires),
    note: reason ? BLOCKED.get(reason) ?? "It is not extended, and the reason is not known here. Add a rule by hand if it is still needed." : null,
  }
}

/** The one that stops first is first. By its current deadline a rule would change its place at every extension. */
export const byStop = (a: AttackRule, b: AttackRule) =>
  Date.parse(endingOf(a).at) - Date.parse(endingOf(b).at) || a.mitigation_id.localeCompare(b.mitigation_id)
