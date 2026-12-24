import { isRecord, readVpnScopes, type AttackRule, type DetailedRule, type JsonValue, type Mitigation, type RenewalBlockedReason } from "./api"

/** A stop that is this close stands out. */
export const STOPS_SOON_MS = 15 * 60_000

/** Only the rule page has both the creation time and the configured lifetime. */
export function atLifetimeLimit(rule: Mitigation, settings: { [key: string]: JsonValue } | undefined) {
  const limit = isRecord(settings?.guardrails) ? settings.guardrails.max_lifetime_seconds : undefined

  if (limit !== null && typeof limit !== "number") return undefined
  // A source-only rule also has the limit of its VPN scope. The smaller one counts.
  const scope = rule.dst_prefix === "" && rule.vpn_scope ? readVpnScopes(settings)[rule.vpn_scope.name] : undefined
  const seconds = Math.min(limit ?? Infinity, scope?.max_source_only_ttl_seconds ?? Infinity)

  return Date.parse(rule.created_at) + seconds * 1000 <= Date.parse(rule.expires_at)
}

const reasons: Record<RenewalBlockedReason, string> = {
  blackhole: "A blackhole cannot be extended.",
  withdrawal_waiting: "An unban is waiting.",
  paused: "Automation is paused.",
  safelisted: "The address is protected. Check the safelist entry before this rule ends.",
  ownership_conflict: "Rule ownership is unclear. Check who owns the rule before acting.",
  policy_changed: "Current policy no longer selects this rule. Check the playbook and inventory before the rule ends.",
  no_renewing_attack: "No open attack extends this rule. Check the detector.",
  limit_reached: "Automatic extension has reached a limit.",
}

// A report has neither the rule's creation time nor the kind of limit reached.
function advice(reason: RenewalBlockedReason, dryRun: boolean, capped?: boolean) {
  const known = Object.hasOwn(reasons, reason)
  const why = known ? reasons[reason] : "The reason for the stop is unknown."

  if (dryRun) return `${why} This simulation cannot be extended. Review the result before using enforced mode.`
  if (reason === "blackhole") return `${why} After withdrawal, an admin can request another blackhole.`
  if (reason === "safelisted" || reason === "ownership_conflict" || reason === "policy_changed" || !known) return why
  if (capped) return `${why} The lifetime limit prevents an extension. Add a new rule only after withdrawal.`

  const remedy = capped === undefined
    ? "Use Extend lifetime before expiry if the lifetime limit allows. At the limit, wait for withdrawal before adding a new rule."
    : "Use Extend lifetime on this rule before expiry."

  return reason === "withdrawal_waiting" ? `${why} ${remedy} An extension clears the deferred unban.` : `${why} ${remedy}`
}

/** The list and older controllers only have the next deadline. */
type Rule = AttackRule & Partial<DetailedRule>

export function endingOf({ expires_at: expires, automatic_stop_at: stop = expires, renewal_blocked_reason: reason }: Rule, dryRun: boolean, capped?: boolean) {
  return {
    at: stop,
    isExtended: !reason && Date.parse(stop) > Date.parse(expires),
    note: reason ? advice(reason, dryRun, capped) : null,
  }
}

/** Sort by the automatic stop so each extension leaves the order alone. */
export const byStop = (a: Rule, b: Rule) =>
  Date.parse(a.automatic_stop_at ?? a.expires_at) - Date.parse(b.automatic_stop_at ?? b.expires_at) || a.mitigation_id.localeCompare(b.mitigation_id)
