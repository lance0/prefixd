import type { ConfigPlaybook, ObservedRule, ObservedVersion, PlaybookRule, PlaybookStep } from "./api"
import { formatBps, formatFloor } from "./format"
import { vectorName } from "./rule-row"

// What a playbook says, in the words of the list, the details and the editor.

type Match = ConfigPlaybook["match"]

/** The test names an action as any text. */
type Step = Pick<PlaybookStep, "rate_bps" | "rules" | "ttl_seconds"> & { action?: string | null }

/** The page with this playbook open. */
export const playbookHref = (name: string) => `/config?id=${encodeURIComponent(name)}`

/** "10 min", "1 h 30 min", "45 s". Exact, unlike the time that a rule has left. */
export function secondsWords(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "an unknown time"
  const whole = Math.round(seconds)
  const parts = [[Math.floor(whole / 86_400), "d"], [Math.floor(whole / 3600) % 24, "h"], [Math.floor(whole / 60) % 60, "min"], [whole % 60, "s"]] as const

  return parts.flatMap(([count, unit]) => (count > 0 ? [`${count}\u00a0${unit}`] : [])).join(" ") || "0\u00a0s"
}

/** "of 5 Gbps and 1M pps or more", or null for any size. */
export function sizeWords({ min_bps: bps, min_pps: pps }: Match): string | null {
  const floors = [...(bps === undefined ? [] : [formatFloor(bps, false)]), ...(pps === undefined ? [] : [formatFloor(pps, true)])]

  return floors.length === 0 ? null : `of ${floors.join(" and ")} or more`
}

/** Which reports it answers, in one line. `names` has the names of customers and services by ID. */
export function whenWords(match: Match, names: ReadonlyMap<string, string>): string {
  const { customer_id: customer, service_id: service } = match
  const what = [vectorName(match.vector), match.scope === "prefix" ? "on a network" : "", sizeWords(match) ?? ""]
  const whose = [customer && (names.get(customer) ?? customer), service && (names.get(`${customer} ${service}`) ?? service)]

  return [
    what.filter(Boolean).join(" "),
    match.source ? `reported by ${match.source}` : "",
    whose.some(Boolean) ? `for ${whose.filter(Boolean).join(", ")}` : "",
    match.require_top_ports ? "with known ports" : "",
  ].filter(Boolean).join(", ")
}

function actionWords(action: string | null | undefined, rate: number | null | undefined): string {
  switch (action) {
    case "police":
      return rate == null ? "limit" : `limit to ${formatBps(rate)}`
    case "discard":
      return "drop"
    case "blackhole":
      return "blackhole the address"
    default:
      return "no action"
  }
}

/** What a step does to the traffic, without its time: "limit to 50 Mbps", or for several rules "drop, limit to 5 Mbps". */
export function stepWords({ action, rate_bps: rate, rules }: Omit<Step, "ttl_seconds">): string {
  if (!rules?.length) return actionWords(action, rate)

  return [...new Set(rules.map((rule) => actionWords(rule.action, rule.rate_bps)))].join(", ")
}

/** What the playbook does, or would do while it only observes. prefixd runs only the first step. */
export function thenWords({ steps, mode }: { steps: Step[]; mode?: ConfigPlaybook["mode"] }): string {
  const [first] = steps

  if (!first) return "Nothing"
  const words = `${stepWords(first)} for ${secondsWords(first.ttl_seconds)}`

  return mode === "observe" ? `Would ${words}` : words.charAt(0).toUpperCase() + words.slice(1)
}

/** One rule of a step with several: "UDP from the reported source ports, later fragments: drop". */
export function partWords({ match, action, rate_bps: rate }: PlaybookRule): string {
  const { src_ports: ports, fragment, packet_length: length } = match ?? {}

  const parts = [
    ports === "from_event" ? "UDP from the reported reflector ports" : Array.isArray(ports) ? `UDP from port ${ports.join(", ")}` : "UDP",
    ...(fragment === "non_first" ? ["later fragments"] : []),
    ...(length ? [`packets of ${length.min} to ${length.max} bytes`] : []),
  ]

  return `${parts.join(", ")}: ${actionWords(action, rate)}`
}

/* What an observing playbook would have done --------------------------------- */

const REASONS = new Map([
  ["safelisted", "The address is protected"], ["quota_exceeded", "Too many rules at once"], ["new_mitigation_rate_exceeded", "Too many new rules in a minute"],
  ["prefix_length_violation", "The network is too large or too small"], ["too_many_ports", "Too many ports"], ["too_many_source_ports", "Too many source ports"],
  ["no_allowed_ports", "The service allows none of the ports"], ["destination_ports_required", "No destination ports were reported"],
  ["ttl_out_of_bounds", "Its time is outside the limits"], ["not_owned", "Not a customer address"], ["blackhole_disabled", "Blackholing is off"],
  ["blackhole_source_not_allowed", "This detector may not blackhole"], ["lifetime_cap_exceeded", "The rule would get too old"],
  ["attack_age_exceeded", "The rule would outlast the maximum attack age"],
  ["conflict_active_mitigation", "Another rule holds this traffic"], ["conflict_pair_overlap", "Another rule holds this traffic"],
  ["storage_unavailable", "The database did not answer"], ["validation_failed", "The rule is not valid"],
])

/** A code of the controller as a reason. One without its own words is shown as it is. */
export const reasonWords = (code: string) => REASONS.get(code) ?? code.replaceAll("_", " ").replace(/^./, (first) => first.toUpperCase())

const NOT_CHECKED = new Map([
  ["blackhole_quotas", "The limits for blackholes"],
  ["quotas_across_observed_events", "The limits for many rules together"],
  ["scrubber_diversions", "Whether the traffic was sent to a scrubber"],
  ["group_corroboration_already_met", "That detectors agreed earlier in the same attack"],
  ["group_evidence_of_refused_events", "Other detectors, when the report itself was refused"],
  ["signal_groups_over_1000_signals", "Attacks with more than 1,000 reports"],
  ["smaller_rule_renewals", "A smaller rule that stays while a larger one waits"],
  ["pauses_between_rules", "A pause of automation between two rules"],
  ["rule_end_after_unban", "Whether the rule ended with the attack"],
  ["speaker", "Whether the speaker takes the rule"], ["router", "Whether routers apply it"],
  ["max_lifetime_across_repeats", "The longest time that a repeated rule may have"],
  ["started_before_window", "Rules that began before this time"],
])

export const notCheckedWords = (code: string) => NOT_CHECKED.get(code) ?? reasonWords(code)

/**
 * How many reports the version would have answered. The controller counts them by what
 * really came of them. Only a report that failed can be tried again, so only then can
 * one be counted twice.
 */
export function answeredBy({ events, real_outcomes: outcomes }: Pick<ObservedVersion, "events" | "real_outcomes">): { count: number; isExact: boolean } {
  const counts = Object.values(outcomes)
  const sum = counts.reduce((total, count) => total + count, 0)

  return { count: Math.min(sum, events), isExact: !("failed" in outcomes) || counts.length === 1 }
}

/**
 * The policy that observes under this name now, and what was recorded for others. Null: nothing for it in this time.
 * A version counts as observing when any playbook has its policy, so with two of them nobody knows which one it is.
 */
export function versionsOf({ playbooks, observing_without_records: without }: { playbooks: ObservedVersion[]; observing_without_records: string[] }, name: string): { current: ObservedVersion | null; others: ObservedVersion[]; isUnclear: boolean } {
  const observing = without.includes(name) ? [] : playbooks.filter((version) => version.observing)
  const current = observing.length === 1 ? observing[0] : null

  return { current, others: playbooks.filter((version) => version !== current), isUnclear: observing.length > 1 }
}

export interface ObservedGroup {
  key: string
  /** The newest record, which the words are about. */
  newest: ObservedRule
  reports: number
}

/** The records of one policy by rule and what would have come of it, the newest first. A detector that repeats its report makes one record each time. */
export function groupRecords(records: ObservedRule[], hash: string): ObservedGroup[] {
  const own = records.filter((record) => record.playbook_hash === hash)
  const byRule = Map.groupBy(own, (record) => `${record.victim_ip} ${record.scope_hash} ${observedWords(record)} ${record.code ?? ""}`)

  return Array.from(byRule, ([key, same]) => ({ key, newest: same[0], reports: new Set(same.map(({ event_id: id }) => id)).size }))
}

/** What would have come of one report. An extended rule keeps its own action and rate. */
export function observedWords(record: Pick<ObservedRule, "result" | "action_type" | "rate_bps" | "effect" | "effective_action_type" | "effective_rate_bps">): string {
  const { result, action_type: action, rate_bps: rate } = record

  switch (result) {
    case "would_apply":
      if (record.effect === "extend") return `Would have extended a rule${record.effective_action_type ? `: ${actionWords(record.effective_action_type, record.effective_rate_bps)}` : ""}`

      if (record.effect === "covered") return "Would have changed nothing: a blackhole with transit providers covers the address already"

      return action === "police" && rate !== null ? `Would have limited it to ${formatBps(rate)}`
        : action === "discard" ? "Would have dropped it" : action === "blackhole" ? "Would have blackholed the address" : "Would have made a rule"
    case "refused":
      return "Its rule would have been refused"
    case "awaiting_corroboration":
      return "Would have waited for another detector"
    case "not_evaluated":
      return "Was not evaluated"
  }
}
