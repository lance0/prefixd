import type { Event, EventOutcome, Mitigation, SignalGroup } from "./api"
import type { CorroborationRequirement } from "./corroboration"
import type { RuleGroup } from "./rule-state"

/** A detector decided this rule. Rows from before decisions were stored have only the group. */
export function madeByDetector(mitigation: Pick<Mitigation, "policy_decision" | "correlation">): boolean {
  return Boolean(mitigation.policy_decision || mitigation.correlation)
}

export interface WaitingAttack {
  /** What is missing. */
  problem: string
  detail: string
}

function sameAttack(a: { victim_ip: string; vector: string }, b: { victim_ip: string; vector: string }): boolean {
  return a.victim_ip === b.victim_ip && a.vector === b.vector
}

const NUMBER_WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"]

function countWords(count: number): string {
  return NUMBER_WORDS[count] ?? String(count)
}

function waitingWords(group: SignalGroup, requirement: CorroborationRequirement, latest: Event | undefined): WaitingAttack {
  const reported = group.source_count === 1 && latest
    ? `Only ${latest.source} has reported it.`
    : `${countWords(group.source_count)} detector${group.source_count === 1 ? " has" : "s have"} reported it.`

  if (requirement.kind !== "known") {
    return { problem: "Waiting for another detector.", detail: `The number needed is not known here. ${reported}` }
  }

  const { minSources, confidenceThreshold } = requirement
  const missing = minSources - group.source_count
  const tooUnsure = group.derived_confidence < confidenceThreshold

  const confidence = tooUnsure
    ? `The confidence is ${group.derived_confidence.toFixed(2)}; this playbook needs ${confidenceThreshold.toFixed(2)}.`
    : null

  if (missing > 0) {
    const problem = missing > 1
      ? `Waiting for ${missing} more detectors.`
      : minSources === 2 ? "Waiting for a second detector." : "Waiting for one more detector."

    return { problem, detail: [`This playbook needs ${minSources}.`, reported, confidence].filter(Boolean).join(" ") }
  }

  if (confidence) return { problem: "Waiting for more confidence.", detail: `${confidence} ${reported}` }

  return { problem: "Waiting for the next report.", detail: `This attack meets what the playbook needs now. ${reported}` }
}

/**
 * An attack that has no rule because its playbook wants more detectors, or null.
 * The controller never judges a closed group or one past its window again, and
 * with correlation off nothing waits. A group whose latest report had another
 * outcome is held up by that, not by a missing detector.
 *
 * `events` are the loaded reports, `liveRules` the active ones: a new group can
 * open for an attack that still has its earlier rule, so that is not "no rule yet".
 */
export function waitingAttack(
  group: SignalGroup,
  { requirement, events, liveRules, now }: {
    requirement: CorroborationRequirement
    events: Event[]
    liveRules: Pick<Mitigation, "victim_ip" | "vector">[]
    now: number
  },
): WaitingAttack | null {
  if (group.status !== "open" || group.corroboration_met || !(Date.parse(group.window_expires_at) > now)) return null

  if (requirement.kind === "correlation_off" || liveRules.some((rule) => sameAttack(rule, group))) return null
  const latest = latestEvent(events.filter((event) => sameAttack(event, group)))

  if (latest?.outcome && latest.outcome !== "awaiting_corroboration" && latest.outcome !== "not_recorded") return null

  return waitingWords(group, requirement, latest)
}

function latestEvent(events: Event[]): Event | undefined {
  return events.toSorted((a, b) => Date.parse(b.ingested_at) - Date.parse(a.ingested_at))[0]
}

/** Outcomes of a detector saying the attack is over, or of a report that names no result. */
const NOT_AN_ATTACK = new Set<EventOutcome>(["withdrawn", "no_active_mitigation", "unban_deferred", "not_recorded"])

/** As long as a rule usually lasts after its last report. */
const RECENT_REPORT_MS = 15 * 60_000

/**
 * Addresses that were reported recently and got no rule, for example while
 * automation is paused. Without them the page would say "No attacks reported".
 */
export function reportedWithoutRule(events: Event[], ruleAddresses: ReadonlySet<string>, now: number): Set<string> {
  const latest = new Map<string, Event>()

  for (const event of events) {
    const key = `${event.victim_ip} ${event.vector}`
    const other = latest.get(key)

    if (!other || Date.parse(event.ingested_at) > Date.parse(other.ingested_at)) latest.set(key, event)
  }

  const addresses = new Set<string>()

  for (const { victim_ip, outcome, ingested_at } of latest.values()) {
    if (!outcome || NOT_AN_ATTACK.has(outcome) || ruleAddresses.has(victim_ip)) continue

    if (now - Date.parse(ingested_at) <= RECENT_REPORT_MS) addresses.add(victim_ip)
  }

  return addresses
}

/** One line of the Now page: a live rule, or a waiting attack that has none. */
export interface NowRow {
  address: string
  detected: boolean
  group: RuleGroup
}

export type NowTitle =
  | { state: "loading" }
  | { state: "failed" }
  /** `at` is the formatted time of the last answer. */
  | { state: "stale"; at: string; rows: NowRow[] }
  | {
      state: "current"
      rows: NowRow[]
      /** From `reportedWithoutRule`. */
      withoutRule: ReadonlySet<string>
      /** False while the attack groups or reports are loading or could not be read. */
      reportsKnown: boolean
    }

function addressWords(count: number): string {
  return `${count} address${count === 1 ? "" : "es"}`
}

function needWords(rows: NowRow[], attacked: ReadonlySet<string>): string | null {
  const needing = new Set(rows.flatMap((row) => (row.group === "needs_you" ? [row.address] : [])))

  if (needing.size === 0) return null

  if (needing.size > 1 && needing.size === attacked.size && [...needing].every((address) => attacked.has(address))) {
    return `All ${needing.size} need you.`
  }

  return `${countWords(needing.size)} need${needing.size === 1 ? "s" : ""} you.`
}

/** The title of the Now page. It never says more than "reported", and never "no attacks" when that is not known. */
export function nowTitle(view: NowTitle): string {
  if (view.state === "loading") return "Loading."

  if (view.state === "failed") return "The rules could not be loaded."
  const attacked = new Set(view.rows.flatMap((row) => (row.detected && row.group !== "ended" ? [row.address] : [])))

  if (view.state === "stale") {
    return `Last known at ${view.at}. ${attacked.size > 0 ? `Attacks were reported on ${addressWords(attacked.size)}.` : "No rule from a detector was active."}`
  }

  const { rows, withoutRule, reportsKnown } = view
  const reported = new Set([...attacked, ...withoutRule])

  if (reported.size > 0) {
    const attacks = `${reported.size === 1 && reportsKnown ? "An attack is" : "Attacks"} reported on ${reportsKnown ? "" : "at least "}${addressWords(reported.size)}.`

    const missing = withoutRule.size === 0
      ? null
      : attacked.size === 0 ? "No rule was added." : `${countWords(withoutRule.size)} ${withoutRule.size === 1 ? "has" : "have"} no rule.`

    return [attacks, missing, needWords(rows, reported)].filter(Boolean).join(" ")
  }

  const none = reportsKnown ? "No attacks reported." : "Whether attacks are reported is unknown."
  const needing = rows.filter((row) => row.group === "needs_you").length

  if (needing > 0) return `${none} ${countWords(needing)} rule${needing === 1 ? " needs" : "s need"} you.`
  const manual = rows.filter((row) => row.group === "held" || row.group === "not_confirmed").length

  if (manual > 0) return `${none} ${manual} rule${manual === 1 ? "" : "s"} added by hand ${manual === 1 ? "is" : "are"} active.`

  return none
}
