import { EVENT_OUTCOMES, eventDirection, type Attack, type Event, type EventOutcome } from "./api"
import type { Tone } from "./rule-row"

// What a report of a detector says, and what came of it, in the words of the lists and the details.

export interface Outcome {
  /** In a list and in the filter. */
  label: string
  tone: Tone
  /** In the details. */
  sentence: string
}

/**
 * A rule that was added is no proof that the speaker or a router has it, so
 * nothing here is shown as good. The rule itself has its state.
 */
export const OUTCOMES: Record<EventOutcome, Outcome> = {
  mitigated: { label: "Rule added", tone: "muted", sentence: "A rule was added for this attack." },
  extended: { label: "Rule extended", tone: "muted", sentence: "The rule for this attack was extended." },
  covered: { label: "Already blackholed", tone: "muted", sentence: "A blackhole with transit providers covers the address already. Its end did not change." },
  dry_run: { label: "Dry run", tone: "muted", sentence: "The rule was only simulated." },
  guardrail_rejected: { label: "Refused by a limit", tone: "bad", sentence: "A limit refused every rule for this attack." },
  safelisted: { label: "Protected address", tone: "warn", sentence: "The address is protected, so it gets no rule." },
  no_playbook: { label: "No playbook matches", tone: "warn", sentence: "No playbook has a rule for this attack." },
  not_owned: { label: "Not a customer address", tone: "warn", sentence: "The address belongs to no customer, so it gets no rule." },
  outgoing_only: { label: "Outgoing attack", tone: "warn", sentence: "The address sends this attack. It got no rule on purpose." },
  awaiting_corroboration: { label: "Waiting for detectors", tone: "muted", sentence: "This report alone was not enough for a rule." },
  conflict: { label: "Conflicts with a rule", tone: "bad", sentence: "Another rule or a simulation holds this traffic." },
  failed: { label: "Failed", tone: "bad", sentence: "The report was stored, but the rest of it failed." },
  withdrawn: { label: "Rule withdrawn", tone: "muted", sentence: "The detector ended the attack, and its rule was withdrawn." },
  no_active_mitigation: { label: "Nothing to withdraw", tone: "muted", sentence: "The detector ended the attack. No matching rule was withdrawn." },
  attack_already_ended: { label: "Attack already ended", tone: "muted", sentence: "The attack had already ended, so this report added no rule." },
  unban_deferred: { label: "Withdrawal held back", tone: "muted", sentence: "The detector ended the attack. The rule stays until its hold is over." },
  rule_kept: { label: "Rule kept", tone: "muted", sentence: "The detector ended the attack. Its rule stays, mostly because another attack still needs it." },
  paused: { label: "Automation was paused", tone: "warn", sentence: "Automation was paused, so this report changed nothing." },
  not_recorded: { label: "Outcome not recorded", tone: "muted", sentence: "What came of this report was not recorded." },
}

/** Every outcome that needs a look, as one choice of the filter. */
export const REFUSED_OUTCOMES = "guardrail_rejected,safelisted,conflict,failed"

/** An outcome that this dashboard does not know reads as not recorded. */
export function outcomeOf({ outcome, port_coverage: coverage }: Pick<Event, "outcome" | "port_coverage">): Outcome {
  const known = EVENT_OUTCOMES.find((value) => value === outcome) ?? "not_recorded"
  const found = OUTCOMES[known]

  if (!coverage) return found
  const { omitted, refused, unknown, port_zero_reported: hasPortZero = false } = coverage
  // With an answer lost, nobody knows about every rule.
  const lost = known === "guardrail_rejected" ? "A limit refused at least one rule for this attack." : found.sentence
  const isMade = known === "mitigated" || known === "extended" || known === "covered" || known === "dry_run"

  return isMade && omitted.length + refused.length > 0 ? { ...found, label: `${found.label}, not for all ports`, tone: "warn" }
    : unknown.length > 0 ? { ...found, label: `${found.label}, ports unknown`, sentence: lost }
      : isMade && hasPortZero ? { ...found, label: `${found.label}, not for port 0`, tone: "warn" } : found
}

const ATTACK_ENDS = new Map([
  ["unban", "The detector ended this attack."],
  ["withdrawal", "This attack ended when a person withdrew its last rule."],
  ["safelist", "This attack ended when its address was protected."],
  ["setting", "This attack ended when reports_end changed for its detector."],
  ["max_age", "This attack reached the maximum age. The detector sent no end."],
  ["mode", "This attack ended when the controller restarted in the other mode."],
])

/** The state of an attack now. A live rule is no proof of enforcement, so nothing here is shown as good. */
export function attackOf({ state, coverage, ended_by: end }: Attack): Outcome {
  if (state === "ended") return { label: "Attack ended", tone: "muted", sentence: ATTACK_ENDS.get(end ?? "") ?? "This attack ended." }

  switch (coverage) {
    case "all":
      return { label: "Attack open", tone: "muted", sentence: "This attack is still open, and all its rules are live." }
    case "some":
      return { label: "Attack open, rules missing", tone: "warn", sentence: "This attack is still open, and some of its rules are missing." }
    case "none":
      return { label: "Attack open, no rule", tone: "bad", sentence: "This attack is still open and has no live rule." }
    default:
      return { label: "Attack open, rule unknown", tone: "bad", sentence: "This attack is still open, and it is not known whether it has a rule." }
  }
}

export interface ReportedRate {
  bps: number | null
  pps: number | null
  isOutgoing: boolean
}

/** What the history of an address has too, which leaves out what came of a report. */
export type ReportFacts = Pick<Event, "bps" | "pps"> & Partial<Pick<Event, "action" | "raw_details">>

/** The rate that the report is about: what the address sends, or what it receives. */
export function rateOf(event: ReportFacts): ReportedRate {
  const direction = eventDirection(event)

  return direction?.direction === "outgoing" && (direction.bps !== null || direction.pps !== null)
    ? { bps: direction.bps, pps: direction.pps, isOutgoing: true }
    : { bps: event.bps, pps: event.pps, isOutgoing: false }
}

export const REPORT_CSV = [
  "event_id", "event_timestamp", "ingested_at", "source", "victim_ip", "vector", "bps", "pps", "confidence", "outcome", "outcome_reason",
  "action", "direction", "outgoing_bps", "outgoing_pps",
]

export function reportCsvRow(event: Event): string[] {
  const direction = eventDirection(event)

  return [
    event.event_id, event.event_timestamp, event.ingested_at, event.source, event.victim_ip, event.vector,
    String(event.bps ?? ""), String(event.pps ?? ""), String(event.confidence ?? ""), event.outcome ?? "not_recorded", event.outcome_reason ?? "",
    event.action, direction?.direction ?? "", String(direction?.bps ?? ""), String(direction?.pps ?? ""),
  ]
}
