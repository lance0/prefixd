import { observedRung, type LadderSpeakerEvidence, type SpeakerInventoryEvidence } from "@/components/dashboard/evidence-ladder"
import { liveMitigationStatus, type HealthResponse, type Mitigation, type WithdrawalPending } from "./api"
import { STALE_AFTER_MS, type FreshnessState } from "./freshness"
import { durationWords } from "./rule-words"

/** Where a rule stands. Listed in the order they are checked; the first match decides the row. */
export type RuleStateId =
  | "stale"
  | "still_in_speaker" | "removal_overdue" | "withdrawing"
  | "ended" | "not_active"
  | "not_acknowledged" | "withdrawal_unknown" | "simulated" | "origin_unknown"
  | "end_unreadable" | "time_up" | "not_removed"
  | "missing" | "not_exported"
  | "checking" | "speaker_unreadable" | "unsupported" | "other_location" | "blackhole"
  | "held"

export type RuleGroup = "stale" | "needs_you" | "withdrawing" | "not_confirmed" | "held" | "simulated" | "ended"

export type RuleLine = "held" | "broken" | "quiet" | "none"

export interface RuleState {
  id: RuleStateId
  group: RuleGroup
  /** "none" whenever the end is unknown or has passed: a shrinking line says "we know". */
  line: RuleLine
  /** The bold part of the second line. */
  problem: string | null
  /** The rest of the second line: what to know or do. */
  detail: string | null
}

export interface RuleStateContext {
  speakerEvidence: LadderSpeakerEvidence
  /** The last health detail, also when its refresh failed; undefined before the first. */
  health: HealthResponse | undefined
  /** `health` could not be read again. A problem it named stays, because no news is not good news, but it says that it is old. */
  healthIsOld?: boolean
  /**
   * `page` alone is not enough: it counts any answer from the controller, so a
   * rule list that keeps failing beside a working health read still looks live.
   */
  freshness: { page: FreshnessState; rowsAgeMs: number | null }
  /** Controller time, from `controllerNow`. */
  now: number
  formatTime: (value: string) => string
}

/**
 * How long a removal may stay unconfirmed before it needs a person. The same
 * 120 s as the withdrawal signal in src/scheduler/operations.rs; keep them in step.
 */
export const REMOVAL_OVERDUE_MS = 120_000

/** Two missed 30 s polls and some room. An older read proves neither that a rule is held nor that it is missing. */
export const SPEAKER_READ_MAX_AGE_MS = 75_000

const NOTHING_SENT = "Added in dry run; nothing was sent."
const ASSUME_ARRIVING = "Assume the traffic still arrives."

export function rowsAreStale({ page, rowsAgeMs }: RuleStateContext["freshness"]): boolean {
  return page === "stale" || page === "offline" || rowsAgeMs === null || rowsAgeMs > STALE_AFTER_MS
}

function sentences(...parts: (string | null)[]): string {
  return parts.filter((part) => part !== null).join(" ")
}

function pendingState(mitigation: Mitigation, pending: WithdrawalPending, context: RuleStateContext): RuleState {
  const { speakerEvidence: { controllerPop }, health, now, formatTime } = context
  const requestedAt = Date.parse(pending.requested_at)
  const age = now - requestedAt
  const simulated = mitigation.origin_mode === "dry-run"
  const requested = `Removal requested at ${formatTime(pending.requested_at)}.`
  // Nothing was sent for a simulated rule, so nothing can remain on a router.
  const risk = simulated ? NOTHING_SENT : "The rule may still be active on the router until the deletion is confirmed."

  if (age < REMOVAL_OVERDUE_MS) {
    // The expiry pass records itself as the actor; no person withdrew that rule.
    const who = pending.actor === "scheduler" ? "Its time ran out." : pending.actor ? `Removal requested by ${pending.actor}.` : requested

    return { id: "withdrawing", group: "withdrawing", line: "none", problem: "Removal not confirmed.", detail: sentences(who, risk) }
  }

  // complete_request in src/domain/withdrawal.rs refuses a speaker delete in dry run.
  const stuck = health?.mode === "dry-run" && !simulated ? "This controller is in dry run and does not retry it." : null
  const retries = health?.mode === "enforced" && health.status !== "standby" && mitigation.pop === controllerPop

  // Only a read that began after the request can show that the rule outlived it.
  if (seenInSpeaker(mitigation, context) === "confirmed" && Date.parse(evidenceReadAt(mitigation, context) ?? "") > requestedAt) {
    const end = Date.parse(mitigation.expires_at)

    return {
      id: "still_in_speaker",
      group: "needs_you",
      line: "none",
      problem: end <= requestedAt
        ? `Still in the speaker, ${durationWords(now - end)} past its end.`
        : `Still in the speaker, ${durationWords(age)} after its removal was requested.`,
      detail: sentences(requested, stuck ?? (retries ? "prefixd keeps trying." : null)),
    }
  }

  return {
    id: "removal_overdue",
    group: "needs_you",
    line: "none",
    problem: Number.isFinite(age) ? `Removal not confirmed for ${durationWords(age)}.` : "Removal not confirmed.",
    detail: sentences(risk, stuck),
  }
}

function speakerReadIsOld({ speakerEvidence: { speaker }, now }: RuleStateContext): boolean {
  return speaker.state === "ready" && !(now - Date.parse(speaker.read_at) <= SPEAKER_READ_MAX_AGE_MS)
}

/** The speaker read for the ladder, which then says "not yet" for a rule that the read cannot speak for. */
export function currentSpeaker(context: RuleStateContext): SpeakerInventoryEvidence {
  const { speaker, coversRule } = context.speakerEvidence

  if (speaker.state !== "ready") return speaker

  return { ...speaker, covers: speakerReadIsOld(context) ? () => false : coversRule }
}

/** The state of the ladder's "Seen" rung. */
export function seenInSpeaker(mitigation: Mitigation, context: RuleStateContext) {
  return observedRung(mitigation, currentSpeaker(context), context.speakerEvidence.controllerPop).state
}

type NotChecked = { id: "unsupported" | "other_location" | "blackhole"; why: string }

/** Why the speaker list says nothing about a live enforced rule. */
export function notChecked(mitigation: Mitigation, { speakerEvidence: { speaker, controllerPop } }: RuleStateContext): NotChecked {
  if (speaker.state === "unsupported") return { id: "unsupported", why: "This speaker does not list its rules." }

  if (mitigation.pop !== controllerPop) {
    return {
      id: "other_location",
      why: controllerPop ? `This rule belongs to location ${mitigation.pop}.` : "The location of this controller is not known.",
    }
  }

  return { id: "blackhole", why: "The speaker list does not include blackholes." }
}

/** When the read behind the ladder's "Seen" rung was made. A blackhole has its own, on the rule page only. */
export function evidenceReadAt(mitigation: Mitigation, { speakerEvidence: { speaker, lastReadAt } }: RuleStateContext): string | null {
  if (mitigation.action_type === "blackhole") return mitigation.export_evidence?.observed_at ?? null

  return speaker.state === "ready" ? speaker.read_at : lastReadAt ?? null
}

function exportSummary(mitigation: Mitigation, health: HealthResponse | undefined) {
  return mitigation.action_type === "blackhole" ? health?.speaker?.blackhole_exports : health?.speaker?.flowspec_exports
}

/**
 * Whether a peer session changed since the last export read. A rule's own
 * evidence does not notice that; health does, but only for the whole family, so
 * no rule of the family can use the read then, for good news or for bad.
 */
export function exportIsEarlier(mitigation: Mitigation, health: HealthResponse | undefined): boolean {
  return exportSummary(mitigation, health)?.historical === true
}

function isUnexported(mitigation: Mitigation, health: HealthResponse | undefined): boolean {
  if (exportIsEarlier(mitigation, health)) return false
  const own = mitigation.export_evidence

  // The rule page also has the rule's own evidence, from the same reconciliation pass.
  if (own?.status === "observed" && !own.historical && own.warning) return true

  return Boolean(exportSummary(mitigation, health)?.unexported.some((rule) => rule.mitigation_id === mitigation.mitigation_id))
}

/** States from the speaker and export reads, for a live enforced rule that should be in the speaker now. */
function evidenceStates(mitigation: Mitigation, context: RuleStateContext): RuleState[] {
  const { health, now, formatTime } = context
  const seen = seenInSpeaker(mitigation, context)
  const readAt = evidenceReadAt(mitigation, context)
  const found: RuleState[] = []

  const unconfirmed = (id: RuleStateId, problem: string | null, detail: string) => {
    found.push({ id, group: "not_confirmed", line: "quiet", problem, detail })
  }

  if (seen === "failed") {
    found.push({
      id: "missing", group: "needs_you", line: "broken",
      problem: "Missing from the speaker.",
      detail: sentences(readAt === null ? null : `Not in the read at ${formatTime(readAt)}.`, ASSUME_ARRIVING),
    })
  }

  if (isUnexported(mitigation, health)) {
    found.push({
      id: "not_exported", group: "needs_you", line: "broken",
      problem: "Not exported to any peer.",
      detail: sentences(
        seen === "confirmed" ? "The speaker holds it." : null,
        context.healthIsOld ? "This is from an earlier read; the export state could not be read again." : null,
        ASSUME_ARRIVING,
      ),
    })
  }

  if (seen === "not_yet" && speakerReadIsOld(context) && readAt !== null) {
    unconfirmed("checking", null, `Checking the speaker. Last read ${formatTime(readAt)}.`)
  } else if (seen === "not_yet") {
    unconfirmed("checking", null, `Checking the speaker. Added ${durationWords(now - Date.parse(mitigation.created_at))} ago.`)
  } else if (seen === "unknown") {
    unconfirmed("speaker_unreadable", "The speaker could not be read.", sentences(
      readAt === null ? "No earlier read is known." : `Last read ${formatTime(readAt)}.`,
      "The rule may still be active.",
    ))
  } else if (seen === "not_reported") {
    const { id, why } = notChecked(mitigation, context)
    unconfirmed(id, null, id === "blackhole" ? `Not checked here. ${why} Open the rule for details.` : `Not checked. ${why}`)
  } else if (seen !== "failed") {
    seen satisfies "confirmed"
  }

  // Confirmed is the only evidence for this group. A new ladder state must fail
  // the type check here until it has its own branch above.
  if (found.length === 0) found.push({ id: "held", group: "held", line: "held", problem: null, detail: null })

  return found
}

function liveStates(mitigation: Mitigation, context: RuleStateContext): RuleState[] {
  const { now } = context
  const found: RuleState[] = []

  const unconfirmed = (id: RuleStateId, problem: string, detail: string) => {
    found.push({ id, group: "not_confirmed", line: "quiet", problem, detail })
  }

  const pending = mitigation.withdrawal_pending
  const simulated = mitigation.origin_mode === "dry-run"
  const end = Date.parse(mitigation.expires_at)

  if (pending) found.push(pendingState(mitigation, pending, context))

  // Only a creation response has this outcome, and it never reports the withdrawal
  // state, so this must come before the unknown withdrawal state to be seen at all.
  if (mitigation.announcement_outcome === "unconfirmed") {
    unconfirmed("not_acknowledged", "Saved; speaker acceptance not confirmed.", "This is not proof of success or failure.")
  }

  if (pending === undefined) {
    unconfirmed("withdrawal_unknown", "Withdrawal state unknown.", "The controller did not report it.")
  }

  if (simulated && !pending) found.push({ id: "simulated", group: "simulated", line: "quiet", problem: null, detail: null })

  if (!simulated && mitigation.origin_mode !== "enforced") {
    unconfirmed("origin_unknown", "Origin unknown.", "This rule may have been a simulation.")
  }

  // A rule on its way out is not expected in the speaker or at a peer.
  if (pending) return found

  if (!Number.isFinite(end)) {
    unconfirmed("end_unreadable", "The end time cannot be read.", "The rule may not end by itself.")
  } else if (end <= now) {
    // Without a pending removal only a person can end this rule now. An unknown
    // withdrawal state is already the first state, and says less.
    if (pending === null && !simulated && now - end >= REMOVAL_OVERDUE_MS) {
      found.push({ id: "not_removed", group: "needs_you", line: "none", problem: "Time is up, but nothing is removing it.", detail: "The rule may still be active." })
    } else {
      unconfirmed("time_up", "Time is up.", simulated ? NOTHING_SENT : "Removal is not confirmed yet.")
    }

    return found
  }

  if (mitigation.origin_mode !== "enforced") return found

  const evidence = evidenceStates(mitigation, context)

  // Being held does not answer an open question from above.
  return found.length > 0 ? [...found, ...evidence.filter((state) => state.id !== "held")] : evidence
}

/** Every state that applies, most important first. The rule page shows them all. */
export function ruleStates(mitigation: Mitigation, context: RuleStateContext): RuleState[] {
  const pending = mitigation.withdrawal_pending

  if (rowsAreStale(context.freshness)) {
    return [{ id: "stale", group: "stale", line: "none", problem: pending ? "Removal not confirmed." : null, detail: null }]
  }

  if (!liveMitigationStatus(mitigation.status) && pending === null) {
    const { status } = mitigation

    return status === "expired" || status === "withdrawn"
      ? [{ id: "ended", group: "ended", line: "none", problem: null, detail: null }]
      : [{ id: "not_active", group: "not_confirmed", line: "none", problem: "Not active.", detail: `The stored status is ${status}.` }]
  }

  const end = Date.parse(mitigation.expires_at)
  const states = liveStates(mitigation, context)

  return end > context.now ? states : states.map((state) => ({ ...state, line: "none" }))
}

/** What the row says: the first match. */
export function ruleState(mitigation: Mitigation, context: RuleStateContext): RuleState {
  return ruleStates(mitigation, context)[0]
}

export interface HeldNote {
  text: string
  /** Shown in the waiting color: the export state is not known, or not good. */
  uncertain: boolean
}

/** The note of the held group. "No problem" needs a complete current export read. */
export function heldNote(health: HealthResponse | undefined, healthIsCurrent: boolean): HeldNote {
  const speaker = health?.speaker
  const exports = speaker?.flowspec_exports

  if (healthIsCurrent && speaker?.capabilities.flowspec_export === false) {
    return { text: "This speaker does not report exports. Routers do not report whether they apply a rule.", uncertain: false }
  }

  if (!healthIsCurrent || !exports || exports.historical || exports.errors > 0) {
    return { text: "Export state could not be read.", uncertain: true }
  }

  if (exports.observed_at === null) return { text: "Export state has not been read yet.", uncertain: true }

  // These rules are in no unexported list, so "no problem" would be wrong.
  if (exports.no_local_route > 0) {
    const count = exports.no_local_route

    return { text: `The last export read found ${count} rule${count === 1 ? "" : "s"} missing from the speaker.`, uncertain: true }
  }

  return { text: "No export problem reported. Routers do not report whether they apply a rule.", uncertain: false }
}

/** Said once above the rows when at least this many rows share a problem. */
const SHARED_PROBLEM_ROWS = 4

const SHARED_PROBLEM = new Map<RuleStateId, { heading: string; note: string | null }>([
  ["still_in_speaker", { heading: "are still in the speaker after their removal was requested", note: null }],
  ["removal_overdue", { heading: "have waited 2 minutes or more for a confirmed removal", note: "The rules may still be active on the router until the deletion is confirmed." }],
  ["withdrawing", { heading: "have a removal that is not confirmed", note: "The rules may still be active on the router until the deletion is confirmed." }],
  ["not_acknowledged", { heading: "are saved, but the speaker did not confirm that it accepted them", note: "This is not proof of success or failure." }],
  ["withdrawal_unknown", { heading: "have an unknown withdrawal state", note: "The controller did not report it." }],
  ["origin_unknown", { heading: "have an unknown origin", note: "These rules may have been simulations." }],
  ["end_unreadable", { heading: "have an end time that cannot be read", note: "These rules may not end by themselves." }],
  ["time_up", { heading: "have reached their end", note: "Removal is not confirmed yet." }],
  ["not_removed", { heading: "have reached their end, but nothing is removing them", note: "The rules may still be active." }],
  ["missing", { heading: "are missing from the speaker", note: ASSUME_ARRIVING }],
  ["not_exported", { heading: "are not exported to any peer", note: ASSUME_ARRIVING }],
  ["checking", { heading: "are being checked against the speaker", note: null }],
  ["speaker_unreadable", { heading: "are not confirmed: the speaker could not be read", note: "The rules may still be active." }],
  ["unsupported", { heading: "are not checked", note: "This speaker does not list its rules." }],
  ["other_location", { heading: "are not checked: they belong to another or an unknown location", note: null }],
  ["blackhole", { heading: "are blackholes and are not checked here", note: "The speaker list does not include blackholes. Open a rule for details." }],
])

export interface RuleSection<T> {
  id: RuleStateId | null
  /** Set when the rows share one problem; they then leave out their own second line. */
  heading: string | null
  note: string | null
  rows: T[]
}

/** Split one group's rows, in their given order, so a problem on many rows is said once. */
export function ruleSections<T extends { state: RuleState }>(rows: T[]): RuleSection<T>[] {
  const byState = new Map<RuleStateId, T[]>()

  for (const row of rows) {
    const same = byState.get(row.state.id)

    if (same) same.push(row)
    else byState.set(row.state.id, [row])
  }

  const sharedProblem = (id: RuleStateId) => (byState.get(id)?.length ?? 0) >= SHARED_PROBLEM_ROWS ? SHARED_PROBLEM.get(id) : undefined
  const single = rows.filter((row) => !sharedProblem(row.state.id))
  const sections: RuleSection<T>[] = single.length > 0 ? [{ id: null, heading: null, note: null, rows: single }] : []

  for (const [id, shared] of byState) {
    const problem = sharedProblem(id)

    if (!problem) continue
    const { heading, note } = problem
    sections.push({ id, heading: `${shared.length} rules ${heading}`, note, rows: shared })
  }

  return sections
}
