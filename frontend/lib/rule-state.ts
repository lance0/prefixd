import { speakerEvidence, type SpeakerEvidence, type SpeakerInventoryEvidence } from "@/hooks/use-speaker-evidence"
import { liveMitigationStatus, type HealthResponse, type Mitigation, type WithdrawalPending } from "./api"
import { hadTimeToAnswer, isLate, type FreshnessState } from "./freshness"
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
  speakerEvidence: SpeakerEvidence
  /** The last health detail, also when its refresh failed; undefined before the first. */
  health: HealthResponse | undefined
  /** `health` could not be read again. A problem it named stays, because no news is not good news, but it says that it is old. */
  healthIsOld?: boolean
  /**
   * `page` alone is not enough: it counts any answer from the controller, so a
   * rule list that keeps failing beside a working health read still looks live.
   */
  freshness: { page: FreshnessState; rowsAgeMs: number | null; rowsFailed?: boolean }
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

export function rowsAreStale({ page, rowsAgeMs, rowsFailed }: RuleStateContext["freshness"]): boolean {
  return page === "stale" || page === "offline" || rowsAgeMs === null || isLate(rowsAgeMs, rowsFailed)
}

/** The same evidence, for a record that is not from the read of the live rules. `isOld` is about the read that it is from. */
export function forRecord(context: RuleStateContext, isOld: boolean): RuleStateContext {
  return { ...context, freshness: { ...context.freshness, rowsAgeMs: isOld ? null : 0 } }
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
    const who = pending.actor === "scheduler" ? "It expired." : pending.actor ? `Removal requested by ${pending.actor}.` : requested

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
  return speaker.state === "ready" && !(now - Date.parse(speaker.read_at) <= SPEAKER_READ_MAX_AGE_MS) && hadTimeToAnswer()
}

/** The speaker read as evidence, which then says "not yet" for a rule that the read cannot speak for. */
export function currentSpeaker(context: RuleStateContext): SpeakerInventoryEvidence {
  const { speaker, coversRule } = context.speakerEvidence

  if (speaker.state !== "ready") return speaker

  return { ...speaker, covers: speakerReadIsOld(context) ? () => false : coversRule }
}

/**
 * Whether the speaker did not answer when it was last asked. Until it does, nothing
 * that was read before says what it holds or exports now.
 */
export function speakerIsSilent({ speakerEvidence: { failedLast }, health }: Pick<RuleStateContext, "speakerEvidence" | "health">): boolean {
  return failedLast === true || health?.gobgp.status === "error"
}

/** Whether the speaker holds the rule. */
export function seenInSpeaker(mitigation: Mitigation, context: RuleStateContext) {
  const { controllerPop } = context.speakerEvidence
  const seen = speakerEvidence(mitigation, currentSpeaker(context), controllerPop)
  const isUnsupported = mitigation.export_evidence?.status === "unsupported"

  const exports = context.health?.speaker?.blackhole_exports

  // A blackhole is in no list of the speaker, only in the export read, which is from before then.
  // Which location answers is not known after a failed health read, and that makes the export read no newer.
  // An old read of another blackhole says nothing about this one.
  return mitigation.action_type === "blackhole" && (!controllerPop || mitigation.pop === controllerPop) && !isUnsupported
    && (speakerIsSilent(context) || exportReadFailed(exports) || exports?.unexported.some((rule) => rule.mitigation_id === mitigation.mitigation_id && rule.retained !== false))
    ? "unknown" : seen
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

/** When the read behind it was made. A blackhole has its own, on the rule page only. */
export function evidenceReadAt(mitigation: Mitigation, { speakerEvidence: { speaker, lastReadAt } }: RuleStateContext): string | null {
  if (mitigation.action_type === "blackhole") return mitigation.export_evidence?.observed_at ?? null

  return speaker.state === "ready" ? speaker.read_at : lastReadAt ?? null
}

function exportSummary(mitigation: Mitigation, health: HealthResponse | undefined) {
  return mitigation.action_type === "blackhole" ? health?.speaker?.blackhole_exports : health?.speaker?.flowspec_exports
}

/** Complete failure also invalidates cached successes, which have no entry in unexported. */
export function exportReadFailed(summary: { errors: number; rules?: number; blackholes?: number } | undefined): boolean {
  return summary !== undefined && summary.errors > 0 && summary.errors >= (summary.rules ?? summary.blackholes ?? 0)
}

/** Health and rule detail refresh separately. Per-row `retained` governs listed warnings; family `historical` covers unlisted rules. */
export function exportIsEarlier(mitigation: Mitigation, context: Pick<RuleStateContext, "speakerEvidence" | "health">): boolean {
  const summary = exportSummary(mitigation, context.health)
  if (speakerIsSilent(context) || exportReadFailed(summary)) return true
  const listed = summary?.unexported.find((rule) => rule.mitigation_id === mitigation.mitigation_id)
  if (listed) return listed.retained !== false
  return summary?.historical === true
}

/** Whether no peer had the rule when its export was last read. `earlier`: that read is not from now, but nothing newer says otherwise. */
function unexportedSince(mitigation: Mitigation, context: RuleStateContext): "now" | "earlier" | null {
  const summary = exportSummary(mitigation, context.health)
  if (speakerIsSilent(context) || exportReadFailed(summary)) return null

  const listed = summary?.unexported.find((rule) => rule.mitigation_id === mitigation.mitigation_id)
  if (listed?.retained === false) return "now"
  if (summary?.historical) return null
  if (listed) return "earlier"

  const own = mitigation.export_evidence
  return own?.status === "observed" && !own.historical && own.warning ? "now" : null
}

/** States from the speaker and export reads, for a live enforced rule that should be in the speaker now. */
function evidenceStates(mitigation: Mitigation, context: RuleStateContext): RuleState[] {
  const { now, formatTime } = context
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

  const unexported = unexportedSince(mitigation, context)

  if (unexported) {
    found.push({
      id: "not_exported", group: "needs_you", line: "broken",
      problem: "Not exported to any peer.",
      detail: sentences(
        seen === "confirmed" ? "The speaker holds it." : null,
        context.healthIsOld ? "This is from an earlier read; the export state could not be read again."
          : unexported === "earlier" ? "Not every export could be read again, so this can be from an earlier read." : null,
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
      `Whether it ${exportIsEarlier(mitigation, context) || mitigation.export_evidence?.status === "error" ? "holds or exports" : "holds"} this rule is not known.`,
      readAt === null ? "No earlier read is known." : `Last read ${formatTime(readAt)}.`,
    ))
  } else if (seen === "not_reported") {
    const { id, why } = notChecked(mitigation, context)
    unconfirmed(id, null, id === "blackhole" ? `Not checked here. ${why} Open the rule for details.` : `Not checked. ${why}`)
  } else if (seen !== "failed") {
    seen satisfies "confirmed"
  }

  // Confirmed is the only evidence for this group. A new state must fail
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

/** Every state that applies, most important first. */
export function ruleStates(mitigation: Mitigation, context: RuleStateContext): RuleState[] {
  const { status, withdrawal_pending: pending } = mitigation

  // Nothing follows on this, so an old read says it as well as a new one.
  if ((status === "expired" || status === "withdrawn") && pending === null) return [{ id: "ended", group: "ended", line: "none", problem: null, detail: null }]

  if (rowsAreStale(context.freshness)) {
    return [{ id: "stale", group: "stale", line: "none", problem: pending ? "Removal not confirmed." : null, detail: null }]
  }

  if (!liveMitigationStatus(status) && pending === null) {
    return [{ id: "not_active", group: "not_confirmed", line: "none", problem: "Not active.", detail: `The stored status is ${status}.` }]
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

  if (!healthIsCurrent || !exports || exports.historical || exports.errors > 0 || health?.gobgp.status === "error") {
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
