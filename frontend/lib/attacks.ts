import { eventDirection, type Event, type EventsResponse, type Mitigation, type SignalGroup } from "./api"
import type { CorroborationRequirement } from "./corroboration"
import type { RuleGroup } from "./rule-state"

/** The loaded reports, newest first, as `/v1/events` returns them. */
export type ReportPage = Pick<EventsResponse, "events" | "has_more">

/** Whether every report that arrived since `since` is on this page. */
export function reportsCover({ events, has_more }: ReportPage, since: number): boolean {
  const oldest = events.at(-1)

  return !has_more || (oldest !== undefined && Date.parse(oldest.ingested_at) < since)
}

/** The latest report behind a rule, if it is loaded. An unban is not a report of an attack. */
export function reportOf(rule: Pick<Mitigation, "last_event_id">, events: Event[] | undefined): Event | undefined {
  return events?.find(({ event_id, action }) => event_id === rule.last_event_id && action === "ban")
}

/** Storing a report and what follows from it take one request, which is no longer than this. */
const ONE_REQUEST_MS = 5_000

/**
 * Who made a rule. The controller names only a detector's decision, so a rule
 * without one was added by hand only if the reports that could have made it are
 * loaded and none of them did.
 */
export function ruleOrigin(
  rule: Pick<Mitigation, "policy_decision" | "correlation" | "triggering_event_id" | "last_event_id" | "created_at">,
  reports: ReportPage | undefined,
): "detector" | "hand" | "unknown" {
  if (rule.policy_decision || rule.correlation) return "detector"

  if (!reports) return "unknown"

  if (reports.events.some(({ event_id }) => event_id === rule.last_event_id || event_id === rule.triggering_event_id)) return "detector"

  return reportsCover(reports, Date.parse(rule.created_at) - ONE_REQUEST_MS) ? "hand" : "unknown"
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

  if (latest?.outcome !== "awaiting_corroboration") return { problem: "Not known what this attack waits for.", detail: reported }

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
 * outcome is held up by that, not by a missing detector. Without a loaded report
 * of this group, or with one that has no outcome, the reason is not known.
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
  // The report that opens a group is stored just before the group.
  const since = Date.parse(group.created_at) - ONE_REQUEST_MS

  const [latest] = events
    .filter((event) => event.action === "ban" && sameAttack(event, group) && Date.parse(event.ingested_at) >= since)
    .toSorted((a, b) => Date.parse(b.ingested_at) - Date.parse(a.ingested_at))

  if (latest?.outcome && latest.outcome !== "awaiting_corroboration" && latest.outcome !== "not_recorded") return null

  return waitingWords(group, requirement, latest)
}

/** As long as a rule usually lasts after its last report. */
export const RECENT_REPORT_MS = 15 * 60_000

/** `AttackVector::unban_selects` in src/domain/event.rs: `unknown` ends any attack, and the UDP attacks are one family. */
function unbanSelects(unban: string, attack: string): boolean {
  const isUdp = (vector: string) => vector === "udp_flood" || vector === "udp_amplification"

  return unban === "unknown" || unban === attack || (isUdp(unban) && isUdp(attack))
}

const saysIncoming = (ban: Event | undefined) => ban !== undefined && eventDirection(ban)?.direction === "incoming"

/**
 * The reports that an unban ends. When the detector ends an outgoing attack, the controller
 * leaves a rule whose last report said incoming, so an incoming attack goes on here too.
 * `LiveRules::OutgoingUnban` in src/db/repository.rs; a report that was paused or found to be
 * outgoing only did not change the rule.
 */
function endedBy(unban: Event, open: Event[]): Set<Event> {
  const ended = open.filter((ban) => ban.source === unban.source && ban.victim_ip === unban.victim_ip && unbanSelects(unban.vector, ban.vector))

  if (eventDirection(unban)?.direction !== "outgoing") return new Set(ended)
  // The oldest come first, so the latest one stays.
  const last = new Map(ended.flatMap((ban) => (ban.outcome === "outgoing_only" || ban.outcome === "paused" ? [] : [[ban.vector, ban]])))

  return new Set(ended.filter((ban) => eventDirection(ban)?.direction === "outgoing" || !saysIncoming(last.get(ban.vector) ?? ban)))
}

/** The chart and the title ask the same about thousands of reports. */
const lastOpen = new WeakMap<Event[], { now: number; open: Event[] }>()

/**
 * The reports of attacks that a detector made in the last 15 minutes and has not
 * called off since. A report counts whatever came of it, also without a recorded
 * outcome, and only the same detector can call its own attack off. A late report
 * of an attack that had already ended does not open one.
 */
export function openReports(events: Event[], now: number): Event[] {
  const last = lastOpen.get(events)

  if (last?.now === now) return last.open

  const oldestFirst = events
    .flatMap((event) => {
      const at = Date.parse(event.ingested_at)

      return now - at <= RECENT_REPORT_MS ? [{ event, at }] : []
    })
    .toReversed()
    .toSorted((a, b) => a.at - b.at)

  let open: Event[] = []

  for (const { event } of oldestFirst) {
    if (event.action === "ban") {
      if (event.outcome !== "attack_already_ended") open.push(event)
    } else {
      const ended = endedBy(event, open)
      open = open.filter((ban) => !ended.has(ban))
    }
  }

  lastOpen.set(events, { now, open })

  return open
}

/** The controller found that the address sends the attack, so it is not attacked and gets no rule. */
export const isOutgoing = ({ outcome }: Pick<Event, "outcome">) => outcome === "outgoing_only"

export function reportedAddresses(events: Event[], now: number): Set<string> {
  return new Set(openReports(events, now).flatMap((ban) => (isOutgoing(ban) ? [] : [ban.victim_ip])))
}

export function sendingAddresses(events: Event[], now: number): Set<string> {
  return new Set(openReports(events, now).flatMap((ban) => (isOutgoing(ban) ? [ban.victim_ip] : [])))
}

const MADE_A_RULE: ReadonlySet<string> = new Set(["mitigated", "extended", "dry_run"])

/**
 * Whether the rule of a report can be missing only because the rules were read before it: the
 * report made or extended one, and arrived just before that read or after it. Both are
 * controller times.
 */
export function ruleIsDue({ outcome, ingested_at }: Pick<Event, "outcome" | "ingested_at">, rulesAskedAt: number): boolean {
  return MADE_A_RULE.has(outcome ?? "") && Date.parse(ingested_at) > rulesAskedAt - ONE_REQUEST_MS
}

/** A rule was due and did not come. What the configuration leaves out on purpose needs nobody. */
const REFUSED: ReadonlySet<string> = new Set(["failed", "guardrail_rejected", "conflict", "paused"])

/**
 * Outcomes to ask the controller for: those, and those of an unban. Not `safelisted`,
 * since protected addresses can be reported so often that nothing else fits the answer.
 */
export const REFUSED_OR_OVER = [...REFUSED, "withdrawn", "unban_deferred", "no_active_mitigation"].join(",")

/**
 * The loaded reports and the refusals as one list. A report can get another outcome under the same
 * ID, so the newer answer counts, also when that one is no refusal any more.
 */
export function mergeRefusals(reports: Event[], refusals: ReportPage & { receivedAt: number }, seenAt: (report: Event) => number): Event[] {
  const isNewer = (report: Event) => seenAt(report) > refusals.receivedAt

  const older = reports.flatMap((report) => {
    if (isNewer(report)) return []

    return REFUSED.has(report.outcome ?? "") && reportsCover(refusals, Date.parse(report.ingested_at)) ? [{ ...report, outcome: undefined }] : [report]
  })

  return [...new Map([...older, ...refusals.events, ...reports.filter(isNewer)].map((report) => [report.event_id, report])).values()]
}

/** The latest report of each open attack that was refused a rule and has none. */
export function refusedAttacks(events: Event[], liveRules: Pick<Mitigation, "victim_ip" | "vector">[], now: number): Event[] {
  // The oldest come first, so the latest one stays.
  const latest = new Map(openReports(events, now).map((report) => [`${report.victim_ip} ${report.vector}`, report]))

  return [...latest.values()].filter((report) => REFUSED.has(report.outcome ?? "")
    // In a conflict another rule for the address can have the traffic already.
    && !liveRules.some((rule) => (report.outcome === "conflict" ? rule.victim_ip === report.victim_ip : sameAttack(rule, report))))
}

/** One line of the Now page: a live rule, or a waiting attack that has none. */
export interface NowRow {
  address: string
  origin: ReturnType<typeof ruleOrigin>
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
      /** From `reportedAddresses`; also those that have a rule. */
      reported: ReadonlySet<string>
      /** From `sendingAddresses`. */
      sending?: ReadonlySet<string>
      /** Reported addresses whose rule can be newer than `rows`. */
      due?: ReadonlySet<string>
      /** True only when the groups are loaded and `reportsCover` the last 15 minutes. */
      reportsKnown: boolean
    }

const NOBODY: ReadonlySet<string> = new Set()

function addressWords(count: number): string {
  return `${count} address${count === 1 ? "" : "es"}`
}

function needWords(rows: NowRow[], attacked: ReadonlySet<string>): string | null {
  const needing = new Set(rows.flatMap((row) => (row.group === "needs_you" ? [row.address] : [])))

  if (needing.size === 0) return null

  if (needing.size > 1 && needing.size === attacked.size && [...needing].every((address) => attacked.has(address))) {
    return needing.size === 2 ? "Both need you." : `All ${needing.size} need you.`
  }

  return `${countWords(needing.size)} need${needing.size === 1 ? "s" : ""} you.`
}

/** Rules that no loaded report explains. Says "by hand" only when that is known of each. */
function otherRules(rows: NowRow[], one: string, many: string): string {
  const byHand = rows.every((row) => row.origin === "hand") ? " added by hand" : ""

  return `${rows.length} rule${rows.length === 1 ? "" : "s"}${byHand} ${rows.length === 1 ? one : many} active.`
}

/** The title of the Now page. It never says more than "reported", and never "no attacks" when that is not known. */
export function nowTitle(view: NowTitle): string {
  if (view.state === "loading") return "Loading."

  if (view.state === "failed") return "The rules could not be loaded."
  const live = view.rows.filter((row) => row.group !== "ended")
  const attacked = new Set(live.flatMap((row) => (row.origin === "detector" ? [row.address] : [])))

  if (view.state === "stale") {
    const others = live.some((row) => row.origin === "unknown") ? otherRules(live, "was", "were") : "No rule from a detector was active."

    return `Last known at ${view.at}. ${attacked.size > 0 ? `Attacks were reported on ${addressWords(attacked.size)}.` : others}`
  }

  const { reportsKnown, sending = NOBODY, due = NOBODY } = view
  const attacksOn = (count: number, where: "on" | "from") => `${count === 1 && reportsKnown ? "An attack is" : "Attacks"} reported ${where} ${reportsKnown ? "" : "at least "}${addressWords(count)}.`
  const from = sending.size > 0 ? attacksOn(sending.size, "from") : null
  const reported = new Set([...attacked, ...view.reported])

  if (reported.size > 0) {
    // A waiting attack is a row of its own and says there that it has no rule.
    const listed = new Set(live.map((row) => row.address))
    const unlisted = [...reported].filter((address) => !listed.has(address))
    const missing = unlisted.filter((address) => !due.has(address)).length

    const without = missing === 0
      ? reported.size === 1 && unlisted.length === 1 ? "Its rule is not known yet." : null
      : missing === reported.size
        ? missing === 1 ? "It has no rule." : "None of them has a rule."
        : `${countWords(missing)} ${missing === 1 ? "has" : "have"} no rule.`

    return [attacksOn(reported.size, "on"), without, needWords(live, reported), from].filter(Boolean).join(" ")
  }

  const none = from ?? (reportsKnown ? "No attacks reported." : "Whether attacks are reported is unknown.")
  const needing = live.filter((row) => row.group === "needs_you").length

  if (needing > 0) return `${none} ${countWords(needing)} rule${needing === 1 ? " needs" : "s need"} you.`
  const active = live.filter((row) => row.group === "held" || row.group === "not_confirmed")

  return active.length > 0 ? `${none} ${otherRules(active, "is", "are")}` : none
}
