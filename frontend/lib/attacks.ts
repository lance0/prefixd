import { eventDirection, type Event, type EventsResponse, type Mitigation, type SignalGroup } from "./api"
import type { CorroborationRequirement } from "./corroboration"
import { canonicalAddress } from "./destination"
import type { RuleGroup, RuleStateId } from "./rule-state"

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
export const ONE_REQUEST_MS = 5_000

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
  /** The locations of the group that still have no rule. */
  places: Place[]
}

/** One attack is one kind of attack on, or from, one address at one location. A rule of another location does nothing here. */
export type Place = Pick<Event, "victim_ip" | "vector" | "pop">

export function sameAttack(a: Place, b: Place): boolean {
  return a.victim_ip === b.victim_ip && a.vector === b.vector && a.pop === b.pop
}

/** All locations that share a database add to one group. */
export function isOfGroup({ victim_ip, vector, primary_dimensions }: SignalGroup, place: Place): boolean {
  return victim_ip === place.victim_ip && vector === place.vector && (place.pop !== null && primary_dimensions?.pops?.includes(place.pop) === true)
}

/** Every location that the group names, once. */
function placesOf({ victim_ip, vector, primary_dimensions }: SignalGroup): Place[] {
  return [...new Set(primary_dimensions?.pops ?? [])].map((pop): Place => ({ victim_ip, vector, pop }))
}

/** Where the attack of a group counts: the first of its locations that still reports it, and without one its first. */
export function placeOf(group: SignalGroup, reported: { has(key: string): boolean }): Place {
  const places = placesOf(group)

  return places.find((place) => reported.has(attackKey(place))) ?? places[0] ?? { victim_ip: group.victim_ip, vector: group.vector, pop: null }
}

/** Where a group that waits counts: the first location without a rule that still reports it, else its first, else as `placeOf`. */
export function waitingPlaceOf(group: SignalGroup, { places }: WaitingAttack, reported: { has(key: string): boolean }): Place {
  return places.find((place) => reported.has(attackKey(place))) ?? places[0] ?? placeOf(group, reported)
}

const NUMBER_WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"]

function countWords(count: number): string {
  return NUMBER_WORDS[count] ?? String(count)
}

const listWords = (items: string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`)

function waitingWords(group: SignalGroup, requirement: CorroborationRequirement, latest: Event | undefined, places: Place[], hasSeveralPlaces: boolean): WaitingAttack {
  const pops = places.flatMap(({ pop }) => (pop === null ? [] : [pop]))
  const where = hasSeveralPlaces && pops.length > 0 ? ` at ${listWords(pops)}` : ""
  const reported = group.source_count === 1 && latest
    ? `Only ${latest.source} has reported it.`
    : `${countWords(group.source_count)} detector${group.source_count === 1 ? " has" : "s have"} reported it.`

  if (latest?.outcome !== "awaiting_corroboration") return { problem: `Not known what this attack waits for${where}.`, detail: reported, places }

  if (requirement.kind !== "known") {
    return { problem: `Waiting for another detector${where}.`, detail: `The number needed is not known here. ${reported}`, places }
  }

  const { minSources, confidenceThreshold } = requirement
  const missing = minSources - group.source_count
  const tooUnsure = group.derived_confidence < confidenceThreshold

  const confidence = tooUnsure
    ? `The confidence is ${group.derived_confidence.toFixed(2)}; this playbook needs ${confidenceThreshold.toFixed(2)}.`
    : null

  if (missing > 0) {
    const problem = missing > 1
      ? `Waiting for ${missing} more detectors${where}.`
      : minSources === 2 ? `Waiting for a second detector${where}.` : `Waiting for one more detector${where}.`

    return { problem, detail: [`This playbook needs ${minSources}.`, reported, confidence].filter(Boolean).join(" "), places }
  }

  if (confidence) return { problem: `Waiting for more confidence${where}.`, detail: `${confidence} ${reported}`, places }

  return { problem: `Waiting for the next report${where}.`, detail: `This attack meets what the playbook needs now. ${reported}`, places }
}

/**
 * An attack that has no rule because its playbook wants more detectors, or null.
 * The controller never judges a closed group or one past its window again, and
 * with correlation off nothing waits. A group whose latest report had another
 * outcome is held up by that, not by a missing detector. Without a loaded report
 * of this group, or with one that has no outcome, the reason is not known.
 *
 * Each location of the group is decided on its own: it waits while any of them
 * has no rule and no later report settled it another way, and its `places`
 * names those that still need one. The reason and report labels come from the
 * latest report of those places. `events` are the loaded reports, `liveRules`
 * the active ones: a new group can open for an attack that still has its
 * earlier rule, so that is not "no rule yet".
 */
export function waitingAttack(
  group: SignalGroup,
  { requirement, events, liveRules, now }: {
    requirement: CorroborationRequirement
    events: Event[]
    liveRules: Place[]
    now: number
  },
): WaitingAttack | null {
  if (group.status !== "open" || group.corroboration_met || !(Date.parse(group.window_expires_at) > now)) return null

  if (requirement.kind === "correlation_off") return null

  // The report that opens a group is stored just before the group.
  const since = Date.parse(group.created_at) - ONE_REQUEST_MS
  const reports = events.filter((event) => event.action === "ban" && isOfGroup(group, event) && Date.parse(event.ingested_at) >= since)
  const places = placesOf(group)

  if (places.length === 0) {
    const [latest] = reports.toSorted((a, b) => Date.parse(b.ingested_at) - Date.parse(a.ingested_at))
    if (latest?.outcome && latest.outcome !== "awaiting_corroboration" && latest.outcome !== "not_recorded") return null

    return waitingWords(group, requirement, latest, [], false)
  }

  const latestAt = new Map<string, Event>()
  for (const report of reports) {
    if (report.pop === null) continue
    const earlier = latestAt.get(report.pop)
    if (!earlier || Date.parse(report.ingested_at) > Date.parse(earlier.ingested_at)) latestAt.set(report.pop, report)
  }

  const waiting = places.flatMap((place) => {
    if (place.pop === null || liveRules.some((rule) => sameAttack(rule, place))) return []
    const latest = latestAt.get(place.pop)
    // Another location's report does not settle this one.
    if (latest?.outcome && latest.outcome !== "awaiting_corroboration" && latest.outcome !== "not_recorded") return []

    return [{ place, latest }]
  })

  if (waiting.length === 0) return null

  const latest = waiting
    .flatMap(({ latest: report }) => (report ? [report] : []))
    .toSorted((a, b) => Date.parse(b.ingested_at) - Date.parse(a.ingested_at))[0]

  return waitingWords(group, requirement, latest, waiting.map(({ place }) => place), places.length > 1)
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
  const ended = open.filter((ban) => ban.source === unban.source && ban.pop === unban.pop && ban.victim_ip === unban.victim_ip && unbanSelects(unban.vector, ban.vector))

  if (eventDirection(unban)?.direction !== "outgoing") return new Set(ended)
  // The oldest come first, so the latest one stays.
  const last = new Map(ended.flatMap((ban) => (ban.outcome === "outgoing_only" || ban.outcome === "paused" ? [] : [[ban.vector, ban]])))

  return new Set(ended.filter((ban) => eventDirection(ban)?.direction === "outgoing" || !saysIncoming(last.get(ban.vector) ?? ban)))
}

/** The chart and the title ask the same about thousands of reports. */
const lastOpen = new WeakMap<Event[], { now: number; held: Event[]; open: Event[] }>()

/**
 * The reports of open attacks, the oldest first.
 *
 * `held` are those that the controller holds open without a certain rule. They count
 * whatever their age: some detectors report an attack once and are silent until its end.
 * Of the others, and for detectors that never report an end, it is what a detector
 * reported in the last 15 minutes and has not called off since. A report counts whatever
 * came of it, also without a recorded outcome, and only the same detector can call its own
 * attack off. A late report of an attack that had already ended does not open one.
 */
export function openReports(events: Event[], now: number, held: Event[]): Event[] {
  const last = lastOpen.get(events)

  if (last?.now === now && last.held === held) return last.open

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

  const heldIds = new Set(held.map(({ event_id }) => event_id))
  open = [...held, ...open.filter(({ event_id }) => !heldIds.has(event_id))].toSorted((a, b) => Date.parse(a.ingested_at) - Date.parse(b.ingested_at))
  lastOpen.set(events, { now, held, open })

  return open
}

/** The controller found that the address sends the attack, so it is not attacked and gets no rule. */
export const isOutgoing = ({ outcome }: Pick<Event, "outcome">) => outcome === "outgoing_only"

export const attackKey = ({ victim_ip, vector, pop }: Place) => `${victim_ip} ${vector} ${pop}`

/** The open attacks on addresses, by key. */
export const reportedAttacks = (events: Event[], now: number, held: Event[]) => new Set(openReports(events, now, held).flatMap((ban) => (isOutgoing(ban) ? [] : [attackKey(ban)])))

/** The open attacks that come from addresses, by key. */
export const sendingAttacks = (events: Event[], now: number, held: Event[]) => new Set(openReports(events, now, held).flatMap((ban) => (isOutgoing(ban) ? [attackKey(ban)] : [])))

const MADE_A_RULE: ReadonlySet<string> = new Set(["mitigated", "extended", "covered", "dry_run"])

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
export const REFUSED_OR_OVER = [...REFUSED, "withdrawn", "unban_deferred", "rule_kept", "no_active_mitigation"].join(",")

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

/** An attack that the controller holds open needs somebody, unless it has no rule on purpose. As `needs_attention` in src/domain/attack.rs. */
const ON_PURPOSE: ReadonlySet<string> = new Set(["no_playbook", "awaiting_corroboration", "not_owned", "safelisted"])

/** The latest report of each open attack that should have a rule and has none. */
export function refusedAttacks(events: Event[], liveRules: (Place & Partial<Pick<Mitigation, "mitigation_id">>)[], now: number, held: Event[]): Event[] {
  const isHeld = new Set(held)
  const found = new Map<string, Event>()
  const liveIds = new Set(liveRules.map(({ mitigation_id }) => mitigation_id))
  // The rule that a report names need not name the kind of attack: one added by hand does not.
  const ruled = new Set<string>()

  // The oldest come first, so the latest one stays.
  for (const report of openReports(events, now, held)) {
    const key = attackKey(report)
    const earlier = found.get(key)

    if (report.outcome_mitigation_ids?.some((id) => liveIds.has(id))) ruled.add(key)

    if (isHeld.has(report) ? !ON_PURPOSE.has(report.outcome ?? "") : REFUSED.has(report.outcome ?? "")) found.set(key, report)
    // A later report of another detector does not settle what the controller still holds open.
    else if (earlier && !isHeld.has(earlier)) found.delete(key)
  }

  // In a conflict another rule for the address can have the traffic already.
  return [...found.values()].filter((report) => !ruled.has(attackKey(report)) && !liveRules.some((rule) => (report.outcome === "conflict" ? rule.victim_ip === report.victim_ip && rule.pop === report.pop : sameAttack(rule, report))))
}

/** One line of the Now page: a live rule, or a waiting attack that has none. */
export interface NowRow {
  address: string
  vector: string
  pop: string | null
  /** False for a waiting attack. */
  isRule: boolean
  /** The keys of the attacks whose open reports name this rule. Without one, it is there for its own kind of attack. */
  attacks?: string[]
  /** As `addedByHand` says. */
  isUnnamed?: boolean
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
      /** How many addresses need a person, as in the menu, and whether that is all of them. Null while that is not known. */
      inNeed: { addresses: number; isAll: boolean } | null
      /** Of the same `rows`. */
      counts: AttackCounts
      /** True only when the groups are loaded and `reportsCover` the last 15 minutes. */
      reportsKnown: boolean
    }

/** The attacks of now. The title and the number of attacks use the same ones, so that they add up: `on` is `covered`, `late` and `without` together. */
export interface AttackCounts {
  on: number
  onAddresses: number
  /** They have a rule. */
  covered: number
  /** Their rule can be newer than the list of rules. */
  late: number
  without: number
  /** Attacks that an address sends. They get no rule. */
  from: number
  fromAddresses: number
}

const addressesOf = (keys: Iterable<string>) => new Set(Array.from(keys, (key) => key.split(" ")[0])).size

/** `reported`, `sending` and `due` hold keys. An attack whose detectors are silent still counts while it has a rule or waits for one. */
export function countAttacks({ rows, reported, sending, due }: { rows: NowRow[]; reported: ReadonlySet<string>; sending: ReadonlySet<string>; due: ReadonlySet<string> }): AttackCounts {
  const live = rows.filter(({ group }) => group !== "ended").map(({ address, vector, pop, attacks = [], ...row }) => ({ ...row, attacks, key: attackKey({ victim_ip: address, vector, pop }) }))
  // A rule that names no attack is there for those that are reported, so it is not one more.
  const on = new Set([...live.flatMap(({ key, attacks, isUnnamed, origin }) => (origin === "detector" && !(isUnnamed && attacks.some((attack) => reported.has(attack))) ? [key] : [])), ...reported])
  const ruled = new Set(live.flatMap(({ key, attacks, isRule }) => (isRule ? [key, ...attacks] : [])))
  const open = [...on].filter((key) => !ruled.has(key))
  const without = open.filter((key) => !due.has(key)).length

  return {
    on: on.size, onAddresses: addressesOf(on), covered: on.size - open.length, late: open.length - without, without,
    from: sending.size, fromAddresses: addressesOf(sending),
  }
}

function addressWords(count: number): string {
  return `${count} address${count === 1 ? "" : "es"}`
}

/** How many attacks have no rule. */
function withoutWords({ on, late, without }: AttackCounts): string | null {
  if (without === 0) return on === 1 && late === 1 ? "Its rule is not known yet." : null

  if (on === 1) return "It has no rule."

  return without === on ? "None of them has a rule." : `${countWords(without)} ${without === 1 ? "has" : "have"} no rule.`
}

const RULE_TROUBLE: Partial<Record<RuleStateId, string>> = { not_exported: "not exported to any peer", missing: "missing from the speaker" }

/**
 * What the addresses in the title need a person for: "11 rules are not exported to any peer.
 * 1 attack has no rule." An address can have several of them. `rules` holds the state of each rule
 * in trouble, `waiting` counts the attacks that need a person, and `without` all that have no rule.
 * Without `isAll` there can be more attacks than these.
 */
export function needWords({ rules, waiting, without, isAll }: { rules: RuleStateId[]; waiting: number; without: number; isAll: boolean }): string {
  const troubles = Map.groupBy(rules, (id) => RULE_TROUBLE[id] ?? "not removed")
  const attacks = Math.max(waiting, without)

  return [
    ...Array.from(troubles, ([trouble, { length }]) => `${length} rule${length === 1 ? " is" : "s are"} ${trouble}.`),
    // What the configuration leaves out on purpose needs nobody.
    ...(waiting > 0 ? [`${isAll ? "" : "At least "}${attacks} attack${attacks === 1 ? " has" : "s have"} no rule${attacks > waiting ? `, and ${isAll ? "" : "at least "}${waiting} of them wait${waiting === 1 ? "s" : ""} for you` : ""}.`] : []),
  ].join(" ")
}

/**
 * What a blackhole at transit providers hides (ADR 029): the detector can stop to see the attack, so
 * a page without attacks must not look like the end of it. Null without such a rule.
 */
export function offlineWords(rules: Mitigation[], isOld: boolean): string | null {
  const sent = rules.filter(({ origin_mode, upstreams }) => origin_mode !== "dry-run" && upstreams?.some(({ selected }) => selected))
  const [first, ...others] = new Set(sent.map(({ victim_ip }) => canonicalAddress(victim_ip)))

  if (first === undefined) return null

  return others.length === 0
    ? `${first} ${isOld ? "had" : "has"} a blackhole at transit providers. The attack can still go on.`
    : `${others.length + 1} addresses ${isOld ? "had" : "have"} a blackhole at transit providers. The attacks can still go on.`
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

  const { reportsKnown, counts, inNeed } = view

  // Only addresses are counted here, so that this is the number in the menu. `needWords` says the rest.
  if (inNeed && inNeed.addresses > 0) return `${inNeed.isAll ? "" : "At least "}${addressWords(inNeed.addresses)} need${inNeed.addresses === 1 ? "s" : ""} you.`

  const attacksOn = (count: number, addresses: number, where: "on" | "from") => {
    const least = reportsKnown ? "" : "at least "

    // One attack on each address is the usual case. Otherwise both numbers are there, because what follows counts attacks.
    return count === addresses
      ? `${count === 1 && reportsKnown ? "An attack is" : "Attacks"} reported ${where} ${least}${addressWords(count)}.`
      : `${reportsKnown ? "" : "At least "}${count} attacks reported ${where} ${addressWords(addresses)}.`
  }

  const from = counts.from > 0 ? attacksOn(counts.from, counts.fromAddresses, "from") : null

  if (counts.on > 0) return [attacksOn(counts.on, counts.onAddresses, "on"), withoutWords(counts), from].filter(Boolean).join(" ")
  const none = from ?? (reportsKnown ? "No attacks reported." : "Whether attacks are reported is unknown.")
  const active = live.filter((row) => row.group === "held" || row.group === "not_confirmed")

  return active.length > 0 ? `${none} ${otherRules(active, "is", "are")}` : none
}
