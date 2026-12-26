"use client"

import { useMemo } from "react"
import { useSWRConfig } from "swr"
import { useSWR } from "@/hooks/use-swr"
import { useSpeakerEvidence } from "@/hooks/use-speaker-evidence"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigPlaybooks, useCorrelationConfig, useHealthDetail, useSignalGroups, OPEN_GROUPS } from "@/hooks/use-api"
import { NONE_HELD, seenAt, useHeldAttacks, useReports } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { useFreshnessState } from "@/hooks/use-data-freshness"
import { useWebSocket } from "@/hooks/use-websocket"
import { getAllMitigations, getEvents, type Event, type Mitigation, type SignalGroup } from "@/lib/api"
import { mergeRefusals, ONE_REQUEST_MS, RECENT_REPORT_MS, REFUSED_OR_OVER, refusedAttacks, reportsCover, sameAttack, waitingAttack, type WaitingAttack } from "@/lib/attacks"
import { controllerNow } from "@/lib/controller-clock"
import { resolveCorroborationRequirement } from "@/lib/corroboration"
import { canonicalAddress } from "@/lib/destination"
import { hadTimeToAnswer, isLate } from "@/lib/freshness"
import { ruleAddress } from "@/lib/rule-row"
import { rowsAreStale, ruleState, type RuleState, type RuleStateContext } from "@/lib/rule-state"

const REFRESH_INTERVAL = 5_000

const NO_EVENTS: Event[] = []

export interface LiveRules {
  mitigations: Mitigation[]
  /** Controller time when they were asked for: a rule that was made after it can be missing. */
  askedAt: number
  /** Monotonic browser clock. */
  receivedAt: number
  /** Monotonic browser clock when the read that produced this answer started. */
  requestedAt: number
}

/**
 * When the rules were last read, on the monotonic clock of the browser, also after the
 * reading stopped. Only a look into the cache: a second `useSWR` with this key would
 * keep SWR from reading the rules again after a failure.
 */
export function useRulesReadAt(): number | null {
  // SAFETY: only `useNow` writes under this key.
  const rules = useSWRConfig().cache.get("live-rules")?.data as LiveRules | undefined

  return rules?.receivedAt ?? null
}

const fetchRefusals = async () => ({ ...await getEvents({ outcome: REFUSED_OR_OVER, limit: 1000 }), receivedAt: performance.now() })

let loaded = new Map<string, { text: string; mitigation: Mitigation }>()

/** A rule that did not change keeps its object, so nothing about it is computed or drawn again. */
async function fetchLiveRules(): Promise<LiveRules> {
  const startedAt = performance.now()
  const rows = await getAllMitigations({ status: ["active", "escalated", "withdrawing"] })
  const next: typeof loaded = new Map()

  for (const mitigation of rows) {
    const text = JSON.stringify(mitigation)
    const earlier = loaded.get(mitigation.mitigation_id)
    next.set(mitigation.mitigation_id, earlier?.text === text ? earlier : { text, mitigation })
  }

  loaded = next
  const receivedAt = performance.now()

  // Worked out afterwards, because the first answer sets the clock.
  return { mitigations: Array.from(next.values(), (row) => row.mitigation), askedAt: controllerNow() - (receivedAt - startedAt), receivedAt, requestedAt: startedAt }
}

const lastStates = new WeakMap<Mitigation, RuleState>()

/** The same object as long as the state says the same, so that a row draws again only for a change. */
export function steadyState(mitigation: Mitigation, context: RuleStateContext): RuleState {
  const last = lastStates.get(mitigation)

  // Until the answers had time to arrive, a rule that ended while nobody looked is not one that needs somebody.
  if (last && !hadTimeToAnswer()) return last
  const found = ruleState(mitigation, context)

  if (last && last.id === found.id && last.problem === found.problem && last.detail === found.detail && last.line === found.line) return last
  lastStates.set(mitigation, found)

  return found
}

export interface LiveRule {
  mitigation: Mitigation
  state: RuleState
}

export interface NowView {
  /** `failed` before the first answer, `stale` after 15 seconds without one. */
  status: "loading" | "failed" | "stale" | "current"
  rules: LiveRule[]
  /** Controller time when the rules were asked for, or null before the first answer. */
  rulesAskedAt: number | null
  /**
   * Attacks that have no rule because the controller waits for more detectors. While the
   * reports are not read, or not all are here, they are not confirmed: one of those can have
   * settled the attack.
   */
  waiting: { group: SignalGroup; attack: WaitingAttack; isConfirmed: boolean }[]
  /**
   * The latest report of each attack that should have a rule and has none: the controller
   * refused it, failed to add it, or the rule ended before the attack. Its outcome is left out
   * when a later report can be missing here.
   */
  refused: Event[]
  /** `unknown` when `waiting` or `refused` can be too short: the groups, what they need, the reports or the open attacks could not be read. */
  attacks: "loading" | "known" | "unknown"
  /** What the states were worked out from. */
  context: RuleStateContext
  /** False when the last health detail is old: what it says of routers, exports and automation is not about now. */
  healthIsCurrent: boolean
}

/** Every live rule with its state, and the attacks that wait for one. Recomputed every second. */
export function useNow(): NowView {
  const list = useSWR("live-rules", fetchLiveRules, { refreshInterval: REFRESH_INTERVAL, revalidateOnFocus: true })
  const health = useHealthDetail()
  const speakerEvidence = useSpeakerEvidence(list.data?.mitigations)
  const { connectionState } = useWebSocket()
  const page = useFreshnessState(connectionState)
  const { formatMoment } = useTimeFormat()
  const now = useEverySecond((time) => time)
  const groups = useSignalGroups(OPEN_GROUPS)
  const correlation = useCorrelationConfig()
  const playbooks = useConfigPlaybooks()

  const rows = list.data?.mitigations ?? []

  const candidates = (groups.data?.groups ?? []).flatMap((group) => {
    const requirement = resolveCorroborationRequirement({
      playbookName: group.playbook_name,
      playbooks: playbooks.data?.playbooks,
      correlationConfig: correlation.data?.config,
    })

    return waitingAttack(group, { requirement, events: [], liveRules: rows, now }) ? [{ group, requirement }] : []
  })

  const open = useHeldAttacks()
  const held = open.data?.reports ?? NONE_HELD
  const refusals = useSWR(["events", "refusals"], fetchRefusals, { refreshInterval: REFRESH_INTERVAL, revalidateOnFocus: true })
  const refusalEvents = refusals.data?.events ?? NO_EVENTS
  // The other reports only say why an attack has no rule, so most of the time nobody needs them.
  const needsReports = candidates.length > 0 || refusedAttacks(refusalEvents, rows, now, NONE_HELD).length > 0
  const reports = useReports(needsReports)
  // Kept from when they were needed before, they say nothing about now.
  const read = reports.data && !isLate(performance.now() - reports.data.receivedAt, reports.error !== undefined) ? reports.data.page : undefined
  const latest = read?.events ?? NO_EVENTS
  const latestOf = useMemo(() => Map.groupBy(latest, ({ victim_ip }) => victim_ip), [latest])
  // One list, because a call-off in one answer can end an attack in the other. Kept, so that it is gone through once a second.
  const known = useMemo(() => (refusals.data ? mergeRefusals(latest, refusals.data, seenAt) : latest), [latest, refusals.data])
  // A later report that settled the attack is not among the refusals, so all reports since then must be here.
  // What the controller holds open is not settled, whatever came later. An old list does not say that it still does,
  // and the reports do not either: a held one counts also after its call-off.
  const isHeld = new Set(held)
  const heldIsCurrent = open.data !== undefined && !open.error && !isLate(performance.now() - open.data.receivedAt)
  const isLatest = (report: Event) => (isHeld.has(report) ? heldIsCurrent : read !== undefined && reportsCover(read, Date.parse(report.ingested_at)))
  const refused = refusedAttacks(known, rows, now, held).map((report) => (isLatest(report) ? report : { ...report, outcome: undefined }))

  const healthIsCurrent = health.data !== undefined && !health.error && !health.isStale

  const settled = [groups, correlation, playbooks, refusals, open, health].every(({ data, error }) => data || error) && (!needsReports || read || reports.error)

  const isComplete = groups.data !== undefined && !groups.isOld && !groups.data.has_more && correlation.data !== undefined && !correlation.error
    && !(needsReports && reports.error) && refused.every((report) => report.outcome !== undefined) && refusals.data !== undefined && !refusals.error && !isLate(performance.now() - refusals.data.receivedAt) && reportsCover(refusals.data, now - RECENT_REPORT_MS)
    // A standby controller does not list the open attacks that have no known answer. Only current health tells that it is none.
    && heldIsCurrent && open.data?.isAll === true && healthIsCurrent && health.data?.status !== "standby"

  const freshness = { page, rowsAgeMs: list.data ? performance.now() - list.data.receivedAt : null, rowsFailed: list.error !== undefined }

  const context: RuleStateContext = {
    speakerEvidence, health: health.data, healthIsOld: health.data !== undefined && !healthIsCurrent, freshness, now, formatTime: (value) => formatMoment(value, now),
  }

  const waiting = candidates.flatMap(({ group, requirement }) => {
    const events = latestOf.get(group.victim_ip) ?? NO_EVENTS
    const attack = waitingAttack(group, { requirement, events, liveRules: rows, now })
    // The newest reports come first: with one from a location without a rule here, its latest one is here too.
    const isConfirmed = read !== undefined && (attack?.places.some((place) => events.some((event) => event.action === "ban" && sameAttack(event, place))) || reportsCover(read, Date.parse(group.created_at) - ONE_REQUEST_MS))

    return attack ? [{ group, attack, isConfirmed }] : []
  })

  return {
    status: !list.data ? (list.error ? "failed" : "loading") : rowsAreStale(freshness) ? "stale" : "current",
    rules: rows.map((mitigation) => ({ mitigation, state: steadyState(mitigation, context) })),
    rulesAskedAt: list.data?.askedAt ?? null,
    // Without the rules nobody knows that an attack has none.
    waiting: list.data ? waiting : [],
    refused: list.data ? refused : [],
    attacks: !settled ? "loading" : isComplete && (!read || waiting.every(({ isConfirmed }) => isConfirmed)) ? "known" : "unknown",
    context,
    healthIsCurrent,
  }
}

export interface InNeed {
  /** Each address once, however it was written. A rule that matches only a source counts by what the lists show for it. */
  addresses: string[]
  /** False when there can be more. */
  isComplete: boolean
}

/**
 * The addresses that need a person, for the menu, the title and the news, so that they all say the
 * same. `undefined` while loading, and `null` when none is known but there can be some.
 */
export function addressesInNeed({ status, rules, waiting, refused, attacks }: Pick<NowView, "status" | "rules" | "waiting" | "refused" | "attacks">): InNeed | null | undefined {
  if (status === "failed" || status === "stale") return null

  if (status === "loading" || attacks === "loading") return undefined
  const isComplete = attacks === "known"

  const addresses = [...new Set([
    ...waiting.flatMap(({ group, isConfirmed }) => (isConfirmed ? [group.victim_ip] : [])),
    ...refused.flatMap(({ victim_ip, outcome }) => (outcome ? [victim_ip] : [])),
    ...rules.flatMap(({ mitigation, state }) => (state.group === "needs_you" ? [ruleAddress(mitigation)] : [])),
  ].map(canonicalAddress))]

  return isComplete || addresses.length > 0 ? { addresses, isComplete } : null
}
