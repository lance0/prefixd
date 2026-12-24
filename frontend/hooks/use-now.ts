"use client"

import { useMemo } from "react"
import { useSWRConfig } from "swr"
import { useSWR } from "@/hooks/use-swr"
import { useSpeakerEvidence } from "@/hooks/use-speaker-evidence"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigPlaybooks, useCorrelationConfig, useHealthDetail, useSignalGroups, OPEN_GROUPS } from "@/hooks/use-api"
import { seenAt, useReports } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { useFreshnessState } from "@/hooks/use-data-freshness"
import { useWebSocket } from "@/hooks/use-websocket"
import { getAllMitigations, getEvents, type Event, type Mitigation, type SignalGroup } from "@/lib/api"
import { attackKey } from "@/lib/attack-rates"
import { mergeRefusals, RECENT_REPORT_MS, REFUSED_OR_OVER, refusedAttacks, reportsCover, waitingAttack, type WaitingAttack } from "@/lib/attacks"
import { controllerNow } from "@/lib/controller-clock"
import { resolveCorroborationRequirement } from "@/lib/corroboration"
import { hadTimeToAnswer, isLate } from "@/lib/freshness"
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
  /** Attacks that have no rule because the controller waits for more detectors. */
  waiting: { group: SignalGroup; attack: WaitingAttack }[]
  /**
   * The latest report of each attack that has no rule because the controller refused or failed
   * to add one. Its outcome is left out when a later report can be missing here.
   */
  refused: Event[]
  /** `unknown` when `waiting` or `refused` can be too short: the groups, what they need, or the reports could not be read. */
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

  const refusals = useSWR(["events", "refusals"], fetchRefusals, { refreshInterval: REFRESH_INTERVAL, revalidateOnFocus: true })
  const refusalEvents = refusals.data?.events ?? NO_EVENTS
  // The other reports only say why an attack has no rule, so most of the time nobody needs them.
  const needsReports = candidates.length > 0 || refusedAttacks(refusalEvents, rows, now).length > 0
  const reports = useReports(needsReports)
  // Kept from when they were needed before, they say nothing about now.
  const read = reports.data && !isLate(performance.now() - reports.data.receivedAt, reports.error !== undefined) ? reports.data.page : undefined
  const latest = read?.events ?? NO_EVENTS
  const latestOf = useMemo(() => Map.groupBy(latest, attackKey), [latest])
  // One list, because a call-off in one answer can end an attack in the other. Kept, so that it is gone through once a second.
  const known = useMemo(() => (refusals.data ? mergeRefusals(latest, refusals.data, seenAt) : latest), [latest, refusals.data])
  // A later report that settled the attack is not among the refusals, so all reports since then must be here.
  const isLatest = (report: Event) => read !== undefined && reportsCover(read, Date.parse(report.ingested_at))
  const refused = refusedAttacks(known, rows, now).map((report) => (isLatest(report) ? report : { ...report, outcome: undefined }))

  const settled = [groups, correlation, playbooks, refusals].every(({ data, error }) => data || error) && (!needsReports || read || reports.error)

  const isComplete = groups.data !== undefined && !groups.isOld && !groups.data.has_more && correlation.data !== undefined && !correlation.error
    && !(needsReports && reports.error) && refused.every((report) => report.outcome !== undefined) && refusals.data !== undefined && !refusals.error && !isLate(performance.now() - refusals.data.receivedAt) && reportsCover(refusals.data, now - RECENT_REPORT_MS)

  const freshness = { page, rowsAgeMs: list.data ? performance.now() - list.data.receivedAt : null, rowsFailed: list.error !== undefined }

  const healthIsCurrent = health.data !== undefined && !health.error && !health.isStale

  const context: RuleStateContext = {
    speakerEvidence, health: health.data, healthIsOld: health.data !== undefined && !healthIsCurrent, freshness, now, formatTime: (value) => formatMoment(value, now),
  }

  const waiting = candidates.flatMap(({ group, requirement }) => {
    const attack = waitingAttack(group, { requirement, events: latestOf.get(attackKey(group)) ?? NO_EVENTS, liveRules: rows, now })

    return attack ? [{ group, attack }] : []
  })

  return {
    status: !list.data ? (list.error ? "failed" : "loading") : rowsAreStale(freshness) ? "stale" : "current",
    rules: rows.map((mitigation) => ({ mitigation, state: steadyState(mitigation, context) })),
    rulesAskedAt: list.data?.askedAt ?? null,
    // Without the rules nobody knows that an attack has none.
    waiting: list.data ? waiting : [],
    refused: list.data ? refused : [],
    attacks: !settled ? "loading" : isComplete ? "known" : "unknown",
    context,
    healthIsCurrent,
  }
}

/** Addresses that are known to need a person. There can be more unless `attacks` is `known`. */
export function knownInNeed({ rules, waiting, refused }: Pick<NowView, "rules" | "waiting" | "refused">): string[] {
  return [...new Set([
    ...waiting.map(({ group }) => group.victim_ip),
    ...refused.map(({ victim_ip }) => victim_ip),
    ...rules.flatMap(({ mitigation, state }) => (state.group === "needs_you" ? [mitigation.victim_ip] : [])),
  ])]
}

/** Addresses that need a person; `undefined` while loading and `null` when that is not known. */
export function addressesInNeed(view: Pick<NowView, "status" | "rules" | "waiting" | "refused" | "attacks">): string[] | null | undefined {
  const { status, attacks } = view

  if (status === "failed" || status === "stale" || attacks === "unknown") return null

  return status === "loading" || attacks === "loading" ? undefined : knownInNeed(view)
}
