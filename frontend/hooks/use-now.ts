"use client"

import useSWR from "swr"
import { useLadderSpeakerEvidence } from "@/components/dashboard/evidence-ladder"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigPlaybooks, useCorrelationConfig, useEvents, useHealthDetail, useSignalGroups, OPEN_GROUPS } from "@/hooks/use-api"
import { useEverySecond } from "@/hooks/use-controller-now"
import { useFreshnessState } from "@/hooks/use-data-freshness"
import { useWebSocket } from "@/hooks/use-websocket"
import { getAllMitigations, type Mitigation, type SignalGroup } from "@/lib/api"
import { waitingAttack, type WaitingAttack } from "@/lib/attacks"
import { resolveCorroborationRequirement } from "@/lib/corroboration"
import { rowsAreStale, ruleState, type RuleState, type RuleStateContext } from "@/lib/rule-state"

const REFRESH_INTERVAL = 5_000

interface LiveRules {
  mitigations: Mitigation[]
  /** Monotonic browser clock. */
  receivedAt: number
}

let loaded = new Map<string, { text: string; mitigation: Mitigation }>()

/** A rule that did not change keeps its object, so nothing about it is computed or drawn again. */
async function fetchLiveRules(): Promise<LiveRules> {
  const rows = await getAllMitigations({ status: ["active", "escalated", "withdrawing"] })
  const next: typeof loaded = new Map()

  for (const mitigation of rows) {
    const text = JSON.stringify(mitigation)
    const earlier = loaded.get(mitigation.mitigation_id)
    next.set(mitigation.mitigation_id, earlier?.text === text ? earlier : { text, mitigation })
  }

  loaded = next

  return { mitigations: Array.from(next.values(), (row) => row.mitigation), receivedAt: performance.now() }
}

const lastStates = new WeakMap<Mitigation, RuleState>()

/** The same object as long as the state says the same, so that a row draws again only for a change. */
function steadyState(mitigation: Mitigation, context: RuleStateContext): RuleState {
  const found = ruleState(mitigation, context)
  const last = lastStates.get(mitigation)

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
  /** Attacks that have no rule because the controller waits for more detectors. */
  waiting: { group: SignalGroup; attack: WaitingAttack }[]
  /** `unknown` when `waiting` can be too short: the groups or what they need could not be read. */
  attacks: "loading" | "known" | "unknown"
  /** What the states were worked out from. */
  context: RuleStateContext
}

/** Every live rule with its state, and the attacks that wait for one. Recomputed every second. */
export function useNow(): NowView {
  const list = useSWR("live-rules", fetchLiveRules, { refreshInterval: REFRESH_INTERVAL, revalidateOnFocus: true })
  const health = useHealthDetail()
  const speakerEvidence = useLadderSpeakerEvidence(list.data?.mitigations)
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

  // The reports only say why an attack has no rule, so most of the time nobody needs them.
  const reports = useEvents(candidates.length > 0 ? { limit: 100 } : null)

  const settled = [groups, correlation, playbooks, ...(candidates.length > 0 ? [reports] : [])].every(({ data, error }) => data || error)
  const known = groups.data !== undefined && !groups.error && !groups.data.has_more && correlation.data !== undefined

  const freshness = { page, rowsAgeMs: list.data ? performance.now() - list.data.receivedAt : null }

  const context: RuleStateContext = {
    speakerEvidence, health: health.data, freshness, now, formatTime: (value) => formatMoment(value, now),
  }

  const waiting = candidates.flatMap(({ group, requirement }) => {
    const attack = waitingAttack(group, { requirement, events: reports.data?.events ?? [], liveRules: rows, now })

    return attack ? [{ group, attack }] : []
  })

  return {
    status: !list.data ? (list.error ? "failed" : "loading") : rowsAreStale(freshness) ? "stale" : "current",
    rules: rows.map((mitigation) => ({ mitigation, state: steadyState(mitigation, context) })),
    waiting,
    attacks: !settled ? "loading" : known ? "known" : "unknown",
    context,
  }
}

/** Addresses that need a person; `undefined` while loading and `null` when that is not known. */
export function addressesInNeed({ status, rules, waiting, attacks }: Omit<NowView, "context">): string[] | null | undefined {
  if (status === "failed" || status === "stale" || attacks === "unknown") return null

  if (status === "loading" || attacks === "loading") return undefined

  return [...new Set([
    ...waiting.map(({ group }) => group.victim_ip),
    ...rules.flatMap(({ mitigation, state }) => (state.group === "needs_you" ? [mitigation.victim_ip] : [])),
  ])]
}
