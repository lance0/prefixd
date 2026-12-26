"use client"

import { useEffect, useState } from "react"
import { unstable_serialize, useSWRConfig, type Key, type ScopedMutator } from "swr"
import { useSWR } from "@/hooks/use-swr"
import { useEverySecond } from "@/hooks/use-controller-now"
import { refreshInterval, type ListPage } from "@/hooks/use-list"
import * as api from "@/lib/api"
import { controllerNow, recordControllerTime } from "@/lib/controller-clock"
import { useIsLate } from "@/hooks/use-data-freshness"
import { hadTimeToAnswer } from "@/lib/freshness"

const REFRESH_INTERVAL = 5000 // 5 seconds

export function useHealth() {
  return useSWR(
    "health",
    api.getHealth,
    {
      refreshInterval: REFRESH_INTERVAL,
      revalidateOnFocus: true,
    }
  )
}

let order = 0

/** Tells what came first. The clock cannot: browsers round it, so a request and what was before it can have the same time. */
export const nextOrder = () => ++order

// Client receipt time belongs to the SWR snapshot, never the public API schema. So does `order`, from when the request was sent.
export type HealthDetailSnapshot = api.HealthResponse & { receivedAt: number; order: number }

export async function fetchHealthDetailSnapshot(): Promise<HealthDetailSnapshot> {
  const sent = nextOrder()

  return { ...await api.getHealthDetail(), receivedAt: performance.now(), order: sent }
}

export function healthReceiptAge(receivedAt: number | undefined, now: number): number | null {
  if (receivedAt === undefined) return null
  const age = now - receivedAt

  return Number.isFinite(age) && age >= 0 ? age : null
}

export type PeerSessionsSnapshot = api.PeerSessionsResponse & { receivedAt: number }

export async function fetchPeerSessionsSnapshot(): Promise<PeerSessionsSnapshot> {
  return { ...await api.getPeerSessions(), receivedAt: performance.now() }
}

const SNAPSHOT_STALE_AFTER_MS = 15000

function useReceiptFreshness(receivedAt: number | undefined, active: boolean) {
  const [now, setNow] = useState(() => performance.now())
  useEffect(() => {
    if (!active) return
    const timer = setInterval(() => setNow(performance.now()), REFRESH_INTERVAL)

    return () => clearInterval(timer)
  }, [active])
  useEffect(() => {
    if (!active || receivedAt === undefined) return
    const waits = Math.max(0, Math.ceil(SNAPSHOT_STALE_AFTER_MS - (performance.now() - receivedAt)))
    const timer = setTimeout(() => setNow(receivedAt + SNAPSHOT_STALE_AFTER_MS), waits)

    return () => clearTimeout(timer)
  }, [active, receivedAt])

  const hadTime = useEverySecond(() => (hadTimeToAnswer() ? 1 : 0)) === 1
  const receiptAge = healthReceiptAge(receivedAt, Math.max(now, performance.now()))

  return {
    receiptAge,
    isStale: hadTime && receivedAt !== undefined && (receiptAge === null || receiptAge >= SNAPSHOT_STALE_AFTER_MS),
  }
}

/** Fetches the narrow peer list only while the Overview disclosure is open. */
export function useHealthPeers(enabled: boolean) {
  const query = useSWR(
    enabled ? "health-peers" : null,
    fetchPeerSessionsSnapshot,
    {
      refreshInterval: REFRESH_INTERVAL,
      revalidateOnFocus: true,
    }
  )

  return { ...query, ...useReceiptFreshness(query.data?.receivedAt, enabled) }
}

export function useHealthDetail() {
  const query = useSWR(
    "health-detail",
    fetchHealthDetailSnapshot,
    {
      refreshInterval: REFRESH_INTERVAL,
      revalidateOnFocus: true,
    }
  )

  return { ...query, ...useReceiptFreshness(query.data?.receivedAt, true) }
}

export function useStats() {
  return useSWR(
    "stats",
    api.getStats,
    {
      refreshInterval: REFRESH_INTERVAL,
      revalidateOnFocus: true,
    }
  )
}

/** `order` is from when this physical request was sent. */
export type SpeakerRoutesSnapshot = api.SpeakerRoutesResponse & { order: number }

export async function fetchSpeakerRoutesSnapshot(): Promise<SpeakerRoutesSnapshot> {
  const sent = nextOrder()
  const requestedAt = performance.now()

  const routes = await api.getSpeakerRoutes()
  recordControllerTime(routes.read_at, requestedAt)

  return { ...routes, order: sent }
}

/** The evidence for rules passes a slower interval; the inventory view keeps the default. */
export function useSpeakerRoutes(refreshInterval = REFRESH_INTERVAL) {
  return useSWR("speaker-routes", fetchSpeakerRoutesSnapshot, {
    refreshInterval,
    revalidateOnFocus: true,
  })
}

/**
 * This controller's POP, from the health snapshot the top bar already polls:
 * `undefined` while loading, `null` after a failed read or without a POP.
 */
export function useControllerPop(): string | null | undefined {
  const { data, error } = useSWR("health-detail", fetchHealthDetailSnapshot)

  if (error) return null

  return data ? data.pop || null : undefined
}

const answeredAt = new Map<string, number>()

/** A read of what changes by itself, with whether its answer can still be about now. No other read says that for it. */
function useOwnRead<Data>(key: Key, read: (() => Promise<Data>) | null, interval = REFRESH_INTERVAL) {
  const of = unstable_serialize(key)

  const fetcher = read && (async () => {
    const answer = await read()
    // SWR keeps the last object when nothing changed, so the time cannot be a part of it.
    answeredAt.set(of, performance.now())

    return answer
  })

  const { data, error, isLoading, mutate } = useSWR(key, fetcher, { refreshInterval: interval, revalidateOnFocus: true })
  // A longer time between two reads does not make the answer old. A read that takes long does, before it fails.
  const isLate = useIsLate(of, () => performance.now() - (answeredAt.get(of) ?? -Infinity) - (interval - REFRESH_INTERVAL))

  /** For an answer that a page has asked for itself, which `mutate` would leave as old as the one before. */
  const put = (answer: Data) => {
    answeredAt.set(of, performance.now())

    return mutate(answer, { revalidate: false })
  }

  return { data, error, isLoading, mutate, put, isOld: error !== undefined || (data !== undefined && isLate) }
}

/** `null` fetches nothing, for a query that depends on data still loading. */
export function useMitigations(params?: Parameters<typeof api.getMitigations>[0] | null) {
  const key = params === null ? null : params ? ["mitigations", JSON.stringify(params)] : "mitigations"

  return useOwnRead(key, () => api.getMitigations(params ?? undefined))
}

export function useMitigation(id: string | null) {
  return useOwnRead(id ? ["mitigation", id] : null, id ? () => api.getMitigation(id) : null)
}

type WithdrawalPatch = (row: api.Mitigation) => api.Mitigation

// A cached detail, another filter or a previous page can outlive its view.
// Keep the same retry guard on all of them until a fresh read replaces it.
export function useWithdrawalCache() {
  const { mutate } = useSWRConfig()

  return (patches: Map<string, WithdrawalPatch>, revalidate: boolean) => {
    const patch = (row: api.Mitigation) => patches.get(row.mitigation_id)?.(row) ?? row

    // A read started before the withdrawal cannot answer its revalidation.
    if (revalidate) api.invalidateMitigationRequestCache()

    return Promise.allSettled([
      // One page of rules, or a list that is read as a whole.
      mutate<api.MitigationsResponse | ListPage<api.Mitigation>>(
        (key) => key === "mitigations" || (Array.isArray(key) && key[0] === "mitigations"),
        (page) => page && ("rows" in page ? { ...page, rows: page.rows.map(patch) } : { ...page, mitigations: page.mitigations.map(patch) }),
        { revalidate },
      ),
      mutate<api.Mitigation>(
        (key) => Array.isArray(key) && key[0] === "mitigation" && patches.has(String(key[1])),
        (row) => row && patch(row),
        { revalidate },
      ),
    ])
  }
}

export function useSafelist() {
  return useOwnRead("safelist", api.getSafelist)
}

export function usePops() {
  return useSWR(
    "pops",
    api.getPops,
    {
      refreshInterval: 30000,
    }
  )
}

/** `null` skips the request. */
export function useEvents(params?: Parameters<typeof api.getEvents>[0] | null) {
  const key = params === null ? null : params ? ["events", JSON.stringify(params)] : "events"

  return useOwnRead(key, () => api.getEvents(params ?? undefined), refreshInterval(params?.limit ?? 0))
}

/** For the one report or rule that is open, never for a row of a list. */
export function useEvent(id: string | null) {
  return useOwnRead(id ? ["event", id] : null, id ? () => api.getEvent(id) : null)
}

/** It is written with the report, so it is read once. */
export function useObservedRules(eventId: string) {
  return useSWR(["observed-rules", eventId], async () => (await api.getObservedRules({ event_id: eventId })).observations, { revalidateOnFocus: false })
}

/** `null` skips the request, e.g. for a role that cannot read the audit. */
export function useAuditLog(params?: Parameters<typeof api.getAuditLog>[0] | null) {
  const key = params === null ? null : params ? ["audit", JSON.stringify(params)] : "audit"

  const fetcher = () => api.getAuditLog(params ?? undefined)

  return useSWR(key, fetcher, {
    refreshInterval: REFRESH_INTERVAL,
    revalidateOnFocus: true,
  })
}

/** Every action that the log has, for the filter. It reads the whole log, so it is asked for once. */
export function useAuditActions(enabled: boolean) {
  return useSWR(enabled ? ["audit", "actions"] : null, async () => (await api.getAuditLog({ limit: 1, include_actions: true })).actions ?? [], { revalidateOnFocus: false })
}

// Operator management (admin only); `enabled: false` skips the request for other roles.
export function useOperators(enabled = true) {
  return useSWR(
    enabled ? "operators" : null,
    api.getOperators,
    {
      refreshInterval: 0,
      revalidateOnFocus: true,
    }
  )
}

/** Directory accounts, deleted ones included (Admin session only); `enabled: false` skips the request. */
export function useSsoAccounts(enabled = true) {
  return useSWR(enabled ? "sso-accounts" : null, api.getSsoAccounts, { refreshInterval: 0, revalidateOnFocus: true })
}

const TOKEN_REFRESH_INTERVAL = 60_000
const TOKENS_STALE_AFTER_MS = 3 * TOKEN_REFRESH_INTERVAL

async function fetchApiTokensSnapshot() {
  return { tokens: await api.getApiTokens(), receivedAt: Date.now() }
}

/**
 * API tokens (Admin session only); the list never holds a secret. `now` advances every minute
 * and on focus, so an expiry is crossed on screen even while refreshes fail or hang.
 * `enabled: false` skips the request.
 */
export function useApiTokens(enabled = true) {
  const [tick, setTick] = useState(() => Date.now())
  const { data, error, isLoading, mutate } = useSWR(enabled ? "api-tokens" : null, fetchApiTokensSnapshot, { refreshInterval: TOKEN_REFRESH_INTERVAL, revalidateOnFocus: true })

  useEffect(() => {
    const update = () => setTick(Date.now())
    const timer = setInterval(update, TOKEN_REFRESH_INTERVAL)

    window.addEventListener("focus", update)
    document.addEventListener("visibilitychange", update)

    return () => {
      clearInterval(timer)
      window.removeEventListener("focus", update)
      document.removeEventListener("visibilitychange", update)
    }
  }, [])

  const now = Math.max(tick, data?.receivedAt ?? 0)

  return {
    tokens: data?.tokens,
    receivedAt: data?.receivedAt,
    error,
    now,
    // A failed first load stays on screen while it retries.
    isLoading: isLoading && !error,
    isStale: data !== undefined && (Boolean(error) || now - data.receivedAt > TOKENS_STALE_AFTER_MS),
    mutate,
  }
}

/** Rereads every configuration section after the controller reloads its files. */
export const refreshConfiguration = (mutate: ScopedMutator) => Promise.all(
  ["config-settings", "config-playbooks", "config-inventory", "alerting-config", "correlation-config"].map((key) => mutate(key)),
)

// Config endpoints (read-only, no auto-refresh)
export function useConfigSettings() {
  return useSWR(
    "config-settings",
    () => api.getConfigSettings(),
    { refreshInterval: 0, revalidateOnFocus: true }
  )
}

export function useConfigInventory() {
  return useSWR(
    "config-inventory",
    api.getConfigInventory,
    { refreshInterval: 0, revalidateOnFocus: true }
  )
}

export function useConfigPlaybooks(enabled = true) {
  return useSWR(
    enabled ? "config-playbooks" : null,
    api.getConfigPlaybooks,
    { refreshInterval: 0, revalidateOnFocus: true }
  )
}

export function useAlertingConfig() {
  return useSWR(
    "alerting-config",
    api.getAlertingConfig,
    { refreshInterval: 0, revalidateOnFocus: true }
  )
}

/** Outstanding scrubber diversions. The Scrubbers page and WebSocket refresh share this key. */
export function useDiversions() {
  return useOwnRead("scrubber-diversions", api.getDiversions)
}

export function useScrubbers() {
  return useOwnRead("scrubber-profiles", api.getScrubbers)
}

/** `limit` is for the reports and for the rules, each. */
export function useIpHistory(ip: string | null, limit: number) {
  return useOwnRead(ip ? ["ip-history", ip, limit] : null, ip ? () => api.getIpHistory(ip, limit) : null, refreshInterval(limit))
}

const OUTGOING_INTERVAL = 60_000

/** Which own addresses sent attacks in the last `days`. Each read costs the controller the whole period, and little changes. */
export function useOutgoingReport(days: number | null) {
  return useOwnRead(days === null ? null : ["outgoing-attacks", days], days === null ? null : () => {
    const end = controllerNow()

    return api.getOutgoingReport({ start: new Date(end - days * 86_400_000).toISOString(), end: new Date(end).toISOString() })
  }, OUTGOING_INTERVAL)
}

export function useNotificationPreferences() {
  return useSWR(
    "notification-preferences",
    api.getNotificationPreferences,
    { refreshInterval: 0, revalidateOnFocus: true }
  )
}

// Signal Groups (Correlation Engine)

/** The open groups, which the shell and the Groups page share. More than this many are not counted. */
export const OPEN_GROUPS = { status: "open", limit: 1000 }

export function useSignalGroups(params?: {
  status?: string
  vector?: string
  limit?: number
  start?: string
  end?: string
}) {
  const key = params ? ["signal-groups", JSON.stringify(params)] : "signal-groups"

  return useOwnRead(key, () => api.getSignalGroups(params))
}

export function useSignalGroupDetail(id: string | null) {
  return useOwnRead(id ? ["signal-group", id] : null, id ? () => api.getSignalGroupDetail(id) : null)
}

const DETECTOR_READS = { refreshInterval: 30_000, revalidateOnFocus: true }

/** The newest reports of the last 24 hours, at most 1,000, and when that time began. */
export function useDayOfReports() {
  return useOwnRead("detector-day", async () => {
    const start = controllerNow() - 86_400_000

    return { start, ...await api.getEvents({ start: new Date(start).toISOString(), limit: 1000 }) }
  }, DETECTOR_READS.refreshInterval)
}

/** The newest stored report of each of these detectors, however old, or null. */
export function useNewestReports(names: string[] | null) {
  const { data, error, isLoading, mutate } = useSWR(names && ["detector-newest", ...names], async () => {
    const found = await Promise.all((names ?? []).map(async (source) => [source, (await api.getEvents({ source, limit: 1 })).events.at(0) ?? null] as const))

    return { reports: new Map(found), receivedAt: performance.now() }
  }, { ...DETECTOR_READS, keepPreviousData: true })

  // What was read for other detectors stays until the next answer, so the time is a part of it.
  const isLate = useIsLate(names?.join() ?? "", () => (names && data ? performance.now() - data.receivedAt - (DETECTOR_READS.refreshInterval - REFRESH_INTERVAL) : 0))

  return { data: data?.reports, error, isLoading, mutate, isOld: error !== undefined || isLate }
}

export function useCorroboratorActivity() {
  return useOwnRead("corroborator-activity", api.getCorroboratorActivity, DETECTOR_READS.refreshInterval)
}

export function useCorrelationConfig() {
  return useSWR(
    "correlation-config",
    api.getCorrelationConfigResponse,
    {
      refreshInterval: 0,
      revalidateOnFocus: true,
    }
  )
}

/** Admin only; `null` skips the request for other roles. */
export function useCachedCorroborators(params: {
  source?: string
  limit?: number
} | null = {}) {
  const key = params === null ? null : `cached-corroborators:${params.source ?? ""}:${params.limit ?? 100}`

  return useOwnRead(key, () => api.getCachedCorroborators(params ?? {}), DETECTOR_READS.refreshInterval)
}
