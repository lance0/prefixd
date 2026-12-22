"use client"

import { useEffect, useState } from "react"
import useSWR, { useSWRConfig, type ScopedMutator } from "swr"
import useSWRInfinite from "swr/infinite"
import * as api from "@/lib/api"
import { recordControllerTime } from "@/lib/controller-clock"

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

// Client receipt time belongs to the SWR snapshot, never the public API schema.
export type HealthDetailSnapshot = api.HealthResponse & { receivedAt: number }

export async function fetchHealthDetailSnapshot(): Promise<HealthDetailSnapshot> {
  return { ...await api.getHealthDetail(), receivedAt: performance.now() }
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

  const receiptAge = healthReceiptAge(receivedAt, Math.max(now, performance.now()))

  return {
    receiptAge,
    isStale: receivedAt !== undefined && (receiptAge === null || receiptAge >= SNAPSHOT_STALE_AFTER_MS),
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

/** `requestedAt` is the client's monotonic clock when this physical request started. */
export type SpeakerRoutesSnapshot = api.SpeakerRoutesResponse & { requestedAt: number }

export async function fetchSpeakerRoutesSnapshot(): Promise<SpeakerRoutesSnapshot> {
  const requestedAt = performance.now()

  const routes = await api.getSpeakerRoutes()
  recordControllerTime(routes.read_at, requestedAt)

  return { ...routes, requestedAt }
}

/** The evidence ladder passes a slower interval; the inventory view keeps the default. */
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

/** `null` fetches nothing, for a query that depends on data still loading. */
export function useMitigations(params?: Parameters<typeof api.getMitigations>[0] | null) {
  const key = params === null ? null : params ? ["mitigations", JSON.stringify(params)] : "mitigations"

  const fetcher = () => api.getMitigations(params ?? undefined)

  return useSWR(key, fetcher, {
    refreshInterval: REFRESH_INTERVAL,
    revalidateOnFocus: true,
  })
}

export function useMitigation(id: string | null) {
  const fetcher = () => api.getMitigation(id!)

  return useSWR(
    id ? ["mitigation", id] : null,
    fetcher,
    {
      refreshInterval: REFRESH_INTERVAL,
    }
  )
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
      mutate<api.MitigationsResponse>(
        (key) => key === "mitigations" || (Array.isArray(key) && key[0] === "mitigations"),
        (page) => page && { ...page, mitigations: page.mitigations.map(patch) },
        { revalidate },
      ),
      mutate<api.Mitigation>(
        (key) => Array.isArray(key) && key[0] === "mitigation" && patches.has(key[1]),
        (row) => row && patch(row),
        { revalidate },
      ),
    ])
  }
}

export function useSafelist() {
  return useSWR(
    "safelist",
    api.getSafelist,
    {
      refreshInterval: REFRESH_INTERVAL,
    }
  )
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

  const fetcher = () => api.getEvents(params ?? undefined)

  return useSWR(key, fetcher, {
    refreshInterval: REFRESH_INTERVAL,
    revalidateOnFocus: true,
  })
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

// Parallel fetch all dashboard data in one request (async-parallel pattern)
export function useDashboard() {
  return useSWR(
    "dashboard",
    api.getDashboardData,
    {
      refreshInterval: REFRESH_INTERVAL,
      revalidateOnFocus: true,
    }
  )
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
 */
export function useApiTokens() {
  const [tick, setTick] = useState(() => Date.now())
  const { data, error, isLoading, mutate } = useSWR("api-tokens", fetchApiTokensSnapshot, { refreshInterval: TOKEN_REFRESH_INTERVAL, revalidateOnFocus: true })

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
    api.getConfigSettings,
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

export function useTimeseries(metric?: string, range?: string, bucket?: string) {
  const key = ["timeseries", metric || "mitigations", range || "24h", bucket || "1h"]

  return useSWR(
    key,
    () => api.getTimeseries({ metric, range, bucket }),
    {
      refreshInterval: 30000,
      revalidateOnFocus: true,
    }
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
  return useSWR("scrubber-diversions", api.getDiversions, { refreshInterval: REFRESH_INTERVAL })
}

export function useIpHistory(ip: string | null) {
  return useSWR(
    ip ? ["ip-history", ip] : null,
    () => api.getIpHistory(ip!),
    {
      refreshInterval: 0,
      revalidateOnFocus: true,
    }
  )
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

  const fetcher = () => api.getSignalGroups(params)

  return useSWR(key, fetcher, {
    refreshInterval: REFRESH_INTERVAL,
    revalidateOnFocus: true,
  })
}

export function useSignalGroupsPaginated(params?: {
  status?: string
  vector?: string
  limit?: number
  start?: string
  end?: string
}) {
  const limit = params?.limit ?? 25

  const getKey = (pageIndex: number, previousPageData: api.SignalGroupsResponse | null) => {
    if (previousPageData && !previousPageData.has_more) return null
    const cursor = previousPageData?.next_cursor ?? undefined

    return ["signal-groups-page", JSON.stringify({ ...params, limit, cursor })]
  }

  const fetcher = async (_key: string[]): Promise<api.SignalGroupsResponse> => {
        const parsedParams = JSON.parse(_key[1])

        return api.getSignalGroups(parsedParams)
      }

  return useSWRInfinite(getKey, fetcher, {
    refreshInterval: REFRESH_INTERVAL,
    revalidateAll: true,
    revalidateOnFocus: true,
  })
}

export function useSignalGroupDetail(id: string | null) {
  const fetcher = () => api.getSignalGroupDetail(id!)

  return useSWR(
    id ? ["signal-group", id] : null,
    fetcher,
    {
      refreshInterval: REFRESH_INTERVAL,
    }
  )
}

export function useSignalSources() {
  return useSWR(
    "signal-sources",
    api.getSignalSources,
    {
      refreshInterval: 30000,
      revalidateOnFocus: true,
    }
  )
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

  return useSWR(
    key,
    () => api.getCachedCorroborators(params ?? {}),
    {
      refreshInterval: 30_000,
      revalidateOnFocus: true,
    },
  )
}
