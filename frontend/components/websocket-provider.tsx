"use client"

import React, { createContext, useContext, useState, useEffect, useRef, useCallback, useMemo } from "react"
import Link from "next/link"
import { useSWRConfig, type Arguments } from "swr"
import { useSWR } from "@/hooks/use-swr"
import { toast } from "@/components/ui/toast"
import { useTimeZone } from "@/components/time-zone-provider"
import { displayHour } from "@/lib/format"
import { STALE_AFTER_MS } from "@/lib/freshness"
import type { WsMessage, ConnectionState } from "@/hooks/use-websocket-types"
import { forgetPendingReads, getNotificationPreferences, invalidateMitigationRequestCache, type NotificationPreferences } from "@/lib/api"
import { useHealth } from "@/hooks/use-api"
import type { LiveRules } from "@/hooks/use-now"
import { actionName } from "@/lib/change"
import { actionWords, vectorName } from "@/lib/rule-row"
import { operationsCauseText } from "@/components/dashboard/status-pill"

function getWsBase(): string {
  if (typeof window === "undefined") return "ws://127.0.0.1"
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:"

  return `${proto}//${window.location.host}`
}

interface WebSocketContextValue {
  connectionState: ConnectionState
  lastMessage: WsMessage | null
  connect: () => void
  disconnect: () => void
  isConnected: boolean
}

const CRITICAL_EVENTS = new Set(["mitigation.created", "operations.degraded"])

const WS_TO_ALERT_EVENT = new Map([
  ["mitigation_created", "mitigation.created"],
  // A TTL extension from a repeat detector event; no code path escalates.
  ["mitigation_updated", "mitigation.created"],
  ["mitigation_withdrawn", "mitigation.withdrawn"],
  ["mitigation_expired", "mitigation.expired"],
  ["resync_required", "config.reloaded"],
])

/** The resource an SWR key names: a string key itself, or the first element of a tuple key. */
function swrResource(key: Arguments): string | null {
  // SAFETY: an SWR key is a value or a tuple of values.
  const first = (Array.isArray(key) ? key[0] : key) as Arguments

  return first && !(first instanceof Object) ? String(first) : null
}

function shouldShowAlertEvent(alertEvent: string, prefs: NotificationPreferences | undefined, timeZone: string): boolean {
  if (!prefs) return true

  if (prefs.muted_events.includes(alertEvent)) return false

  const { quiet_hours_start: start, quiet_hours_end: end } = prefs
  if (start === null || end === null || CRITICAL_EVENTS.has(alertEvent)) return true

  const hour = displayHour(new Date(), timeZone)
  const inQuiet = start <= end ? hour >= start && hour < end : hour >= start || hour < end

  return !inQuiet
}

export function shouldShowToast(wsType: string, prefs: NotificationPreferences | undefined, timeZone = "UTC"): boolean {
  const alertEvent = WS_TO_ALERT_EVENT.get(wsType)

  if (!alertEvent) return true

  return shouldShowAlertEvent(alertEvent, prefs, timeZone)
}

export function shouldShowOperationsToast(
  status: "open" | "resolved",
  prefs: NotificationPreferences | undefined,
  timeZone = "UTC"
): boolean {
  return shouldShowAlertEvent(
    status === "resolved" ? "operations.recovered" : "operations.degraded",
    prefs, timeZone
  )
}

/** The news about a rule in one line. A longer time is none: every further report of an attack extends its rule. */
function ruleNews(message: WsMessage, live: Pick<LiveRules, "mitigations"> | undefined): { title: string; detail?: string } | null {
  if (message.type === "mitigation_created") {
    const { victim_ip: address, vector } = message.mitigation

    return { title: `${actionName("create")}: ${address}`, detail: `${vectorName(vector)}, ${actionWords(message.mitigation)}` }
  }

  if (message.type !== "mitigation_withdrawn" && message.type !== "mitigation_expired") return null
  // The feed has only the ID of a rule that ended.
  const address = live?.mitigations.find((rule) => rule.mitigation_id === message.mitigation_id)?.victim_ip
  const what = actionName(message.type === "mitigation_withdrawn" ? "withdraw" : "expire")

  return { title: address ? `${what}: ${address}` : what }
}

/**
 * An open or a newly added cause raises the degraded toast, and a resolve the
 * recovered toast. A cause clearing within an open incident only refreshes the
 * view. Without a previous frame for this incident, an open frame counts as new.
 */
export function operationsToastRaised(
  previous: string[] | undefined,
  incident: { status: "open" | "resolved"; causes: string[] }
): boolean {
  if (incident.status === "resolved" || !previous) return true

  return incident.causes.some(cause => !previous.includes(cause))
}

const RECONNECT_STEP_MS = 3000
const RECONNECT_CAP_MS = 30_000

/** Three seconds more per failed attempt, plus up to three of jitter, 30 seconds at most. */
function reconnectDelay(attempt: number): number {
  return Math.min(RECONNECT_STEP_MS * attempt, RECONNECT_CAP_MS - RECONNECT_STEP_MS) + Math.random() * RECONNECT_STEP_MS
}

interface RuleCounts { added: number; ended: number }

type GapSummary = { kind: "counts"; counts: RuleCounts } | { kind: "unknown" }

interface PendingGap {
  /** Active rule IDs known when the first gap started, or null when they were not known. */
  before: Set<string> | null
  /** Raised by each further gap so an answer to an older one is ignored. */
  epoch: number
}

/** The active rule IDs in the cached answer, or null when that answer is missing, failed or old: changes since then may be from before the gap. */
function activeRuleIds(item: { data?: LiveRules; error?: unknown } | undefined): Set<string> | null {
  if (!item || item.error !== undefined || !item.data || !Array.isArray(item.data.mitigations)) return null
  if (!(performance.now() - item.data.receivedAt <= STALE_AFTER_MS)) return null

  return new Set(item.data.mitigations.map((rule) => rule.mitigation_id))
}

/** Each part follows the visibility of the rule message it stands for. An ended rule cannot be split into expired and withdrawn. */
function visibleRuleCounts(
  counts: RuleCounts,
  prefs: NotificationPreferences | undefined,
  timeZone: string
): RuleCounts {
  const added = shouldShowAlertEvent("mitigation.created", prefs, timeZone) ? counts.added : 0
  const ended = shouldShowAlertEvent("mitigation.withdrawn", prefs, timeZone) && shouldShowAlertEvent("mitigation.expired", prefs, timeZone) ? counts.ended : 0

  return { added, ended }
}

function ruleSummaryText({ added, ended }: RuleCounts): string | null {
  const parts: string[] = []

  if (added > 0) parts.push(`${added} ${added === 1 ? "rule" : "rules"} added`)
  if (ended > 0) parts.push(added > 0 ? `${ended} ended` : `${ended} ${ended === 1 ? "rule" : "rules"} ended`)

  return parts.length ? `While the connection was lost: ${parts.join(", ")}.` : null
}

/** Resources the live feed reports on. */
function isLiveKey(key: Arguments): boolean {
  const k = swrResource(key)

  return k !== null && (
    k.startsWith("mitigations") ||
    k === "live-rules" ||
    k.startsWith("events") ||
    k.startsWith("scrubber-") ||
    k === "stats" ||
    k === "health-detail" ||
    k.startsWith("signal-groups")
  )
}

const REFRESH_COOLDOWN_MS = 500
const REFRESH_TIMEOUT_MS = 5000

interface RefreshCoalescer {
  request: () => void
  shown: () => void
  stop: () => void
}

/** One refresh at a time: the first starts at once, and later requests share the next one. */
function refreshCoalescer(run: () => Promise<void>): RefreshCoalescer {
  let needed = false
  let timer: NodeJS.Timeout | undefined
  let turn = 0

  const next = () => {
    timer = undefined
    if (needed && !document.hidden) start()
  }
  const start = () => {
    const mine = ++turn
    const done = () => {
      if (mine !== turn) return
      clearTimeout(timer)
      timer = setTimeout(next, REFRESH_COOLDOWN_MS)
    }
    needed = false
    timer = setTimeout(next, REFRESH_TIMEOUT_MS)
    void run().then(done, done)
  }

  return {
    request: () => { needed = true; if (timer === undefined) next() },
    shown: () => { if (timer === undefined) next() },
    stop: () => { turn++; needed = false; clearTimeout(timer); timer = undefined },
  }
}

const refreshKey = (key: Arguments): boolean =>
  swrResource(key) === "live-rules" || (swrResource(key)?.startsWith("mitigations") ?? false)

const WebSocketContext = createContext<WebSocketContextValue | null>(null)

/** `quiet` raises no messages, for a screen where nobody can dismiss them. */
export function WebSocketProvider({ children, quiet = false }: { children: React.ReactNode; quiet?: boolean }) {
  const connectionTimeout = 10000

  const [connectionState, setConnectionState] = useState<ConnectionState>("disconnected")
  const [lastMessage, setLastMessage] = useState<WsMessage | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectAttemptsRef = useRef(0)
  /** Set by an explicit disconnect or unmount; only `connect` clears it. */
  const stoppedRef = useRef(false)
  /** The feed failed or was closed since it was last open, so frames may have been missed. */
  const gapRef = useRef(false)
  /** This provider has opened the feed at least once; failures before that are not a lost connection. */
  const everOpenedRef = useRef(false)
  const pendingGapRef = useRef<PendingGap | null>(null)
  const gapEpochRef = useRef(0)
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null)
  const connectionTimeoutRef = useRef<NodeJS.Timeout | null>(null)
  const { mutate, cache } = useSWRConfig()
  // A refresh must not take the answer of a read that began before it: that one can hang, or be older than the news.
  const refreshes = useMemo(() => ({
    rules: refreshCoalescer(async () => {
      invalidateMitigationRequestCache()
      await mutate(refreshKey)
    }),
    stats: refreshCoalescer(async () => {
      forgetPendingReads("/v1/stats")
      await mutate("stats")
    }),
    scrubbers: refreshCoalescer(async () => {
      forgetPendingReads("/v1/scrubbers", "/v1/diversions")
      await mutate((key) => swrResource(key)?.startsWith("scrubber-") ?? false)
    }),
    health: refreshCoalescer(async () => {
      forgetPendingReads("/v1/health/detail")
      await mutate("health-detail")
    }),
  }), [mutate])

  // Preferences belong to a signed-in session: `none` mode and mTLS clients get 403, so they
  // use the defaults instead of an error and its retries.
  const { data: health } = useHealth()

  const { data: notifPrefs } = useSWR<NotificationPreferences>(
    health?.auth_mode === "credentials" ? "notification-preferences" : null,
    getNotificationPreferences,
    { refreshInterval: 0, revalidateOnFocus: false }
  )

  const { timeZone } = useTimeZone()
  const notifications = useRef({ prefs: notifPrefs, timeZone })
  const operationsCausesRef = useRef(new Map<string, string[]>())
  useEffect(() => { notifications.current = { prefs: notifPrefs, timeZone } }, [notifPrefs, timeZone])

  const beginGap = useCallback((compare: boolean) => {
    if (!compare) return

    const epoch = ++gapEpochRef.current

    if (pendingGapRef.current) pendingGapRef.current.epoch = epoch
    else pendingGapRef.current = { before: activeRuleIds(cache.get("live-rules") as { data?: LiveRules; error?: unknown } | undefined), epoch }
  }, [cache])

  const showGapSummary = useCallback((summary: GapSummary) => {
    if (quiet || document.querySelector("[data-shows-rules]")) return

    const { prefs, timeZone } = notifications.current
    let text: string | null

    if (summary.kind === "unknown") {
      const anyVisible = shouldShowAlertEvent("mitigation.created", prefs, timeZone)
        || (shouldShowAlertEvent("mitigation.withdrawn", prefs, timeZone) && shouldShowAlertEvent("mitigation.expired", prefs, timeZone))

      text = anyVisible ? "Rules may have changed while the connection was lost." : null
    } else {
      text = ruleSummaryText(visibleRuleCounts(summary.counts, prefs, timeZone))
    }

    if (text) toast.info(text, { subject: "rules", brief: true, description: <Link href="/mitigations" className="underline underline-offset-2">Rules</Link> })
  }, [quiet])

  const settleGap = useCallback(async (pending: PendingGap, startedAt: number, live: Promise<unknown>) => {
    const epoch = pending.epoch
    await live.catch(() => undefined)

    if (pendingGapRef.current !== pending || pending.epoch !== epoch) return
    pendingGapRef.current = null

    const item = cache.get("live-rules") as { data?: LiveRules; error?: unknown } | undefined
    const rules = item?.error === undefined ? item?.data : undefined
    const current = rules !== undefined && typeof rules.requestedAt === "number" && rules.requestedAt >= startedAt && Array.isArray(rules.mitigations)

    if (!pending.before || !rules || !current) {
      showGapSummary({ kind: "unknown" })

      return
    }

    const after = new Set(rules.mitigations.map((rule) => rule.mitigation_id))
    const counts = { added: 0, ended: 0 }

    for (const id of after) if (!pending.before.has(id)) counts.added++
    for (const id of pending.before) if (!after.has(id)) counts.ended++

    if (counts.added > 0 || counts.ended > 0) showGapSummary({ kind: "counts", counts })
  }, [cache, showGapSummary])

  const openSocket = useCallback(() => {
    if (stoppedRef.current) return

    if (wsRef.current && wsRef.current.readyState <= WebSocket.OPEN) {
      return
    }

    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
      reconnectTimeoutRef.current = null
    }

    setConnectionState(reconnectAttemptsRef.current === 0 ? "connecting" : "polling")

    const refresh = (matches: (key: Arguments) => boolean, awaitLive = false) => {
      // A list that is still on its way can be from before the change that the feed reports.
      invalidateMitigationRequestCache()

      if (!awaitLive) {
        void mutate(matches)

        return null
      }

      const startedAt = performance.now()
      const live = mutate("live-rules")
      void mutate((key) => swrResource(key) !== "live-rules" && matches(key))

      return { startedAt, live }
    }

    // Browsers report a refused upgrade (401 included) exactly like an outage, so every failure
    // retries. An ended session stops here by unmounting: the next poll gets the coded 401 and
    // RequireAuth drops this provider.
    const scheduleReconnect = () => {
      gapRef.current = true
      beginGap(everOpenedRef.current)
      reconnectAttemptsRef.current++
      reconnectTimeoutRef.current = setTimeout(() => {
        reconnectTimeoutRef.current = null

        // The visibility handler reconnects when the tab is shown.
        if (!document.hidden) openSocket()
      }, reconnectDelay(reconnectAttemptsRef.current))
    }

    try {
      const ws = new WebSocket(`${getWsBase()}/v1/ws/feed`)
      wsRef.current = ws
      let openedAt: number | null = null

      const usePolling = () => {
        if (wsRef.current !== ws) return
        wsRef.current = null

        if (connectionTimeoutRef.current) {
          clearTimeout(connectionTimeoutRef.current)
          connectionTimeoutRef.current = null
        }

        // Retire this attempt before closing: late events must not replace a newer socket.
        ws.onopen = null
        ws.onmessage = null
        ws.onclose = null
        ws.onerror = null
        ws.close()
        setConnectionState("polling")

        // A feed that opens and drops at once keeps backing off.
        if (openedAt !== null && performance.now() - openedAt >= RECONNECT_CAP_MS) reconnectAttemptsRef.current = 0
        scheduleReconnect()
      }

      // An origin without an upgrade route can also leave the handshake pending.
      connectionTimeoutRef.current = setTimeout(usePolling, connectionTimeout)

      ws.onopen = () => {
        if (wsRef.current !== ws) return

        if (connectionTimeoutRef.current) {
          clearTimeout(connectionTimeoutRef.current)
          connectionTimeoutRef.current = null
        }

        setConnectionState("connected")
        openedAt = performance.now()
        everOpenedRef.current = true

        // Panels that hold an error may wait 30 seconds for their next read, so refresh once now.
        // Missed frames are gone: this updates the data; only the rule change summary is raised.
        if (gapRef.current) {
          gapRef.current = false
          const pending = pendingGapRef.current
          const work = refresh(isLiveKey, pending !== null)

          if (pending && work) void settleGap(pending, work.startedAt, work.live)
        }
      }

      ws.onmessage = (event) => {
        if (wsRef.current !== ws) return

        try {
          // SAFETY: only the controller sends on this feed, and it sends text.
          const message = JSON.parse(event.data as string) as WsMessage
          setLastMessage(message)

          const { prefs, timeZone } = notifications.current
          const showToast = !quiet && shouldShowToast(message.type, prefs, timeZone)

          // Handle resync_required by invalidating SWR caches
          if (message.type === "resync_required") {
            beginGap(true)
            const pending = pendingGapRef.current
            const work = refresh(isLiveKey, true)

            if (pending && work) void settleGap(pending, work.startedAt, work.live)
            if (showToast) toast.info("Some live updates were missed, so all is read again")
          }

          // Invalidate relevant caches based on message type
          // SWR keys match hook keys: "mitigations", "stats", "events"
          if (
            message.type === "mitigation_created" ||
            message.type === "mitigation_updated" ||
            message.type === "mitigation_expired" ||
            message.type === "mitigation_withdrawn"
          ) {
            // The overview and the list of rules show these changes themselves.
            if (showToast && !document.querySelector("[data-shows-rules]")) {
              // SAFETY: only `useNow` writes under this key.
              const news = ruleNews(message, cache.get("live-rules")?.data as LiveRules | undefined)

              // One line for all rules, so that many at once stay one line.
              if (news) toast.info(news.title, { description: news.detail, subject: "rules", brief: true })
            }

            // Invalidate all mitigation-related keys (including those with params)
            refreshes.rules.request()
            refreshes.stats.request()
          }

          if (message.type === "diversion_updated" || message.type === "scrubber_updated") {
            refreshes.scrubbers.request()
          }

          if (message.type === "operations_incident") {
            const incident = message.incident
            refreshes.health.request()
            const raise = operationsToastRaised(operationsCausesRef.current.get(incident.incident_id), incident)

            if (incident.status === "resolved") operationsCausesRef.current.delete(incident.incident_id)
            else operationsCausesRef.current.set(incident.incident_id, incident.causes)

            if (raise && !quiet && shouldShowOperationsToast(incident.status, prefs, timeZone)) {
              const subject = `operations:${incident.kind}`
              const label = incident.kind === "detector" ? "Detector incident" : incident.kind === "controller" ? "Controller incident" : "Incident"

              if (incident.status === "resolved") {
                toast.success(`${label} resolved`, { subject, description: `Location ${incident.pop}` })
              } else {
                toast.warning(`${label} open`, { subject, brief: true, description: `${incident.pop}: ${operationsCauseText(incident.causes)}` })
              }
            }
          }
        } catch (error) {
          console.error("Failed to parse WebSocket message:", error)
        }
      }

      ws.onclose = usePolling
      ws.onerror = usePolling
    } catch (error) {
      console.error("Failed to create WebSocket:", error)
      setConnectionState("polling")
      scheduleReconnect()
    }
  }, [mutate, cache, quiet, beginGap, settleGap, refreshes])

  const connect = useCallback(() => {
    stoppedRef.current = false
    openSocket()
  }, [openSocket])

  const disconnect = useCallback(() => {
    stoppedRef.current = true
    for (const refresher of Object.values(refreshes)) refresher.stop()

    // Closing a feed that never opened, as StrictMode's remount does, misses nothing.
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      gapRef.current = true
      beginGap(everOpenedRef.current)
    }

    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current)
      reconnectTimeoutRef.current = null
    }

    if (connectionTimeoutRef.current) {
      clearTimeout(connectionTimeoutRef.current)
      connectionTimeoutRef.current = null
    }

    reconnectAttemptsRef.current = 0
    const ws = wsRef.current
    wsRef.current = null
    ws?.close()
    setConnectionState("polling")
  }, [beginGap, refreshes])

  // Auto-connect on mount
  useEffect(() => {
    connect()

    return () => {
      disconnect()
    }
  }, [connect, disconnect])

  useEffect(() => {
    const handleVisibility = () => {
      if (document.hidden) return
      for (const refresher of Object.values(refreshes)) refresher.shown()
      if (wsRef.current?.readyState !== WebSocket.OPEN) {
        reconnectAttemptsRef.current = 0
        openSocket()
      }
    }

    document.addEventListener("visibilitychange", handleVisibility)

    return () => document.removeEventListener("visibilitychange", handleVisibility)
  }, [openSocket, refreshes])

  const value = useMemo(
    () => ({
      connectionState,
      lastMessage,
      connect,
      disconnect,
      isConnected: connectionState === "connected",
    }),
    [connectionState, lastMessage, connect, disconnect]
  )

  return <WebSocketContext.Provider value={value}>{children}</WebSocketContext.Provider>
}

export function useWebSocketContext() {
  const context = useContext(WebSocketContext)

  if (!context) {
    throw new Error("useWebSocketContext must be used within a WebSocketProvider")
  }

  return context
}
