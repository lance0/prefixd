"use client"

import Link from "next/link"
import { useState, type ReactNode } from "react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { useHealthDetail } from "@/hooks/use-api"
import { useDataFreshness } from "@/hooks/use-data-freshness"
import { useWebSocket, type ConnectionState } from "@/hooks/use-websocket"
import type { HealthResponse } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { formatRelative } from "@/lib/format"
import type { DataFreshness, FreshnessState } from "@/lib/freshness"
import { cn } from "@/lib/utils"

const WORD: Record<FreshnessState, string> = {
  connecting: "Connecting", live: "Connected", polling: "Polling", stale: "Stale", offline: "No answer",
}

function feedText(state: ConnectionState): string {
  switch (state) {
    case "connected":
      return "Realtime feed connected. The page also asks every 5 seconds."
    case "connecting":
      return "Connecting to the realtime feed. The page asks every 5 seconds while this tab is visible."
    case "polling":
    case "disconnected":
    case "error":
      return "Realtime feed unavailable, so new events are not announced. The page asks every 5 seconds while this tab is visible. Next.js alone needs a WebSocket upgrade proxy for /v1/ws/feed, such as nginx."
  }
}

/** "12s ago", measured from the browser's receipt of the last successful answer. */
const ago = (ageMs: number) => formatRelative(0, ageMs)

function dataText({ state, ageMs }: DataFreshness): string {
  const last = ageMs === null ? "no successful API response yet" : `last successful API response ${ago(ageMs)}`

  switch (state) {
    case "connecting":
      return "Waiting for the first API response."
    case "live":
    case "polling":
      return `Data is current; ${last}.`
    case "stale":
      return `Data on screen may be out of date: ${last}.`
    case "offline":
      return `API requests are failing; data on screen is out of date: ${last}.`
  }
}

function speakerText(health: HealthResponse, formatClock: (value: number) => string): string {
  const speaker = health.speaker

  if (!speaker) return "Unknown"
  const readAt = Date.parse(speaker.daemon?.observed_at ?? "")

  switch (speaker.daemon?.status) {
    case "observed": {
      const state = speaker.daemon.ready === false ? "not ready, " : ""

      return `${speaker.backend}, ${state}${Number.isNaN(readAt) ? "read time unknown" : `last read ${formatClock(readAt)}`}`
    }

    case "error":
      return `${speaker.backend}, last read failed`
    default:
      return `${speaker.backend}, reports no health of its own`
  }
}

function routersText({ router_sessions: router }: HealthResponse): string {
  if (router?.status === "no_peers") return "None configured"

  if (router?.status !== "observed" || router.configured === undefined || router.established === undefined) return "Unknown"
  const enabled = router.configured - (router.disabled ?? 0)

  return `${router.established} of ${enabled} connected${router.disabled ? `, ${router.disabled} disabled` : ""}`
}

export function databaseText({ database }: HealthResponse): string {
  return database === "connected" ? "Connected" : "Not connected"
}

function automationText({ automation }: HealthResponse): string {
  if (automation?.state === "active") return "On"

  return automation?.state === "paused" ? "Paused" : "Unknown"
}

export function incidentText({ operations }: HealthResponse): string {
  switch (operations?.status) {
    case "ok":
      return "No open incident"
    case "degraded":
      return (operations.incidents?.length ?? 0) > 1 ? `${operations.incidents.length} incidents open` : "Incident open"
    case "not_evaluated":
      return "Not evaluated"
    case "unknown":
      // A detector has up to its whole interval for the first heartbeat. That is no problem.
      if (operations.reason === "detector_waiting") return "Waiting for a detector"

      return operations.reason === "not_confirmed" ? "Not confirmed yet" : "Unknown"
    default:
      return "Unknown"
  }
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return <><dt className="text-muted-foreground">{label}</dt><dd className="min-w-0 wrap-break-word">{children}</dd></>
}

/** The word at the top of every page that says how current it is, and what is behind it. */
export function LivePanel() {
  const [open, setOpen] = useState(false)
  const { connectionState } = useWebSocket()
  const freshness = useDataFreshness(connectionState)
  const { data, error, isStale } = useHealthDetail()
  const { formatClock } = useTimeFormat()
  const word = WORD[freshness.state]
  const old = freshness.state === "stale" || freshness.state === "offline"
  // An old answer says nothing about now.
  const health = error || isStale || old ? undefined : data
  const know = (read: (health: HealthResponse) => string) => (health ? read(health) : "Unknown")

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger className={cn("flex h-9 items-center gap-2 rounded-lg px-2.5 text-muted-foreground hover:bg-accent hover:text-foreground max-md:h-10", old && "font-medium text-destructive hover:text-destructive")}>
        <span aria-hidden="true" className={cn("size-2 rounded-full", old ? "bg-destructive" : freshness.state === "live" ? "bg-success" : "border-[1.5px] border-current")} /><span className={cn(old ? "@max-[26rem]/bar:sr-only" : "max-sm:sr-only")}>{word}</span>
      </PopoverTrigger>
      <span role="status" className="sr-only">{old || freshness.state === "polling" ? `${word}. ${feedText(connectionState)}` : word}</span>
      <PopoverContent aria-label="Connection to the controller">
        <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-1.5">
          <Fact label="Updated">
            {freshness.ageMs === null ? "Never" : `${ago(freshness.ageMs)}, ${formatClock(controllerNow() - freshness.ageMs)}`}
          </Fact>
          <Fact label="Speaker">{know((current) => speakerText(current, formatClock))}</Fact>
          <Fact label="Routers">{know(routersText)}</Fact>
          <Fact label="Database">{know(databaseText)}</Fact>
          <Fact label="Automation">{know(automationText)}</Fact>
          <Fact label="Incident check">{know(incidentText)}</Fact>
        </dl>
        <p className="mt-3 text-pretty text-xs text-muted-foreground">{dataText(freshness)} {feedText(connectionState)}</p>
        <p className="mt-3 text-pretty text-xs text-muted-foreground">A connected router is not proof that it applies a rule.</p>
        <Link href="/admin" onClick={() => setOpen(false)} className="mt-3 inline-block rounded-sm font-medium underline-offset-4 hover:underline">System details</Link>
      </PopoverContent>
    </Popover>
  )
}
