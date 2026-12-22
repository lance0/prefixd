"use client"

import { useId, useState } from "react"
import { ChevronDown } from "lucide-react"
import type { HealthResponse, PeerSessionsResponse, RouterDownPeer, RouterSessionsHealth } from "@/lib/api"
import { useHealthDetail, useHealthPeers } from "@/hooks/use-api"
import { cn } from "@/lib/utils"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusPill, healthTone } from "@/components/dashboard/status-pill"
import { heldPeerState, peerAdminState, peerAdminValue, type PeerAdminStateDescription } from "@/components/dashboard/peer-admin-state"
import { PeerStateRow, peerProjectionRows } from "@/components/dashboard/peer-session-list"
import { useTimeFormat } from "@/components/time-zone-provider"
import { compactControllerBuild } from "@/lib/controller-build"
import { formatControllerUptime } from "@/lib/format"

interface PeerAdminNotice {
  peer: string
  description?: string
  fsm?: string
  admin: PeerAdminStateDescription
}

function isAdminDisabled(adminState: string): boolean {
  return adminState === "admin_disabled" || adminState === "operator_disabled" || adminState === "config_admin_down"
}

function adminDownStateName(adminState: string): string | undefined {
  switch (adminState) {
    case "max_prefix_latched":
    case "session_crash_latched":
    case "pfx_ct":
      return adminState
    case "unknown":
      return "admin_state_unknown"
    default:
      return undefined
  }
}

function detailPeerDescriptions(health: HealthResponse | undefined): Map<string, string> {
  const descriptions = new Map<string, string>()

  for (const peer of health?.router_sessions?.down ?? []) {
    const description = peer.description?.trim()

    if (description) descriptions.set(peer.peer, description)
  }

  return descriptions
}

function routerSessionsFromProjection(
  projection: PeerSessionsResponse,
  descriptions: ReadonlyMap<string, string>,
): RouterSessionsHealth {
  const rows = projection.peers ?? []
  const adminState: Record<string, string> = {}
  const down: RouterDownPeer[] = []
  let disabled = 0
  let established = 0

  for (const peer of rows) {
    adminState[peer.peer] = peer.admin_state
    const adminDisabled = isAdminDisabled(peer.admin_state)
    const held = adminDownStateName(peer.admin_state)

    if (adminDisabled) disabled += 1

    if (!adminDisabled && held === undefined && peer.state === "established") established += 1

    if (!adminDisabled && (held !== undefined || peer.state !== "established")) {
      const entry: RouterDownPeer = { peer: peer.peer, state: held ?? peer.state }
      const description = descriptions.get(peer.peer)

      if (description) entry.description = description

      down.push(entry)
    }
  }

  down.sort((left, right) => left.peer < right.peer ? -1 : left.peer > right.peer ? 1 : 0)

  return {
    status: rows.length === 0 ? "no_peers" : "observed",
    configured: rows.length,
    disabled,
    established,
    admin_state: adminState,
    down: down.slice(0, 32),
  }
}

export function BgpSessionStatus() {
  const peersId = useId()
  const [peersOpen, setPeersOpen] = useState(false)
  const { formatTime } = useTimeFormat()
  const { data: health, error, isStale: stale, receiptAge: age } = useHealthDetail()
  const peersQuery = useHealthPeers(peersOpen && Boolean(health) && !error && !stale)
  const daemon = error ? undefined : health?.speaker?.daemon
  const daemonAvailable = daemon?.status === "observed" && !stale

  const observed = error || stale ? undefined : health
  const controllerBuild = observed ? compactControllerBuild(observed.build) : null
  const peerProjection = peersQuery.data
  const observedAt = peerProjection?.observed_at
  const peerReceiptAge = peersQuery.receiptAge
  const peerDescriptions = detailPeerDescriptions(observed)

  const freshPeerProjection = peersOpen && observed && peerProjection
    && !peersQuery.error && !peersQuery.isStale
    && (peerProjection.status === "observed" || peerProjection.status === "no_peers")
    ? peerProjection : undefined

  const router = freshPeerProjection
    ? routerSessionsFromProjection(freshPeerProjection, peerDescriptions)
    : observed?.router_sessions

  const peerSessions = freshPeerProjection
    ? Object.fromEntries((freshPeerProjection.peers ?? []).map(peer => [peer.peer, peer.state]))
    : observed?.bgp_sessions ?? {}

  const peerCount = router?.configured ?? Object.keys(peerSessions).length
  const routerConfigured = router?.configured ?? 0
  const routerDisabled = router?.disabled ?? 0
  const routerEnabled = Math.max(0, routerConfigured - routerDisabled)
  const routerEstablished = router?.established ?? 0
  const routerDown = router?.down ?? []
  const adminNotices: PeerAdminNotice[] = []
  const adminStates = router?.admin_state
  const downByPeer = new Map(routerDown.map(peer => [peer.peer, peer]))

  if (adminStates) {
    for (const peer of new Set([...Object.keys(adminStates), ...Object.keys(peerSessions)])) {
      const admin = peerAdminState(peerAdminValue(adminStates, peer))

      if (!admin) continue

      const description = downByPeer.get(peer)?.description?.trim() ?? peerDescriptions.get(peer)

      adminNotices.push({ peer, description, fsm: peerSessions[peer], admin })
      downByPeer.delete(peer)
    }
  }

  const hasHeldDownPeer = adminNotices.some(notice => notice.admin.heldDown)
  const unsupported = health?.speaker?.capabilities.peer_observer === false || health?.gobgp.status === "unsupported"

  const status = error ? "error"
    : stale ? "stale"
    : !health ? "loading"
    : router
      ? router.status === "unknown" ? (unsupported ? "unsupported" : "unknown")
      : router.status === "error" ? "error"
      : router.status === "no_peers" ? "no peers"
      : routerEnabled === 0 ? "disabled"
      : routerEnabled === routerEstablished && routerDown.length === 0 && !hasHeldDownPeer ? "up" : "down"
      : unsupported ? "unsupported"
      : health.gobgp.status !== "connected" ? "error"
      : Object.keys(peerSessions).length === 0 ? "no peers"
      : health.bgp_session_up ? "up" : "down"

  const peers = observed ? Object.values(peerSessions) : []
  const established = peers.filter(state => state === "established").length

  const peerPanelAlert = peersQuery.error
    ? "Peer list unavailable. Retrying automatically."
    : peerProjection && !peersQuery.isStale && peerProjection.status === "error"
      ? "BGP peer observation failed"
      : null

  const peerPanelStatus = peersQuery.error || peerPanelAlert
    ? ""
    : !peerProjection
      ? "Loading peers…"
      : peersQuery.isStale
        ? "Peer observation is stale. Retrying automatically."
        : peerProjection.status === "unsupported"
          ? "BGP peer observation is unsupported by this speaker"
          : peerProjection.status === "no_peers"
            ? "No BGP peers configured"
            : ""

  return (
    <section aria-label="Speaker and controller health" className="flex flex-wrap items-center gap-x-6 gap-y-3 rounded-xl bg-card px-4 py-3 text-sm ring-1 ring-foreground/10">
      <div className="flex items-center gap-2">
        <span className="text-muted-foreground">Backend</span>
        <span className="font-medium">{observed ? observed.speaker?.backend ?? "Unknown backend" : "Unavailable"}</span>
        <span className="flex items-center gap-2 text-muted-foreground">Peers <StatusPill tone={healthTone(status)}>{status}</StatusPill></span>
      </div>
      {error ? (
        <span role="status" className="text-destructive">Health unavailable. Retrying automatically.</span>
      ) : !health ? (
        <div role="status" className="flex items-center gap-2 text-muted-foreground"><Skeleton className="h-4 w-24" />Loading health…</div>
      ) : stale ? (
        <>
          <span role="status" className="text-destructive">Health observation is stale. Retrying automatically.</span>
          <span className="text-muted-foreground">Daemon {daemon?.status === "unsupported" ? "unsupported" : daemon?.status === "observed" ? "stale" : "unavailable"}</span>
        </>
      ) : (
        <>
          <span className="text-muted-foreground">
            Sessions <span className="text-foreground tabular-nums">{status === "unsupported" || status === "unknown" || status === "error" || status === "stale" ? "unavailable" : router ? `${routerEstablished}/${routerEnabled} established${routerDisabled > 0 ? ` (${routerDisabled} disabled)` : ""}` : `${established}/${peers.length} established`}</span>
          </span>
          <button
            type="button"
            aria-expanded={peersOpen}
            aria-controls={peersOpen ? peersId : undefined}
            onClick={() => setPeersOpen(open => !open)}
            className="inline-flex min-h-6 items-center gap-1 rounded-sm border px-2 text-xs text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <ChevronDown className={cn("size-3.5 motion-safe:transition-transform", peersOpen && "rotate-180")} aria-hidden="true" />
            {peersOpen ? "Hide peers" : "Show peers"}{peerCount > 0 ? ` (${peerCount})` : ""}
          </button>
          {router?.status === "observed" && routerEnabled > 0 && routerEstablished === 0 && (
            <span role="status" className="text-destructive">No router session established</span>
          )}
          {router?.status === "observed" && downByPeer.size > 0 && (
            <span className="text-muted-foreground">
              Not connected: <span className="text-foreground">{Array.from(downByPeer.values(), peer => {
                const held = heldPeerState(peer.state)
                const fsm = peerSessions[peer.peer]
                const name = peer.description?.trim() || peer.peer

                return held
                  ? `${name} (${fsm ? `FSM ${fsm}, ` : ""}${held.label})`
                  : `${name} (${peer.state})`
              }).join(", ")}</span>
            </span>
          )}
          {router?.status === "unknown" && <span role="status" className="text-muted-foreground">Router session state unknown</span>}
          {router?.status === "error" && <span role="status" className="text-destructive">Router session state unavailable</span>}
          {adminNotices.length > 0 && (
            <div role="status" aria-label="Peer administrative state" className="flex w-full flex-wrap items-center gap-x-4 gap-y-2 border-t pt-2 text-xs">
              <span className="text-muted-foreground">Peer administrative state</span>
              <ul tabIndex={0} aria-label="Peers with an administrative state" className="flex max-h-32 flex-wrap gap-x-4 gap-y-2 overflow-y-auto rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                {adminNotices.map(notice => {
                  const name = notice.description && notice.description !== notice.peer ? notice.description : notice.peer

                  return (
                    <li key={notice.peer} className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-foreground">{name}</span>
                      {name !== notice.peer ? <span className="font-mono text-muted-foreground">{notice.peer}</span> : null}
                      {notice.fsm ? <span className="font-mono text-muted-foreground">FSM {notice.fsm}</span> : null}
                      <StatusPill tone={notice.admin.tone}>{notice.admin.label}</StatusPill>
                    </li>
                  )
                })}
              </ul>
            </div>
          )}
          <span className="text-muted-foreground">
            Daemon <span className={cn(daemonAvailable && "font-mono", daemonAvailable && daemon?.ready === false ? "text-destructive" : "text-foreground")}>{daemonAvailable ? daemon.version ?? "version unavailable" : daemon?.status === "unsupported" ? "unsupported" : "unavailable"}</span>
            {daemonAvailable && <>{" · up "}<span className="text-foreground tabular-nums">{daemon.uptime_seconds === null ? "unavailable" : formatControllerUptime(daemon.uptime_seconds)}</span>{" · "}<span className={daemon.ready === false ? "font-medium text-destructive" : undefined}>{daemon.ready === true ? "ready" : daemon.ready === false ? "not ready" : "readiness unavailable"}</span>{daemon.observed_at && <>{" · observed "}<time dateTime={daemon.observed_at} className="tabular-nums">{formatTime(daemon.observed_at)}</time></>}</>}
          </span>
          {!stale && age !== null && <span className="text-muted-foreground">Received {Math.floor(age / 1000)}s ago</span>}
          <span className="text-muted-foreground">Database <span className={cn(health.database === "connected" ? "text-foreground" : "text-destructive")}>{health.database === "connected" ? "connected" : "unavailable"}</span></span>
          <span className="text-muted-foreground sm:ml-auto">Controller <span className="font-mono text-foreground">v{health.version}</span>{controllerBuild && <> · <span className="font-mono text-foreground">{controllerBuild}</span></>} · up <span className="tabular-nums">{formatControllerUptime(health.uptime_seconds)}</span></span>
          {peersOpen && (
            <div id={peersId} className="w-full border-t pt-2">
              <div role="region" tabIndex={0} aria-label="BGP peer sessions" className="max-h-64 overflow-y-auto rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                <div
                  role="status"
                  aria-live="polite"
                  className={cn(
                    "text-xs",
                    !peerPanelStatus && "sr-only",
                    peerPanelStatus === "Peer observation is stale. Retrying automatically." ? "text-destructive" : "text-muted-foreground",
                  )}
                >
                  {!peersQuery.error && !peerProjection && <Skeleton aria-hidden="true" className="mr-2 inline-block h-3 w-16 align-middle" />}
                  {peerPanelStatus}
                </div>
                {peerPanelAlert ? (
                  <p role="alert" className="text-xs text-destructive">{peerPanelAlert}</p>
                ) : peerProjection && !peersQuery.isStale && peerProjection.status === "observed" ? (
                  <>
                    <dl className="space-y-2">
                      {peerProjectionRows(peerProjection).map(({ key, ...row }) => (
                        <PeerStateRow key={key} {...row} />
                      ))}
                    </dl>
                    <p className="mt-2 text-xs text-muted-foreground">Peer sessions show BGP state only; they are not evidence that mitigations are installed or enforced.</p>
                  </>
                ) : null}
              </div>
              {observedAt && peerReceiptAge !== null && !peersQuery.error && !peersQuery.isStale && (
                <time dateTime={observedAt} title={formatTime(observedAt)} className="text-xs tabular-nums text-muted-foreground">
                  Received {Math.max(0, Math.floor(peerReceiptAge / 1000))}s ago
                </time>
              )}
            </div>
          )}
        </>
      )}
    </section>
  )
}
