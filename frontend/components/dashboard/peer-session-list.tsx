import type { HealthResponse, PeerSessionsResponse } from "@/lib/api"
import { StatusPill, Tag, healthTone } from "@/components/dashboard/status-pill"
import { heldPeerAdminState, peerAdminState, type PeerAdminStateDescription } from "@/components/dashboard/peer-admin-state"
import { formatControllerUptime } from "@/lib/format"

export interface PeerSessionRowData {
  key: string
  peer: string
  name: string
  address?: string
  sessionAge?: number
  fsm?: string
  fallbackState?: string
  admin: PeerAdminStateDescription | null
}

/** Build the per-peer rows already shown on the Administration page from health detail. */
export function peerSessionRows(health: HealthResponse): PeerSessionRowData[] {
  const sessionPeers = health.bgp_sessions ?? {}
  const routerDown = health.router_sessions?.down ?? []
  const downByPeer = new Map(routerDown.map(peer => [peer.peer, peer]))
  const adminStates = health.router_sessions?.admin_state
  const rows: PeerSessionRowData[] = []

  for (const [peer, fsm] of Object.entries(sessionPeers)) {
    const down = downByPeer.get(peer)
    const admin = heldPeerAdminState(adminStates, peer, down?.state)
    const description = down?.description?.trim()

    rows.push({ key: `session:${peer}`, peer, name: description || peer, fsm, admin })
  }

  for (const down of routerDown) {
    if (Object.hasOwn(sessionPeers, down.peer)) continue

    const admin = heldPeerAdminState(adminStates, down.peer, down.state)
    const description = down.description?.trim()

    rows.push({ key: `down:${down.peer}`, peer: down.peer, name: description || down.peer, fallbackState: down.state, admin })
  }

  return rows
}

/** Rows from the narrow /v1/health/peers projection. */
export function peerProjectionRows(data: PeerSessionsResponse): PeerSessionRowData[] {
  return (data.peers ?? []).map(peer => ({
    key: peer.peer,
    peer: peer.peer,
    address: peer.address,
    name: peer.peer,
    fsm: peer.state,
    sessionAge: peer.session_age_seconds,
    admin: peerAdminState(peer.admin_state),
  }))
}

export function PeerStateRow({ peer, name, address, sessionAge, fsm, fallbackState, admin }: Omit<PeerSessionRowData, "key">) {
  const shownState = fsm ?? fallbackState

  return (
    <div className="flex flex-wrap items-start justify-between gap-x-2 gap-y-1 text-sm">
      <dt className="min-w-0">
        <span className="block font-mono break-all">{name}</span>
        {name !== peer ? <span className="block font-mono text-xs text-muted-foreground">{peer}</span> : null}
        {address && address !== name && address !== peer ? <span className="block font-mono text-xs text-muted-foreground">{address}</span> : null}
      </dt>
      <dd className="flex flex-wrap items-center justify-end gap-1.5">
        {sessionAge !== undefined && <span className="text-xs tabular-nums text-muted-foreground">Session age {formatControllerUptime(sessionAge)}</span>}
        {admin ? (
          <>
            {fsm ? <Tag>FSM {fsm}</Tag> : null}
            <StatusPill tone={admin.tone}>{admin.label}</StatusPill>
          </>
        ) : shownState ? (
          <StatusPill tone={healthTone(shownState)}>{shownState}</StatusPill>
        ) : null}
      </dd>
      {admin ? <dd className="w-full text-xs text-muted-foreground">{admin.reason}</dd> : null}
    </div>
  )
}
