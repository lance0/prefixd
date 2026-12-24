import { heldPeerAdminState, peerAdminState, type PeerAdminStateDescription } from "@/components/dashboard/peer-admin-state"
import type { HealthResponse, PeerSessionsResponse, RouterSessionsHealth } from "@/lib/api"
import type { Tone } from "@/lib/rule-row"

export interface RouterRow {
  peer: string
  /** What the speaker's configuration calls it, or the peer. */
  name: string
  address?: string
  /** Of the BGP session. */
  state?: string
  sessionAge?: number
  /** Why it is off or held down; null while it is neither. */
  admin: PeerAdminStateDescription | null
}

type Verdict = "up" | "down" | "disabled" | "no peers" | "unsupported" | "unknown" | "error"

export interface RouterSessions {
  verdict: Verdict
  /** Sessions that should be up, and those that are. */
  enabled: number
  up: number
  disabled: number
  rows: RouterRow[]
}

export const isUp = ({ state, admin }: RouterRow) => admin === null && state === "established"

/** Down first, then those that are off, then by name. */
function compareRouters(a: RouterRow, b: RouterRow): number {
  const rank = (row: RouterRow) => (isUp(row) ? 2 : row.admin && !row.admin.heldDown ? 1 : 0)

  return rank(a) - rank(b) || a.name.localeCompare(b.name, "en-US", { numeric: true })
}

/** The rows of health detail. A peer can be in `down` alone. */
function rowsOfHealth(health: HealthResponse): RouterRow[] {
  const sessions = health.bgp_sessions ?? {}
  const { down = [], admin_state: states } = health.router_sessions ?? {}
  const downOf = new Map(down.map((peer) => [peer.peer, peer]))
  const nameOf = (peer: string) => downOf.get(peer)?.description?.trim() || peer

  return [
    ...Object.entries(sessions).map(([peer, state]) => ({ peer, name: nameOf(peer), state, admin: heldPeerAdminState(states, peer, downOf.get(peer)?.state) })),
    ...down.filter(({ peer }) => !Object.hasOwn(sessions, peer)).map(({ peer, state }) => {
      const admin = heldPeerAdminState(states, peer, state)

      return { peer, name: nameOf(peer), state: admin ? undefined : state, admin }
    }),
  ]
}

function verdictOf({ gobgp, speaker, router_sessions: router }: HealthResponse, rows: RouterRow[]): Verdict | null {
  const isUnsupported = speaker?.capabilities.peer_observer === false || gobgp.status === "unsupported"

  if (router) return router.status === "unknown" ? (isUnsupported ? "unsupported" : "unknown") : router.status === "error" ? "error" : router.status === "no_peers" ? "no peers" : null

  // Older controllers have no summary.
  return isUnsupported ? "unsupported" : gobgp.status !== "connected" ? "error" : rows.length === 0 ? "no peers" : null
}

const counted = (rows: RouterRow[], router?: RouterSessionsHealth) => {
  const disabled = router?.disabled ?? rows.filter(({ admin }) => admin && !admin.heldDown).length
  const enabled = Math.max(0, (router?.configured ?? rows.length) - disabled)
  const held = rows.filter(({ admin }) => admin?.heldDown).length

  return { disabled, enabled, up: Math.max(0, Math.min(router?.established ?? rows.filter(isUp).length, enabled - held)) }
}

/**
 * The routers as the speaker sees them. `peers` is the newer and fuller read, when there is one that can be trusted;
 * only health detail has their names.
 */
export function routerSessions(health: HealthResponse, peers: PeerSessionsResponse | undefined): RouterSessions {
  const isRead = peers?.status === "observed" || peers?.status === "no_peers"
  const known = rowsOfHealth(health)

  const rows = (!isRead ? known : (peers.peers ?? []).map((entry): RouterRow => ({
    peer: entry.peer,
    name: known.find(({ peer }) => peer === entry.peer)?.name ?? entry.peer,
    address: entry.address,
    state: entry.state,
    sessionAge: entry.session_age_seconds,
    admin: peerAdminState(entry.admin_state),
  }))).toSorted(compareRouters)

  const counts = counted(rows, isRead ? undefined : health.router_sessions)
  const verdict = isRead ? (rows.length === 0 ? "no peers" : null) : verdictOf(health, rows)

  const hasDown = !isRead && (health.router_sessions?.down?.length ?? 0) > 0

  return { ...counts, rows, verdict: verdict ?? (counts.enabled === 0 ? "disabled" : counts.up === counts.enabled && !hasDown ? "up" : "down") }
}

/** What the read says about all of them. */
export function routersVerdict({ verdict, enabled, up, disabled }: RouterSessions): { tone: Tone; lead: string; rest: string } {
  const off = disabled === 0 ? "" : `${disabled} more ${disabled === 1 ? "is" : "are"} turned off.`

  switch (verdict) {
    case "up":
      return { tone: "ok", lead: enabled === 1 ? "The router is connected" : `All ${enabled} routers are connected`, rest: off }
    case "down":
      return { tone: "bad", lead: up === 0 ? "No router is connected" : `${up} of ${enabled} routers ${up === 1 ? "is" : "are"} connected`, rest: `Rules are not applied where the session is down.${off ? ` ${off}` : ""}` }
    case "disabled":
      return { tone: "warn", lead: "Every router is turned off", rest: "So no rule reaches one." }
    case "no peers":
      return { tone: "warn", lead: "No router is set up", rest: "The speaker has no BGP session, so no rule leaves it." }
    case "unsupported":
      return { tone: "muted", lead: "This speaker can't tell which routers are connected", rest: "Look at the routers themselves." }
    case "unknown":
      return { tone: "warn", lead: "Whether the routers are connected is not known", rest: "The controller did not say why. Look at the routers themselves." }
    case "error":
      return { tone: "bad", lead: "The routers could not be read", rest: "The page tries again by itself." }
  }
}

/** As BGP writes its states. */
const SESSION_STATES = new Map([["idle", "Idle"], ["connect", "Connect"], ["active", "Active"], ["opensent", "OpenSent"], ["openconfirm", "OpenConfirm"]])

const sessionWords = (state: string) => (state === "established" ? "The BGP session is established." : `The BGP session is not up. Its state is ${SESSION_STATES.get(state) ?? state}.`)

/** The state of one router in a word, and what is behind it. */
export function routerWords(row: RouterRow): { tone: Tone; word: string; why: string } {
  const { state, admin } = row

  if (admin) return { tone: admin.tone === "danger" ? "bad" : admin.heldDown ? "warn" : "muted", word: admin.label, why: `${admin.reason}${state ? ` ${sessionWords(state)}` : ""}` }

  if (isUp(row)) return { tone: "ok", word: "Connected", why: "" }

  return { tone: "bad", word: "Not connected", why: state ? sessionWords(state) : "" }
}
