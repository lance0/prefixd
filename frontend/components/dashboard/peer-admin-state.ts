import type { StatusTone } from "@/components/dashboard/status-pill"

export interface PeerAdminStateDescription {
  /** Short human-readable label; never the raw wire value. */
  label: string
  /** One sentence explaining why the peer is disabled or held down. */
  reason: string
  /** Phrase completing "<peer> is ..." in a controller warning. */
  banner: string
  /** Whether the peer is enabled but held below Established, never healthy. */
  heldDown: boolean
  tone: StatusTone
}

const UNKNOWN_ADMIN_STATE: PeerAdminStateDescription = {
  label: "Admin state unknown",
  reason: "The speaker reported an administrative state this controller does not recognize.",
  banner: "in an unknown administrative state",
  heldDown: true,
  tone: "neutral",
}

const ADMIN_STATE_DESCRIPTIONS = {
  operator_disabled: {
    label: "Operator disabled",
    reason: "Disabled by an operator.",
    banner: "disabled by an operator",
    heldDown: false,
    tone: "neutral",
  },
  config_admin_down: {
    label: "Configuration disabled",
    reason: "Disabled by the speaker configuration.",
    banner: "disabled by the speaker configuration",
    heldDown: false,
    tone: "neutral",
  },
  admin_disabled: {
    label: "Administratively disabled",
    reason: "GoBGP reports this peer as administratively disabled.",
    banner: "administratively disabled by the speaker",
    heldDown: false,
    tone: "neutral",
  },
  max_prefix_latched: {
    label: "Max-prefix latched",
    reason: "Held down after reaching the maximum-prefix limit.",
    banner: "latched down after reaching its maximum-prefix limit",
    heldDown: true,
    tone: "danger",
  },
  session_crash_latched: {
    label: "Session-crash latched",
    reason: "Held down after a session crash.",
    banner: "latched down after a session crash",
    heldDown: true,
    tone: "danger",
  },
  pfx_ct: {
    label: "Prefix-count limit",
    reason: "GoBGP holds this peer down at its prefix-count limit.",
    banner: "held down by GoBGP at its prefix-count limit",
    heldDown: true,
    tone: "danger",
  },
} satisfies Record<string, PeerAdminStateDescription>

function knownState(value: string): value is keyof typeof ADMIN_STATE_DESCRIPTIONS {
  return Object.hasOwn(ADMIN_STATE_DESCRIPTIONS, value)
}

export function peerAdminState(value?: string): PeerAdminStateDescription | null {
  if (!value || value === "enabled" || value === "unspecified") return null

  return knownState(value) ? ADMIN_STATE_DESCRIPTIONS[value] : UNKNOWN_ADMIN_STATE
}

// Older controllers name latches in down[].state alongside ordinary FSM values.
export function heldPeerState(state?: string): PeerAdminStateDescription | null {
  if (state === "admin_state_unknown") return UNKNOWN_ADMIN_STATE

  return state && knownState(state) ? ADMIN_STATE_DESCRIPTIONS[state] : null
}

// A present map covers every peer, so a missing key is unknown, as in prefixdctl.
// Older controllers omit the map; their peers fall back to the FSM view.
export function peerAdminValue(adminStates: Record<string, string> | undefined, peer: string): string | undefined {
  if (!adminStates) return undefined

  return Object.hasOwn(adminStates, peer) ? adminStates[peer] : "unknown"
}

export function heldPeerAdminState(
  adminStates: Record<string, string> | undefined,
  peer: string,
  downState?: string,
): PeerAdminStateDescription | null {
  return peerAdminState(peerAdminValue(adminStates, peer)) ?? heldPeerState(downState)
}
