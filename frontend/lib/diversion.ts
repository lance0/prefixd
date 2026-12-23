import { tcpFlagsLabel } from "@/components/dashboard/flowspec-preview"
import type { DiversionMatch, DiversionRule, ScrubberDiversion, ScrubberReturnLeg, ScrubberState } from "./api"
import type { Tone } from "./rule-row"

// What the page of the scrubbers says about a diversion and about a scrubber.

export interface Words {
  label: string
  tone: Tone
  /** What it means now, and what happens next. */
  sentence: string
}

/** The state of a diversion. `isOld` when it could not be read again: then nothing is known about now. */
export function diversionWords(row: Pick<ScrubberDiversion, "status" | "dry_run" | "last_error" | "return_rule" | "expires_at">, { now = 0, isOld = false }: { now?: number; isOld?: boolean } = {}): Words {
  const words = currentWords(row, now)

  return isOld ? { ...words, label: `${words.label} when last read`, tone: "muted" } : words
}

function currentWords({ status, dry_run: isDry, last_error: problem, return_rule: returnRule, expires_at: end }: Parameters<typeof diversionWords>[0], now: number): Words {
  const isPair = returnRule !== undefined
  const known: string = status
  const isOver = Date.parse(end) <= now

  if (isDry || known === "simulated") return { label: "Simulation", tone: "muted", sentence: "Nothing was sent to the speaker, so no traffic is diverted." }

  switch (known) {
    case "active":
      return isOver ? { label: "Active", tone: "warn", sentence: "Its time is over, but the controller has not started to end it. Traffic can still be diverted." }
        : { label: "Active", tone: problem ? "warn" : "ok", sentence: `The speaker has the ${isPair ? "rules for both directions" : "rule"}.` }
    case "pending":
      return { label: "Starting", tone: "warn", sentence: `Saved, but not confirmed by the speaker${isPair ? " for both directions" : ""}. Traffic may or may not be diverted yet. The controller checks again by itself.` }
    case "withdrawing": {
      const next = `Traffic can still be diverted${isPair ? ", in one direction or in both" : ""}. It is over when its last renewal has run out and the speaker no longer has the ${isPair ? "rules of both directions" : "rule"}.`

      return problem ? { label: "Ending, not confirmed", tone: "bad", sentence: `The last step could not be confirmed, and the controller keeps trying. ${next}` } : { label: "Ending", tone: "warn", sentence: next }
    }
    case "withdrawn":
      return { label: "Ended", tone: "muted", sentence: `The speaker no longer has the ${isPair ? "rules" : "rule"}. Traffic takes its normal way.` }
    default:
      return { label: `Unknown state: ${known}`, tone: "warn", sentence: "This page does not know this state. Traffic can be diverted; look at the speaker." }
  }
}

const ORDER: Tone[] = ["bad", "warn", "ok", "busy", "muted"]

/** What needs a look first, and else the oldest first. */
export function byNeed(rows: ScrubberDiversion[], now: number): ScrubberDiversion[] {
  const place = (row: ScrubberDiversion) => ORDER.indexOf(diversionWords(row, { now }).tone)

  return rows.toSorted((a, b) => place(a) - place(b))
}

/** Whether a scrubber takes a new diversion. Undefined when its state could not be read. */
export function scrubberWords(state: ScrubberState | undefined): Words {
  if (!state) return { label: "State not known", tone: "warn", sentence: "The controller did not say whether it is ready or armed." }

  const armed = state.armed ? " It is armed." : " It is not armed either."

  if (state.readiness === "not_ready") return { label: "Not ready", tone: "bad", sentence: `Its monitor says that it can't take traffic.${armed}` }

  if (!state.ready) return { label: "Not known if ready", tone: "warn", sentence: `Its monitor gave no fresh answer.${armed}` }

  return state.armed ? { label: "Ready", tone: "ok", sentence: "It is armed, so it takes a new diversion." }
    : { label: "Ready, not armed", tone: "warn", sentence: "Until an admin arms it again, it takes no new diversion." }
}

// The exact match and target as text: for the details, the preview and the question before a withdrawal.

export function describeRow(row: ScrubberDiversion) {
  const scope = row.rule.nlri.scope ? ` · VPN${row.rule.nlri.scope.family === "ipv4" ? "v4" : "v6"} RD ${row.rule.nlri.scope.rd} · RT ${(row.rule.route_targets ?? []).join(", ")}` : ""

  return `${row.rule.nlri.dst_prefix} → ${describeTarget(row.rule)} · ${row.profile.id}@${row.profile.revision}${scope}`
}

export function describeMatch({ rule: { nlri } }: ScrubberDiversion) {
  return describeNlri(nlri)
}

// A return leg has no destination component: it matches any destination.
export function describeNlri(nlri: DiversionMatch) {
  const parts = [nlri.dst_prefix ? `dst ${nlri.dst_prefix}` : "destination any"]

  if (nlri.scope) parts.unshift(`VPN${nlri.scope.family === "ipv4" ? "v4" : "v6"} RD ${nlri.scope.rd}`)

  if (nlri.src_prefix) parts.push(`src ${nlri.src_prefix}`)
  parts.push(nlri.protocol === null ? "any protocol" : `protocol ${nlri.protocol}`)

  if (nlri.dst_ports.length) parts.push(`dst ports ${nlri.dst_ports.join(", ")}`)

  if (nlri.src_ports?.length) parts.push(`src ports ${nlri.src_ports.join(", ")}`)

  if (nlri.tcp_flags) parts.push(`flags ${tcpFlagsLabel(nlri.tcp_flags)}`)

  return parts.join(" · ")
}

export function describeReturnLeg(leg: ScrubberReturnLeg) {
  return `peers ${leg.router_peers.join(", ")} · community ${leg.export_community} · ${leg.tcp_flags === "syn_ack" ? "SYN+ACK only" : "all TCP from the mirrored ports"}`
}

export function describeTarget(rule: DiversionRule) {
  return rule.redirect_route_target ? `VRF RT ${rule.redirect_route_target}` : rule.target ?? "Target unavailable"
}
