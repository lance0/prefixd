import { StatusPill, type StatusTone } from "./status-pill"
import type {
  BlackholeExportEvidence,
  LocalFlowSpecRule,
  Mitigation,
  SpeakerRoutesResponse,
} from "@/lib/api"

export type EvidenceState = "confirmed" | "not_reported" | "unknown" | "not_yet" | "failed"

export type EvidenceRungId = "intent" | "sent" | "observed" | "exported" | "enforced"

export interface EvidenceRung {
  id: EvidenceRungId
  label: string
  shortLabel: string
  state: EvidenceState
  stateLabel?: string
  detail: string
}

export type SpeakerInventoryEvidence =
  | { state: "loading" }
  | { state: "unsupported" }
  | { state: "error" }
  | {
      state: "ready"
      observation_scope: SpeakerRoutesResponse["observation_scope"]
      routes: LocalFlowSpecRule[]
    }

export const ROUTER_CAVEAT = "sent to the router; not confirmed by the router"

export function mitigationRouterNote(status: Mitigation["status"] | string): string | null {
  return status === "active" || status === "escalated" ? ROUTER_CAVEAT : null
}

export function speakerInventoryFromQuery(query: {
  data?: SpeakerRoutesResponse
  error?: Error | null
}): SpeakerInventoryEvidence {
  if (query.error) {
    return query.error.message.startsWith("API error 501:") ? { state: "unsupported" } : { state: "error" }
  }

  if (!query.data) return { state: "loading" }

  return {
    state: "ready",
    observation_scope: query.data.observation_scope,
    routes: query.data.routes,
  }
}

const STATE_LABEL: Record<EvidenceState, string> = {
  confirmed: "Confirmed",
  not_reported: "Not reported",
  unknown: "Unknown",
  not_yet: "Not yet",
  failed: "Failed",
}

const STATE_TONE: Record<EvidenceState, StatusTone> = {
  confirmed: "success",
  not_reported: "neutral",
  unknown: "warning",
  not_yet: "neutral",
  failed: "danger",
}

const OBSERVATION_SCOPE_LABEL: Record<SpeakerRoutesResponse["observation_scope"], string> = {
  retained_local_flow_spec_intent: "retained local FlowSpec intent",
  accepted_local_flow_spec_rib: "accepted local FlowSpec RIB",
  adapter_local_flow_spec: "adapter-local FlowSpec read-back",
}

function sameNumbers(left: number[] | null | undefined, right: number[] | null | undefined): boolean {
  const a = [...(left ?? [])].sort((x, y) => x - y)
  const b = [...(right ?? [])].sort((x, y) => x - y)

  return a.length === b.length && a.every((value, index) => value === b[index])
}

function sameStrings(left: string[] | null | undefined, right: string[] | null | undefined): boolean {
  const a = [...(left ?? [])].sort()
  const b = [...(right ?? [])].sort()

  return a.length === b.length && a.every((value, index) => value === b[index])
}

function sameTcpFlags(
  left: Mitigation["tcp_flags"],
  right: LocalFlowSpecRule["nlri"]["tcp_flags"],
): boolean {
  return sameStrings(left?.set, right?.set) && sameStrings(left?.not_set, right?.not_set)
}

function samePacketLength(
  left: Mitigation["packet_length"],
  right: LocalFlowSpecRule["nlri"]["packet_length"],
): boolean {
  if (!left || !right) return !left && !right

  return left.min === right.min && left.max === right.max
}

/** Match an observed local FlowSpec rule to a mitigation without a server-side ID join. */
export function speakerRuleMatchesMitigation(rule: LocalFlowSpecRule, mitigation: Mitigation): boolean {
  if (mitigation.action_type === "blackhole") return false

  const nlri = rule.nlri

  if ((nlri.dst_prefix ?? "") !== (mitigation.dst_prefix ?? "")) return false

  if ((nlri.src_prefix ?? "") !== (mitigation.src_prefix ?? "")) return false

  if ((nlri.protocol ?? null) !== (mitigation.protocol ?? null)) return false

  if (!sameNumbers(nlri.dst_ports, mitigation.dst_ports)) return false

  if (!sameNumbers(nlri.src_ports, mitigation.src_ports)) return false

  if ((nlri.fragment ?? null) !== (mitigation.fragment ?? null)) return false

  if (!samePacketLength(mitigation.packet_length, nlri.packet_length)) return false

  if (!sameTcpFlags(mitigation.tcp_flags, nlri.tcp_flags)) return false

  const mitigationScope = mitigation.vpn_scope
  const ruleScope = nlri.scope ?? null

  if (mitigationScope && !ruleScope) return false

  if (!mitigationScope && ruleScope) return false

  if (mitigationScope && ruleScope) {
    if (mitigationScope.identity.family !== ruleScope.family || mitigationScope.identity.rd !== ruleScope.rd) return false

    if (!sameStrings(mitigationScope.route_targets, rule.route_targets)) return false
  }

  return rule.actions.some((action) => {
    if (action.action_type !== mitigation.action_type) return false

    if (mitigation.action_type === "police") return action.rate_bps === (mitigation.rate_bps ?? undefined)

    if (mitigation.action_type === "mark") return action.dscp === (mitigation.dscp ?? undefined)

    return true
  })
}

function isLive(mitigation: Mitigation): boolean {
  return mitigation.status === "active" || mitigation.status === "escalated"
}

function intentRung(mitigation: Mitigation): EvidenceRung {
  const base = { id: "intent" as const, label: "Intent stored", shortLabel: "Intent" }

  switch (mitigation.status) {
    case "active":
    case "escalated":
      return { ...base, state: "confirmed", detail: "Stored active mitigation intent." }
    case "pending":
      return { ...base, state: "not_yet", detail: "Admission has not completed." }
    case "rejected":
      return { ...base, state: "failed", detail: "Admission was rejected." }
    default:
      return { ...base, state: "confirmed", detail: "Stored history; this mitigation is no longer live." }
  }
}

function sentRung(mitigation: Mitigation): EvidenceRung {
  const base = { id: "sent" as const, label: "Sent to speaker (RPC accepted)", shortLabel: "Sent" }

  if (mitigation.announcement_outcome === "unconfirmed") {
    return {
      ...base,
      state: "unknown",
      detail: "The creation response did not confirm a speaker reply. This is not proof of acceptance or failure.",
    }
  }

  if (mitigation.origin_mode === "dry-run") {
    return { ...base, state: "not_yet", detail: "Dry run: this rule was never sent to the speaker." }
  }

  if (!isLive(mitigation)) {
    return { ...base, state: "not_reported", detail: "No current send evidence is reported for this historical row." }
  }

  if (mitigation.origin_mode === "enforced") {
    return {
      ...base,
      state: "confirmed",
      stateLabel: "Sent to the router",
      detail: `Active means ${ROUTER_CAVEAT}. The API does not persist a separate RPC acceptance field.`,
    }
  }

  return {
    ...base,
    state: "unknown",
    detail: "Admission mode is unknown (origin_mode is null); speaker acceptance is not established.",
  }
}

function exportLocalRung(evidence: BlackholeExportEvidence): EvidenceRung {
  const base = { id: "observed" as const, label: "Seen in speaker RIB", shortLabel: "Seen" }

  if (evidence.status === "error") {
    return { ...base, state: "unknown", detail: evidence.error ? `Observation failed: ${evidence.error}` : "The speaker observation failed." }
  }

  if (evidence.status === "unsupported") {
    return { ...base, state: "not_reported", detail: "This speaker does not report its local route inventory." }
  }

  if (evidence.status === "not_observed") {
    return { ...base, state: "not_yet", detail: "No reconciliation pass has read this route yet." }
  }

  if (evidence.historical) {
    return { ...base, state: "unknown", detail: "Retained observation predates controller ownership loss; current state is unknown." }
  }

  if (evidence.status === "no_local_route") {
    return { ...base, state: "failed", detail: "The speaker holds no local route for this mitigation." }
  }

  return { ...base, state: "confirmed", detail: "The speaker holds a local route for this mitigation." }
}

function observedRung(mitigation: Mitigation, speaker?: SpeakerInventoryEvidence): EvidenceRung {
  const base = { id: "observed" as const, label: "Seen in speaker RIB", shortLabel: "Seen" }

  if (speaker) {
    if (speaker.state === "loading") {
      return { ...base, state: "not_yet", detail: "Local speaker inventory observation is loading." }
    }

    if (speaker.state === "unsupported") {
      return { ...base, state: "not_reported", detail: "This speaker does not report its local FlowSpec inventory." }
    }

    if (speaker.state === "error") {
      return { ...base, state: "unknown", detail: "Local speaker inventory read failed; route state is unknown." }
    }

    if (mitigation.action_type === "blackhole") {
      if (mitigation.export_evidence) return exportLocalRung(mitigation.export_evidence)

      return {
        ...base,
        state: "not_reported",
        detail: "The local FlowSpec inventory excludes blackholes; export evidence on the detail view reports blackhole routes.",
      }
    }

    if (speaker.routes.some((rule) => speakerRuleMatchesMitigation(rule, mitigation))) {
      return {
        ...base,
        state: "confirmed",
        detail: `Observed in ${OBSERVATION_SCOPE_LABEL[speaker.observation_scope]}; a local speaker observation does not prove export or router enforcement.`,
      }
    }

    return { ...base, state: "failed", detail: "Not present in the speaker's complete local FlowSpec inventory." }
  }

  if (mitigation.export_evidence) return exportLocalRung(mitigation.export_evidence)

  return {
    ...base,
    state: "not_reported",
    detail: "Local speaker inventory was not loaded for this view.",
  }
}

function exportedRung(mitigation: Mitigation): EvidenceRung {
  const base = { id: "exported" as const, label: "Exported to router", shortLabel: "Exported" }
  const evidence = mitigation.export_evidence

  if (!evidence) {
    if (mitigation.origin_mode === "dry-run") {
      return { ...base, state: "not_yet", detail: "Dry run: this rule was never exported." }
    }

    if (!isLive(mitigation)) {
      return { ...base, state: "not_reported", detail: "Terminal rows do not carry current export evidence." }
    }

    return {
      ...base,
      state: "not_reported",
      detail: "Export evidence is returned by the detail view only; list rows do not carry it.",
    }
  }

  if (evidence.historical) {
    return { ...base, state: "unknown", detail: "Retained export evidence is not current until a fresh complete read." }
  }

  switch (evidence.status) {
    case "error":
      return { ...base, state: "unknown", detail: evidence.error ? `Export observation failed: ${evidence.error}` : "Export observation failed." }
    case "unsupported":
      return { ...base, state: "not_reported", detail: "This speaker does not report per-peer export." }
    case "not_observed":
      return { ...base, state: "not_yet", detail: "No reconciliation pass has read export evidence yet." }
    case "no_local_route":
      return { ...base, state: "failed", detail: "The speaker holds no local route, so it is exported to no peer." }
    case "observed":
      if (evidence.counts.committed > 0) {
        return {
          ...base,
          state: "confirmed",
          stateLabel: "Sent to the router",
          detail: `Committed to ${evidence.counts.committed} of ${evidence.peers.length} Established peer${evidence.peers.length === 1 ? "" : "s"}; ${ROUTER_CAVEAT}.`,
        }
      }

      if (evidence.counts.pending > 0 && evidence.counts.withheld === 0) {
        return { ...base, state: "not_yet", detail: "Export is pending toward Established peers." }
      }

      if (evidence.warning) {
        return { ...base, state: "failed", detail: `Exported to no Established peer (${evidence.warning.reason}).` }
      }

      return { ...base, state: "failed", detail: "Not committed to any Established peer." }
  }
}

function enforcedRung(): EvidenceRung {
  return {
    id: "enforced",
    label: "Router enforcement",
    shortLabel: "Router",
    state: "not_reported",
    stateLabel: "Not confirmed by the router",
    detail: "prefixd has no router enforcement confirmation field.",
  }
}

export function buildEvidenceLadder(
  mitigation: Mitigation,
  options: { speaker?: SpeakerInventoryEvidence } = {},
): EvidenceRung[] {
  return [
    intentRung(mitigation),
    sentRung(mitigation),
    observedRung(mitigation, options.speaker),
    exportedRung(mitigation),
    enforcedRung(),
  ]
}

function displayState(rung: EvidenceRung): string {
  return rung.stateLabel ?? STATE_LABEL[rung.state]
}

export function EvidenceLadder({
  mitigation,
  speaker,
  compact = false,
}: {
  mitigation: Mitigation
  speaker?: SpeakerInventoryEvidence
  compact?: boolean
}) {
  const rungs = buildEvidenceLadder(mitigation, { speaker })

  if (compact) {
    return (
      <ol aria-label={`Evidence ladder for ${mitigation.victim_ip}`} className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs">
        {rungs.map((rung) => (
          <li key={rung.id} data-rung={rung.id} data-state={rung.state} title={`${rung.label}: ${displayState(rung)} — ${rung.detail}`} className="inline-flex items-center gap-1">
            <span className="text-muted-foreground">{rung.shortLabel}:</span>
            <StatusPill tone={STATE_TONE[rung.state]}>{displayState(rung)}</StatusPill>
          </li>
        ))}
      </ol>
    )
  }

  return (
    <section aria-label="Evidence ladder" data-testid="evidence-ladder" className="rounded-md border bg-card">
      <div className="border-b px-4 py-3">
        <h2 className="text-sm font-semibold">Evidence ladder</h2>
        <p className="mt-0.5 text-xs text-muted-foreground text-pretty">
          Each rung is separate evidence. Router enforcement is not confirmed by the router.
        </p>
      </div>
      <ol className="divide-y">
        {rungs.map((rung, index) => (
          <li key={rung.id} data-rung={rung.id} data-state={rung.state} className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 px-4 py-3 text-sm">
            <span className="text-muted-foreground tabular-nums">{index + 1}.</span>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">{rung.label}</span>
                <StatusPill tone={STATE_TONE[rung.state]}>{displayState(rung)}</StatusPill>
              </div>
              <p className="text-xs text-muted-foreground text-pretty">{rung.detail}</p>
            </div>
          </li>
        ))}
      </ol>
    </section>
  )
}
