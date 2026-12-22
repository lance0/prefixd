import { useEffect, useState } from "react"
import { StatusPill, type StatusTone } from "./status-pill"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useControllerPop, useSpeakerRoutes } from "@/hooks/use-api"
import { apiErrorCode } from "@/lib/api"
import type {
  BlackholeExportEvidence,
  LocalFlowSpecRule,
  Mitigation,
  SpeakerRoutesResponse,
} from "@/lib/api"
import { parseDestination } from "@/lib/destination"

export type EvidenceState = "confirmed" | "not_reported" | "unknown" | "not_yet" | "failed"

export type EvidenceRungId = "intent" | "sent" | "observed" | "exported" | "enforced"

export interface EvidenceRung {
  id: EvidenceRungId
  label: string
  shortLabel: string
  state: EvidenceState
  stateLabel?: string
  detail: string
  /** Derived from the row's own retained observation, so a failed row refresh makes it stale. */
  retained?: boolean
}

export type SpeakerInventoryEvidence =
  | { state: "loading" }
  | { state: "unsupported" }
  | { state: "error" }
  | {
      state: "ready"
      read_at: string
      observation_scope: SpeakerRoutesResponse["observation_scope"]
      routes: LocalFlowSpecRule[]
      /** Whether this read was sent after the client first saw the row's current version. */
      covers: (mitigation: Mitigation) => boolean
    }

export const ROUTER_CAVEAT = "active intent; not confirmed by the router"
export const DRY_RUN_NOTE = "dry run; nothing sent"

/**
 * How long after `created_at` a speaker read may still miss a new rule.
 * Admission stamps `created_at`, then commits within the five-second turn
 * database budget (ADR 038), then makes one announcement attempt bounded by
 * `GUARDED_RPC_DEADLINE` in `src/bgp/announcer.rs` (3 s). The API exposes
 * neither. COMMIT itself is not time-bounded, so a slower commit can still
 * show Failed until the next read.
 */
const ANNOUNCEMENT_IN_FLIGHT_MS = 8_000

/** Shared speaker inventory poll for ladder views; slower than the inventory page. */
export const LADDER_SPEAKER_REFRESH_MS = 30_000

/**
 * Describe stored intent, never delivery: the row is stored before the
 * announcement and stays active when the announcement fails.
 */
export function mitigationRouterNote(mitigation: Pick<Mitigation, "status" | "origin_mode">): string | null {
  if (!isLive(mitigation)) return null

  if (mitigation.origin_mode === "enforced") return ROUTER_CAVEAT

  return mitigation.origin_mode === "dry-run" ? DRY_RUN_NOTE : null
}

export function speakerInventoryFromQuery(
  query: {
    data?: SpeakerRoutesResponse
    error?: Error | null
  },
  covers: (mitigation: Mitigation) => boolean,
): SpeakerInventoryEvidence {
  if (query.error) {
    return apiErrorCode(query.error) === "speaker_observation_unsupported" ? { state: "unsupported" } : { state: "error" }
  }

  if (!query.data) return { state: "loading" }

  return {
    state: "ready",
    read_at: query.data.read_at,
    observation_scope: query.data.observation_scope,
    routes: query.data.routes,
    covers,
  }
}

export interface LadderSpeakerEvidence {
  speaker: SpeakerInventoryEvidence
  /** `undefined` while loading, `null` when unknown. */
  controllerPop: string | null | undefined
  /**
   * Whether this read was sent after the client first saw the rule at all. Under
   * one mitigation ID the controller changes only the end and the status, never
   * the match or the action, so an extension does not make this read too old.
   */
  coversRule: (mitigation: Mitigation) => boolean
  /** Controller time of the last complete read, kept after a failed one; unset before the first. */
  lastReadAt?: string
}

function rowVersion(mitigation: Mitigation): string {
  return `${mitigation.mitigation_id}@${mitigation.updated_at}@${mitigation.status}`
}

/**
 * Shared speaker inventory for ladder views. A read covers a row only when it
 * was sent after this view first saw the row's current version, and a new row
 * version triggers a fresh read, so a read that predates a row never reads as
 * Failed or Confirmed for it. Both times use the same monotonic client clock.
 */
export function useLadderSpeakerEvidence(rows: Mitigation[] | undefined): LadderSpeakerEvidence {
  const query = useSpeakerRoutes(LADDER_SPEAKER_REFRESH_MS)
  const controllerPop = useControllerPop()
  const [seenAt, setSeenAt] = useState<ReadonlyMap<string, number>>(() => new Map())
  const versions = rows?.map(rowVersion).join("\n") ?? ""
  const { mutate } = query

  useEffect(() => {
    const current = versions ? versions.split("\n") : []

    if (current.every((version) => seenAt.has(version))) return
    const now = performance.now()
    const keys = current.flatMap((version) => [version, version.split("@")[0]])

    setSeenAt((previous) => new Map(keys.map((key) => [key, previous.get(key) ?? now])))
    void mutate()
  }, [versions, seenAt, mutate])

  const requestedAt = query.data?.requestedAt

  const sentAfter = (key: string) => {
    const seen = seenAt.get(key)

    return requestedAt !== undefined && seen !== undefined && requestedAt > seen
  }

  return {
    speaker: speakerInventoryFromQuery(query, (mitigation) => sentAfter(rowVersion(mitigation))),
    controllerPop,
    coversRule: (mitigation) => sentAfter(mitigation.mitigation_id),
    lastReadAt: query.data?.read_at,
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

function u16(value: string): number | null {
  return /^\d+$/.test(value) && Number(value) <= 0xffff ? Number(value) : null
}

function u32(value: string): number | null {
  return /^\d+$/.test(value) && Number(value) <= 0xffffffff ? Number(value) : null
}

/**
 * The wire identity of a route target, ported from `route_target_bytes` in
 * src/domain/vpn_scope.rs: `65536:9` and `1.0:9` are one target, while
 * `65000:9` (two-octet AS) and `0.65000:9` (four-octet AS) are not.
 * Unparsable text keeps its own identity, so it matches only itself.
 */
export function routeTargetKey(value: string): string {
  const colon = value.indexOf(":")
  const admin = value.slice(0, colon)
  const assigned = colon < 0 ? null : u32(value.slice(colon + 1))
  const raw = `raw:${value}`

  if (assigned === null) return raw
  const octets = admin.split(".")

  if (octets.length === 4 && octets.every((octet) => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255)) {
    return assigned <= 0xffff ? `ip:${octets.join(".")}:${assigned}` : raw
  }

  const dot = admin.indexOf(".")
  let asn: number | null

  if (dot >= 0) {
    const high = u16(admin.slice(0, dot))
    const low = u16(admin.slice(dot + 1))
    asn = high === null || low === null ? null : high * 0x10000 + low
  } else {
    asn = u32(admin)
  }

  if (asn === null) return raw

  if (dot < 0 && asn <= 0xffff) return `as2:${asn}:${assigned}`

  return assigned <= 0xffff ? `as4:${asn}:${assigned}` : raw
}

function sameRouteTargets(left: string[] | null | undefined, right: string[] | null | undefined): boolean {
  return sameStrings(left?.map(routeTargetKey), right?.map(routeTargetKey))
}

function sameStrings(left: string[] | null | undefined, right: string[] | null | undefined): boolean {
  const a = [...(left ?? [])].sort()
  const b = [...(right ?? [])].sort()

  return a.length === b.length && a.every((value, index) => value === b[index])
}

/** Compare prefixes as the backend does: `2001:0DB8::1/128` and `2001:db8::1/128` are one route. */
function samePrefix(left: string | null | undefined, right: string | null | undefined): boolean {
  return left === right || canonicalPrefix(left) === canonicalPrefix(right)
}

/** Every rule is compared again with each read of the speaker, and its prefix stays the same. */
const canonical = new Map<string, string>()

const MOST_PREFIXES = 10_000

function canonicalPrefix(value: string | null | undefined): string {
  if (!value) return ""
  const known = canonical.get(value)

  if (known !== undefined) return known
  const parsed = parseDestination(value)
  const prefix = parsed?.networkAligned ? parsed.prefix : value.trim()

  if (canonical.size >= MOST_PREFIXES) canonical.clear()
  canonical.set(value, prefix)

  return prefix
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

/**
 * Match an observed local FlowSpec rule to a mitigation by match and action only.
 * The owner is not checked: the API does not expose this controller's injection
 * owner, so a match shows a rule with the same match and action is present, not
 * that this controller installed it.
 */
export function speakerRuleMatchesMitigation(rule: LocalFlowSpecRule, mitigation: Mitigation): boolean {
  if (mitigation.action_type === "blackhole") return false

  const nlri = rule.nlri

  if (!samePrefix(nlri.dst_prefix, mitigation.dst_prefix)) return false

  if (!samePrefix(nlri.src_prefix, mitigation.src_prefix)) return false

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

    if (!sameRouteTargets(mitigationScope.route_targets, rule.route_targets)) return false
  }

  return rule.actions.some((action) => {
    if (action.action_type !== mitigation.action_type) return false

    if (mitigation.action_type === "police") return action.rate_bps === (mitigation.rate_bps ?? undefined)

    if (mitigation.action_type === "mark") return action.dscp === (mitigation.dscp ?? undefined)

    return true
  })
}

const routesByDestination = new WeakMap<LocalFlowSpecRule[], Map<string, LocalFlowSpecRule[]>>()
const matches = new WeakMap<LocalFlowSpecRule[], WeakMap<Mitigation, boolean>>()

/** The answer depends only on one read and one row, so it is kept until either is replaced. */
function heldBySpeaker(routes: LocalFlowSpecRule[], mitigation: Mitigation): boolean {
  const known = matches.get(routes) ?? new WeakMap<Mitigation, boolean>()
  matches.set(routes, known)
  const earlier = known.get(mitigation)

  if (earlier !== undefined) return earlier
  let byDestination = routesByDestination.get(routes)

  if (!byDestination) {
    byDestination = Map.groupBy(routes, (rule) => canonicalPrefix(rule.nlri.dst_prefix))
    routesByDestination.set(routes, byDestination)
  }

  const found = (byDestination.get(canonicalPrefix(mitigation.dst_prefix)) ?? []).some((rule) => speakerRuleMatchesMitigation(rule, mitigation))
  known.set(mitigation, found)

  return found
}

function isLive(mitigation: Pick<Mitigation, "status">): boolean {
  return mitigation.status === "active" || mitigation.status === "escalated"
}

const OWNER_NOT_CHECKED = "a rule with the same match and action is present (owner not checked)"

type InventoryComparison =
  | { kind: "skip"; state: EvidenceState; detail: string }
  | { kind: "loading" | "unsupported" | "error" | "stale" }
  | { kind: "match"; scope: SpeakerRoutesResponse["observation_scope"] }
  | { kind: "miss"; readAt: string }

/**
 * The speaker inventory is this controller's speaker. Compare it only with live
 * FlowSpec rows admitted in enforced mode on this controller's POP.
 */
function compareWithInventory(
  mitigation: Mitigation,
  speaker: SpeakerInventoryEvidence,
  controllerPop: string | null | undefined,
): InventoryComparison {
  if (mitigation.status === "pending") {
    return { kind: "skip", state: "not_yet", detail: "Admission has not completed." }
  }

  if (!isLive(mitigation)) {
    return { kind: "skip", state: "not_reported", detail: "This row is no longer live, so it is not compared with the current speaker inventory." }
  }

  if (mitigation.origin_mode === "dry-run") {
    return { kind: "skip", state: "not_yet", detail: "Dry run: this rule was never sent to the speaker." }
  }

  if (mitigation.origin_mode !== "enforced") {
    return { kind: "skip", state: "not_reported", detail: "Admission mode is unknown, so the speaker inventory is not compared." }
  }

  if (controllerPop === undefined) {
    return { kind: "skip", state: "not_yet", detail: "This controller's POP is loading." }
  }

  if (!controllerPop) {
    return { kind: "skip", state: "not_reported", detail: "This controller's POP is unknown, so the speaker inventory is not compared." }
  }

  if (mitigation.pop !== controllerPop) {
    return {
      kind: "skip",
      state: "not_reported",
      detail: `This row belongs to POP ${mitigation.pop}; the speaker inventory shown is this controller's (POP ${controllerPop}).`,
    }
  }

  if (speaker.state !== "ready") return { kind: speaker.state }

  if (!speaker.covers(mitigation)) return { kind: "stale" }

  return heldBySpeaker(speaker.routes, mitigation)
    ? { kind: "match", scope: speaker.observation_scope }
    : { kind: "miss", readAt: speaker.read_at }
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

  if (mitigation.status === "pending") {
    return { ...base, state: "not_yet", detail: "Admission has not completed." }
  }

  if (!isLive(mitigation)) {
    return { ...base, state: "not_reported", detail: "No current send evidence is reported for this historical row." }
  }

  if (mitigation.origin_mode === "enforced") {
    // A failed announcement leaves the row active, and an inventory match does not
    // check the owner, so nothing here shows that this row's RPC was accepted.
    return { ...base, state: "not_reported", detail: "Active intent; RPC acceptance is not recorded." }
  }

  return {
    ...base,
    state: "unknown",
    detail: "Admission mode is unknown (origin_mode is null); speaker acceptance is not established.",
  }
}

function exportLocalRung(evidence: BlackholeExportEvidence): EvidenceRung {
  return { ...exportLocalState(evidence), retained: true }
}

function exportLocalState(evidence: BlackholeExportEvidence): EvidenceRung {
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

export function observedRung(
  mitigation: Mitigation,
  speaker: SpeakerInventoryEvidence | undefined,
  controllerPop: string | null | undefined,
): EvidenceRung {
  const base = { id: "observed" as const, label: "Seen in speaker RIB", shortLabel: "Seen" }

  if (speaker) {
    if (mitigation.action_type === "blackhole") {
      if (mitigation.export_evidence) return exportLocalRung(mitigation.export_evidence)

      return {
        ...base,
        state: "not_reported",
        detail: "The local FlowSpec inventory excludes blackholes; export evidence on the detail view reports blackhole routes.",
      }
    }

    const comparison = compareWithInventory(mitigation, speaker, controllerPop)

    switch (comparison.kind) {
      case "skip":
        return { ...base, state: comparison.state, detail: comparison.detail }
      case "loading":
        return { ...base, state: "not_yet", detail: "Local speaker inventory observation is loading." }
      case "stale":
        return { ...base, state: "not_yet", detail: "The last speaker read predates this row's current version." }
      case "unsupported":
        return { ...base, state: "not_reported", detail: "This speaker does not report its local FlowSpec inventory." }
      case "error":
        return { ...base, state: "unknown", detail: "Local speaker inventory read failed; route state is unknown." }
      case "match":
        return {
          ...base,
          state: "confirmed",
          detail: `In ${OBSERVATION_SCOPE_LABEL[comparison.scope]}, ${OWNER_NOT_CHECKED}. A local speaker observation does not prove export or router enforcement.`,
        }
      case "miss": {
        // Both stamps come from the controller. A render tick is not a new read.
        // Every in-flight announcement creates its row, and a TTL extension
        // moves `updated_at` without announcing, so time from `created_at`.
        const elapsed = Date.parse(comparison.readAt) - Date.parse(mitigation.created_at)

        if (elapsed >= 0 && elapsed < ANNOUNCEMENT_IN_FLIGHT_MS) {
          return { ...base, state: "not_yet", detail: "The announcement may have been in flight at the last speaker read. Waiting for the next read." }
        }

        return { ...base, state: "failed", detail: "Not present in the speaker's complete local FlowSpec inventory." }
      }
    }
  }

  if (mitigation.export_evidence) return exportLocalRung(mitigation.export_evidence)

  return {
    ...base,
    state: "not_reported",
    detail: "Local speaker inventory was not loaded for this view.",
  }
}

function exportedRung(mitigation: Mitigation): EvidenceRung {
  const rung = exportedState(mitigation)

  return mitigation.export_evidence ? { ...rung, retained: true } : rung
}

function exportedState(mitigation: Mitigation): EvidenceRung {
  const base = { id: "exported" as const, label: "Exported to peer", shortLabel: "Exported" }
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
          stateLabel: "Committed to peer (Adj-RIB-Out)",
          detail: `Committed to the Adj-RIB-Out of ${evidence.counts.committed} of ${evidence.peers.length} Established peer${evidence.peers.length === 1 ? "" : "s"}. A peer can be a route reflector; this is not router receipt or enforcement.`,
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

/** After a failed refresh, a retained observation proves nothing about the current state. */
function retainedAfterFailedRefresh(rung: EvidenceRung, refreshFailed: boolean | undefined): EvidenceRung {
  // Not yet stays only for static states such as a dry run; a recorded pending export is a stale observation.
  const observed = rung.state === "confirmed" || rung.state === "failed" || (rung.retained && rung.state === "not_yet")

  if (!refreshFailed || !observed) return rung

  return { ...rung, state: "unknown", stateLabel: undefined, detail: "The last refresh failed; this retained observation is not current." }
}

export function buildEvidenceLadder(
  mitigation: Mitigation,
  options: { speaker?: SpeakerInventoryEvidence; controllerPop?: string | null; refreshFailed?: boolean } = {},
): EvidenceRung[] {
  return [
    intentRung(mitigation),
    sentRung(mitigation),
    retainedAfterFailedRefresh(observedRung(mitigation, options.speaker, options.controllerPop), options.refreshFailed),
    retainedAfterFailedRefresh(exportedRung(mitigation), options.refreshFailed),
    enforcedRung(),
  ]
}

function displayState(rung: EvidenceRung): string {
  return rung.stateLabel ?? STATE_LABEL[rung.state]
}

export function EvidenceLadder({
  mitigation,
  speaker,
  controllerPop,
  refreshFailed,
  compact = false,
}: {
  mitigation: Mitigation
  speaker?: SpeakerInventoryEvidence
  /** This controller's POP; the speaker inventory is compared only with rows on it. */
  controllerPop?: string | null
  /** The row's own refresh failed, so the shown row and its observations are retained. */
  refreshFailed?: boolean
  compact?: boolean
}) {
  const rungs = buildEvidenceLadder(mitigation, { speaker, controllerPop, refreshFailed })

  if (compact) {
    // The same words as on the screen, for voice control.
    const name = `Evidence for ${mitigation.victim_ip}: ${rungs.map((rung) => `${rung.shortLabel}: ${displayState(rung)}`).join(" ")}`

    // One tab stop per ladder. The list row navigates on click, so the trigger keeps
    // its own clicks and activation keys from reaching the row.
    return (
      <div className="text-xs">
        <Tooltip>
          <TooltipTrigger
            render={
              <button
                type="button"
                aria-label={name}
                onClick={(event) => event.stopPropagation()}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") event.stopPropagation()
                }}
                className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-1 rounded-sm text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
              />
            }
          >
            {rungs.map((rung) => (
              <span key={rung.id} data-rung={rung.id} data-state={rung.state} className="inline-flex items-center gap-1">
                <span className="text-muted-foreground">{rung.shortLabel}:</span>
                <StatusPill tone={STATE_TONE[rung.state]}>{displayState(rung)}</StatusPill>
              </span>
            ))}
          </TooltipTrigger>
          <TooltipContent className="max-w-sm text-left">
            <ul className="space-y-1">
              {rungs.map((rung) => <li key={rung.id} className="text-pretty">{`${rung.label}: ${rung.detail}`}</li>)}
            </ul>
          </TooltipContent>
        </Tooltip>
        <ul className="sr-only">
          {rungs.map((rung) => <li key={rung.id}>{`${rung.label}: ${rung.detail}`}</li>)}
        </ul>
      </div>
    )
  }

  return (
    <section aria-label="Evidence ladder" data-testid="evidence-ladder" className="rounded-xl bg-card ring-1 ring-foreground/10">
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
