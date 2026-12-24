import { useEffect, useMemo, useRef, useState } from "react"
import { fetchHealthDetailSnapshot, useControllerPop, useSpeakerRoutes } from "@/hooks/use-api"
import { useSWR } from "@/hooks/use-swr"
import { apiErrorCode } from "@/lib/api"
import type {
  BlackholeExportEvidence,
  LocalFlowSpecRule,
  Mitigation,
  SpeakerRoutesResponse,
} from "@/lib/api"
import { parseDestination } from "@/lib/destination"

export type EvidenceState = "confirmed" | "not_reported" | "unknown" | "not_yet" | "failed"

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

/** Which list of the speaker a read is of. */
export const OBSERVATION_SCOPE_LABEL: Record<SpeakerRoutesResponse["observation_scope"], string> = {
  retained_local_flow_spec_intent: "Retained local FlowSpec intent",
  accepted_local_flow_spec_rib: "Accepted local FlowSpec RIB",
  adapter_local_flow_spec: "Adapter-local FlowSpec",
}

/**
 * How long after `created_at` a speaker read may still miss a new rule.
 * Admission stamps `created_at`, then commits within the five-second turn
 * database budget (ADR 038), then makes one announcement attempt bounded by
 * `GUARDED_RPC_DEADLINE` in `src/bgp/announcer.rs` (3 s). The API exposes
 * neither. COMMIT itself is not time-bounded, so a slower commit can still
 * show Failed until the next read.
 */
const ANNOUNCEMENT_IN_FLIGHT_MS = 8_000

/** The shared speaker read is slower than the one of the inventory page. */
export const SPEAKER_REFRESH_MS = 30_000

/** While the speaker leaves other questions unanswered, an answer about its rules is old sooner. */
const SILENT_REFRESH_MS = 5_000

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

export interface SpeakerEvidence {
  speaker: SpeakerInventoryEvidence
  /** `undefined` while loading, `null` when unknown. */
  controllerPop: string | null | undefined
  /**
   * Whether this read was sent after the client first saw the rule at all. Under
   * one mitigation ID the controller changes only the end and the status, never
   * the match or the action, so an extension does not make this read too old.
   * For a rule that is not among `rows`, the times of the controller decide.
   */
  coversRule: (mitigation: Mitigation) => boolean
  /** Controller time of the last complete read, kept after a failed one; unset before the first. */
  lastReadAt?: string
  /** The read of the rules failed, and no health detail came after it. What health says of the speaker can be from before. */
  failedLast?: boolean
}

/** Since when this is true, on the monotonic client clock, or null. */
function useSince(isTrue: boolean): number | null {
  const [since, setSince] = useState<number | null>(null)

  if (isTrue !== (since !== null)) setSince(isTrue ? performance.now() : null)

  return since
}

function rowVersion(mitigation: Mitigation): string {
  return `${mitigation.mitigation_id}@${mitigation.updated_at}@${mitigation.status}`
}

/**
 * The speaker inventory as evidence for these rules. A read covers a row only when it
 * was sent after this view first saw the row's current version, and a new row
 * version triggers a fresh read, so a read that predates a row never reads as
 * Failed or Confirmed for it. Both times use the same monotonic client clock.
 *
 * Health asks the speaker for its peers every 5 seconds. When that fails, a read
 * of the rules from before it says nothing about now, so it counts as failed
 * until a newer one succeeds.
 */
export function useSpeakerEvidence(rows: Mitigation[] | undefined): SpeakerEvidence {
  const { data: health } = useSWR("health-detail", fetchHealthDetailSnapshot)
  const isSilent = health?.gobgp.status === "error"
  const silentSince = useSince(isSilent)
  const query = useSpeakerRoutes(isSilent ? SILENT_REFRESH_MS : SPEAKER_REFRESH_MS)
  const failedSince = useSince(query.error !== undefined)
  const controllerPop = useControllerPop()
  const [seenAt, setSeenAt] = useState<ReadonlyMap<string, number>>(() => new Map())
  const versions = rows?.map(rowVersion).join("\n") ?? ""
  const listed = useMemo(() => new Set(rows?.map(({ mitigation_id: id }) => id)), [rows])
  const { mutate } = query

  useEffect(() => {
    const current = versions ? versions.split("\n") : []

    if (current.every((version) => seenAt.has(version))) return
    const now = performance.now()
    const keys = current.flatMap((version) => [version, version.split("@")[0]])

    setSeenAt((previous) => new Map(keys.map((key) => [key, previous.get(key) ?? now])))
    void mutate()
  }, [versions, seenAt, mutate])

  // At once, when the speaker stops to answer and when it answers again: a retry can be 30 seconds away.
  const wasSilent = useRef(false)

  useEffect(() => {
    if (wasSilent.current === isSilent) return
    wasSilent.current = isSilent
    void mutate()
  }, [isSilent, mutate])

  const requestedAt = query.data?.requestedAt

  // A new row and the read for it can have the same time, because browsers round their clock.
  const sentAfter = (key: string) => {
    const seen = seenAt.get(key)

    return requestedAt !== undefined && seen !== undefined && requestedAt >= seen
  }

  const speaker = speakerInventoryFromQuery(query, (mitigation) => sentAfter(rowVersion(mitigation)))
  const isFromBefore = speaker.state === "ready" && silentSince !== null && requestedAt !== undefined && requestedAt < silentSince

  return {
    speaker: isFromBefore ? { state: "error" } : speaker,
    controllerPop,
    coversRule: ({ mitigation_id: id, created_at: createdAt }) => (listed.has(id) ? sentAfter(id) : query.data !== undefined && Date.parse(query.data.read_at) > Date.parse(createdAt)),
    lastReadAt: query.data?.read_at,
    failedLast: speaker.state === "error" && failedSince !== null && !(health && health.receivedAt > failedSince),
  }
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

/**
 * Whether the speaker inventory has this rule. The inventory is this controller's
 * speaker, so only live FlowSpec rows that were admitted in enforced mode on this
 * controller's POP are compared with it. A match does not check the owner.
 */
function seenInInventory(mitigation: Mitigation, speaker: SpeakerInventoryEvidence, controllerPop: string | null | undefined): EvidenceState {
  if (mitigation.status === "pending" || (isLive(mitigation) && mitigation.origin_mode === "dry-run")) return "not_yet"

  if (!isLive(mitigation) || mitigation.origin_mode !== "enforced") return "not_reported"

  if (controllerPop === undefined) return "not_yet"

  if (!controllerPop || mitigation.pop !== controllerPop) return "not_reported"

  if (speaker.state !== "ready") return speaker.state === "loading" ? "not_yet" : speaker.state === "unsupported" ? "not_reported" : "unknown"

  if (!speaker.covers(mitigation)) return "not_yet"

  if (heldBySpeaker(speaker.routes, mitigation)) return "confirmed"

  // Both stamps come from the controller. A render tick is not a new read.
  // Every in-flight announcement creates its row, and a TTL extension
  // moves `updated_at` without announcing, so time from `created_at`.
  const elapsed = Date.parse(speaker.read_at) - Date.parse(mitigation.created_at)

  return elapsed >= 0 && elapsed < ANNOUNCEMENT_IN_FLIGHT_MS ? "not_yet" : "failed"
}

/** A blackhole is in no inventory. Its own export read says whether the speaker holds it. */
function seenInExport({ status, historical }: BlackholeExportEvidence): EvidenceState {
  switch (status) {
    case "error":
      return "unknown"
    case "unsupported":
      return "not_reported"
    case "not_observed":
      return "not_yet"
    default:
      return historical ? "unknown" : status === "no_local_route" ? "failed" : "confirmed"
  }
}

/** Whether the speaker holds the rule, as far as its last reads can tell. */
export function speakerEvidence(mitigation: Mitigation, speaker: SpeakerInventoryEvidence, controllerPop: string | null | undefined): EvidenceState {
  if (mitigation.action_type !== "blackhole") return seenInInventory(mitigation, speaker, controllerPop)

  return mitigation.export_evidence ? seenInExport(mitigation.export_evidence) : "not_reported"
}
