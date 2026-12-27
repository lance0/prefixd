import { parseDestination } from "./destination"
import { recordAnswerTime } from "./controller-clock"
import { recordApiResponse } from "./freshness"
import apiErrorCodeFile from "./api-error-codes.json"
import withdrawalNotSavedFile from "./withdrawal-not-saved.json"
import diversionOnlyRefusalsFile from "./diversion-only-refusals.json"

// Use relative URL to proxy through Next.js API route
// This allows the dashboard to work on any host without hardcoded URLs
const API_BASE = "/api/prefixd"

/**
 * Default browser request deadline, matching nginx's old 60-second proxy
 * default. Bulk withdrawals run one bounded speaker call per target, so they
 * get 60 seconds plus 3 seconds per target, capped at 290 seconds. Alert
 * destination tests can take up to 66 seconds and get 70 seconds. The Next.js
 * proxy bounds upstream response headers above those deadlines (25 s per read
 * attempt, 65 s for ordinary writes, 75 s for alert tests and 300 s for bulk
 * withdrawals; once headers arrive, only the client's deadline or disconnect
 * ends transfer).
 */
export const DEFAULT_REQUEST_TIMEOUT_MS = 60_000
export const BULK_WITHDRAW_TARGET_TIMEOUT_MS = 3_000
export const MAX_BULK_WITHDRAWAL_TIMEOUT_MS = 290_000
export const ALERT_TEST_TIMEOUT_MS = 70_000

export function bulkWithdrawalTimeoutMs(targetCount: number): number {
  return Math.min(
    DEFAULT_REQUEST_TIMEOUT_MS + BULK_WITHDRAW_TARGET_TIMEOUT_MS * targetCount,
    MAX_BULK_WITHDRAWAL_TIMEOUT_MS,
  )
}

export const REQUEST_OUTCOME_UNKNOWN_MESSAGE =
  "The controller did not answer. The outcome is unknown; refresh before retrying."

/** A request whose complete response never arrived, so its outcome is unknown. */
export class UnansweredRequestError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "UnansweredRequestError"
  }
}

const API_ERROR_CODE_PATTERN = /^[a-z][a-z0-9_]*$/
const DECIMAL_COUNT_PATTERN = /^(0|[1-9][0-9]*)$/

export interface ProtectionLossDelta {
  addresses_added: string
  addresses_removed: string
  customers_added: number
  customers_removed: number
}

export interface ProtectionLossCustomer {
  id: string
  name: string
}

export interface ProtectionLossImpact {
  ipv4: ProtectionLossDelta
  ipv6: ProtectionLossDelta
  customers: ProtectionLossCustomer[]
  omitted: number
}

/** The reviewed change a `409 protection_loss_unconfirmed` binds its digest to. */
export interface ProtectionLossRefusal {
  digest: string
  reason: string
  /** The files changed since the last review, whether or not the change still removes protection. */
  stale: boolean
  impact: ProtectionLossImpact
}

interface ParsedApiErrorBody {
  code: string | null
  error: string | null
  detailErrors: string[]
  conflictReason: string | null
  withdrawal: "not_saved" | "unknown" | "pending" | null
  eventOutcome: JsonValue | null
  retryAfterSeconds: number | null
  observeSwitches: ObserveSwitchReport[] | null
  protectionLoss: ProtectionLossRefusal | null
}

function parseProtectionLossDelta(value: JsonValue | undefined): ProtectionLossDelta | null {
  if (!isRecord(value)) return null
  if (!isText(value.addresses_added) || !DECIMAL_COUNT_PATTERN.test(value.addresses_added)) return null
  if (!isText(value.addresses_removed) || !DECIMAL_COUNT_PATTERN.test(value.addresses_removed)) return null
  if (!isWholeNumber(value.customers_added) || value.customers_added < 0) return null
  if (!isWholeNumber(value.customers_removed) || value.customers_removed < 0) return null

  return {
    addresses_added: value.addresses_added,
    addresses_removed: value.addresses_removed,
    customers_added: value.customers_added,
    customers_removed: value.customers_removed,
  }
}

/** All fields are required; any missing or malformed part leaves no confirmable impact. */
export function parseProtectionLossImpact(value: JsonValue | undefined): ProtectionLossImpact | null {
  if (!isRecord(value)) return null
  const ipv4 = parseProtectionLossDelta(value.ipv4)
  const ipv6 = parseProtectionLossDelta(value.ipv6)

  if (!ipv4 || !ipv6 || !Array.isArray(value.customers)) return null

  const customers: ProtectionLossCustomer[] = []

  for (const entry of value.customers) {
    if (!isRecord(entry) || !isText(entry.id) || !isText(entry.name)) return null

    customers.push({ id: entry.id, name: entry.name })
  }

  if (!isWholeNumber(value.omitted) || value.omitted < 0) return null

  return { ipv4, ipv6, customers, omitted: value.omitted }
}

function parseProtectionLossRefusal(details: JsonValue | null): ProtectionLossRefusal | null {
  if (!isRecord(details) || !isText(details.digest) || details.digest.length === 0 || !isText(details.reason)) return null
  if (typeof details.stale !== "boolean") return null
  const impact = parseProtectionLossImpact(details.impact)

  return impact ? { digest: details.digest, reason: details.reason, stale: details.stale, impact } : null
}

function parseTakeover(value: JsonValue | undefined): ObserveSwitchTakeover | null {
  if (!isRecord(value) || !isText(value.playbook)) return null

  if (value.action !== "police" && value.action !== "discard" && value.action !== "blackhole") return null

  return { playbook: value.playbook, action: value.action }
}

function parseSwitchedRule(value: JsonValue | undefined): SwitchedRule | null {
  if (!isRecord(value) || !isText(value.mitigation_id) || !isText(value.victim_ip) || !isText(value.expires_at)) return null

  if (value.action_type !== "police" && value.action_type !== "discard" && value.action_type !== "mark" && value.action_type !== "blackhole") return null

  if (value.rate_bps !== null && !isWholeNumber(value.rate_bps)) return null

  if (Number.isNaN(Date.parse(value.expires_at))) return null

  return {
    mitigation_id: value.mitigation_id,
    victim_ip: value.victim_ip,
    action_type: value.action_type,
    rate_bps: value.rate_bps,
    expires_at: value.expires_at,
  }
}

/** The switch reports a takeover refusal carries in `details.observe_switches`. */
export function parseObserveSwitchReports(value: JsonValue | undefined): ObserveSwitchReport[] | null {
  if (!Array.isArray(value)) return null
  const reports: ObserveSwitchReport[] = []

  for (const entry of value) {
    if (!isRecord(entry) || !isText(entry.playbook) || !Array.isArray(entry.may_take_over)) return null

    if (!isBoolean(entry.may_match_nothing) || !isBoolean(entry.needs_confirmation)) return null

    const takeovers: ObserveSwitchTakeover[] = []

    for (const takeover of entry.may_take_over) {
      const parsed = parseTakeover(takeover)

      if (!parsed) return null
      takeovers.push(parsed)
    }

    if (entry.live_rules !== null && !Array.isArray(entry.live_rules)) return null

    if (entry.live_rule_count !== null && (!isWholeNumber(entry.live_rule_count) || entry.live_rule_count < 0)) return null

    if (entry.unattributed_rule_count !== null && (!isWholeNumber(entry.unattributed_rule_count) || entry.unattributed_rule_count < 0)) return null

    let liveRules: SwitchedRule[] | null = null

    if (Array.isArray(entry.live_rules)) {
      liveRules = []

      for (const rule of entry.live_rules) {
        const parsed = parseSwitchedRule(rule)

        if (!parsed) return null
        liveRules.push(parsed)
      }
    }

    reports.push({
      playbook: entry.playbook,
      may_take_over: takeovers,
      may_match_nothing: entry.may_match_nothing,
      needs_confirmation: entry.needs_confirmation,
      live_rules: liveRules,
      live_rule_count: entry.live_rule_count,
      unattributed_rule_count: entry.unattributed_rule_count,
    })
  }

  return reports
}

/**
 * Parse the documented flat error body. The human `error` text is shown on its
 * own; the cause `code` and the other structured fields are trusted only when
 * the body carries a valid code.
 */
function parseApiErrorBody(rawBody: string, status: number): ParsedApiErrorBody | null {
  let value: JsonValue

  try {
    // SAFETY: JSON.parse returns a JSON value; check each field before use.
    value = JSON.parse(rawBody) as JsonValue
  } catch {
    return null
  }

  if (!isRecord(value)) return null

  const error = isText(value.error) && value.error.length > 0 ? value.error : null
  const code = isText(value.code) && API_ERROR_CODE_PATTERN.test(value.code) ? value.code : null

  if (code === null) {
    return {
      code: null,
      error,
      detailErrors: [],
      conflictReason: null,
      withdrawal: null,
      eventOutcome: null,
      retryAfterSeconds: null,
      observeSwitches: null,
      protectionLoss: null,
    }
  }

  const details = isRecord(value.details) ? value.details : null

  const detailErrors = (code === "validation_failed" || code === "config_invalid") && details && Array.isArray(details.errors)
    ? details.errors.filter((entry): entry is string => isText(entry))
    : []

  const conflictReason = code === "conflict_config_revision" && details && isText(details.reason)
    ? details.reason
    : null

  const observeSwitches = code === "takeover_unconfirmed" && details
    ? parseObserveSwitchReports(details.observe_switches)
    : null

  const protectionLoss = code === "protection_loss_unconfirmed" && details
    ? parseProtectionLossRefusal(details)
    : null

  // A documented API error is not necessarily a pre-save refusal.
  let withdrawal: ParsedApiErrorBody["withdrawal"] = null

  if (value.withdrawal === "not_saved") withdrawal = diversionWithdrawalRefused(code, status) ? "not_saved" : "unknown"
  else if (value.withdrawal === "unknown" || value.withdrawal === "pending") withdrawal = value.withdrawal
  const eventOutcome = isRecord(value.event_outcome) ? value.event_outcome : null

  const retryAfterSeconds = isWholeNumber(value.retry_after_seconds) && value.retry_after_seconds >= 0
    ? value.retry_after_seconds
    : null

  return {
    code,
    error,
    detailErrors,
    conflictReason,
    withdrawal,
    eventOutcome,
    retryAfterSeconds,
    observeSwitches,
    protectionLoss,
  }
}

/**
 * A failed controller request. The message carries only the status and the
 * documented allowlisted `error` text, never the raw response body. The cause
 * `code` and structured fields are trusted only when the body has a valid code.
 */
export class ApiError extends Error {
  readonly status: number
  /** Stable snake_case cause code, or null when the response is not a documented JSON error. */
  readonly code: string | null
  /** The controller's allowlisted `error` text, or null when the body has none. */
  readonly error: string | null
  /** Validation messages from `details.errors`. */
  readonly detailErrors: readonly string[]
  /** The controller's `details.reason` for a configuration revision conflict, when sent. */
  readonly conflictReason: string | null
  readonly withdrawal: "not_saved" | "unknown" | "pending" | null
  readonly eventOutcome: JsonValue | null
  readonly retry_after_seconds: number | null
  /** The takeover list on a `409 takeover_unconfirmed`, when the body carries a valid one. */
  readonly observeSwitches: ObserveSwitchReport[] | null
  /** The reviewed change on a `409 protection_loss_unconfirmed`, when the body carries a complete one. */
  readonly protectionLoss: ProtectionLossRefusal | null

  constructor(status: number, rawBody: string) {
    const body = parseApiErrorBody(rawBody, status)
    super(body?.error ? `API error ${status}: ${body.error}` : `API error ${status}`)
    this.name = "ApiError"
    this.status = status
    this.code = body?.code ?? null
    this.error = body?.error ?? null
    this.detailErrors = body?.detailErrors ?? []
    this.conflictReason = body?.conflictReason ?? null
    this.withdrawal = body?.withdrawal ?? null
    this.eventOutcome = body?.eventOutcome ?? null
    this.retry_after_seconds = body?.retryAfterSeconds ?? null
    this.observeSwitches = body?.observeSwitches ?? null
    this.protectionLoss = body?.protectionLoss ?? null
  }
}

export const STANDBY_MESSAGE =
  "Controller standby. This controller cannot change rules; retry against the active controller."

export const FENCE_LOST_MESSAGE =
  "Controller lost the fence for this request; retry against the active controller."

/** The controller's `code`, never inferred from status or wording. */
export function apiErrorCode(error: Error | null | undefined): string | null {
  return error instanceof ApiError ? error.code : null
}

/**
 * The controller's safe message for display. Standby, lost fence and rate
 * limits have stable copy keyed by code; other responses show their allowlisted
 * `error` text, or the HTTP status when no message is available.
 */
export function apiErrorMessage(error: Error, guidance?: string): string {
  const message = errorText(error)

  if (!guidance) return message

  return `${message}${/[.!?]$/.test(message) ? "" : "."} ${guidance}`
}

function errorText(error: Error): string {
  if (error instanceof ApiError) {
    if (error.code === "standby") return STANDBY_MESSAGE

    if (error.code === "fence_lost") return FENCE_LOST_MESSAGE

    if (error.code === "rate_limited") {
      const seconds = error.retry_after_seconds

      return seconds === null
        ? "Too many requests. Wait a moment, then try again."
        : `Too many requests. Retry after ${seconds} ${seconds === 1 ? "second" : "seconds"}.`
    }

    if (error.error) return error.error

    return error.message
  }

  return error.message
}

const REQUEST_TIMEOUT_READ = "The controller did not answer before the request deadline."

const REQUEST_TIMEOUT_MUTATION =
  "The controller did not answer before the request deadline. The outcome is unknown; refresh before retrying."

export interface VpnScopeIdentity {
  family: "ipv4" | "ipv6"
  rd: string
}

export interface VpnScopeSnapshot {
  name: string
  identity: VpnScopeIdentity
  route_targets: string[]
}

export interface VpnScopePolicies {
  [name: string]: VpnScopePolicy
}

export interface VpnScopePolicy {
  family: "ipv4" | "ipv6"
  rd: string
  route_targets: string[]
  allow_source_only: boolean
  min_source_prefix_length: number
  max_source_only_ttl_seconds: number
  max_source_only_active: number
}

export function formatRoutingScope(scope?: VpnScopeSnapshot | null): string {
  return scope ? `${scope.name} · VPN${scope.identity.family === "ipv4" ? "v4" : "v6"} · RD ${scope.identity.rd} · RT ${scope.route_targets.join(", ")}` : "Global"
}

/** Only complete, controller-owned scope policies become selectable. */
export function readVpnScopes(settings: { [key: string]: JsonValue } | undefined): VpnScopePolicies {
  const scopes = settings && isRecord(settings.bgp) && isRecord(settings.bgp.vpn_scopes) ? settings.bgp.vpn_scopes : {}
  const policies: VpnScopePolicies = {}

  for (const [name, value] of Object.entries(scopes)) {
    if (!isRecord(value) || (value.family !== "ipv4" && value.family !== "ipv6") || !isText(value.rd) || !value.rd ||
      !isNonemptyTextList(value.route_targets) ||
      !isWholeNumber(value.min_source_prefix_length) || !isWholeNumber(value.max_source_only_ttl_seconds) || !isWholeNumber(value.max_source_only_active)) continue
    policies[name] = {
      family: value.family, rd: value.rd, route_targets: value.route_targets,
      allow_source_only: value.allow_source_only === true,
      min_source_prefix_length: value.min_source_prefix_length,
      max_source_only_ttl_seconds: value.max_source_only_ttl_seconds,
      max_source_only_active: value.max_source_only_active,
    }
  }

  return policies
}

export interface TransitProvider {
  name: string
  /** The day of the last test, or null without one. */
  tested_ipv4: string | null
  tested_ipv6: string | null
}

export interface BlackholeSettings {
  warning?: string
  enabled: boolean
  leased: boolean
  max_ttl_seconds: number
  upstreams: TransitProvider[]
}

/** Null while they are not known. */
export function readBlackholeSettings(settings: { [key: string]: JsonValue } | undefined): BlackholeSettings | null {
  const value = settings?.blackhole

  if (!isRecord(value) || !isWholeNumber(value.max_ttl_seconds)) return null
  const day = (date: JsonValue | undefined) => (isText(date) && date !== "" ? date : null)

  return {
    ...(isText(value.warning) ? { warning: value.warning } : null),
    enabled: value.enabled === true,
    leased: value.leased === true,
    max_ttl_seconds: value.max_ttl_seconds,
    upstreams: (Array.isArray(value.upstreams) ? value.upstreams : []).flatMap((one) => (isRecord(one) && isText(one.name)
      ? [{ name: one.name, tested_ipv4: day(one.tested_ipv4), tested_ipv6: day(one.tested_ipv6) }]
      : [])),
  }
}

export interface ScrubberState {
  readiness?: "ready" | "not_ready" | "unknown"
  armed: boolean
  ready: boolean
  observed_at: string | null
  latch_reason: string | null
}

/** A profile's symmetric return leg (ADR 030 R1); absent when it has none. */
export interface ScrubberReturnLeg {
  router_peers: string[]
  policy_binding: string
  export_community: string
  tcp_flags?: "syn_ack"
}

export interface ScrubberProfiles {
  enabled: boolean
  profiles: Record<string, ScrubberState>
  configuration: { id: string; revision: string; scope?: string; ipv4_target: string | null; ipv6_target: string | null; redirect_route_target?: string; return_leg?: ScrubberReturnLeg }[]
}

export interface DiversionMatch {
  dst_prefix: string
  src_prefix?: string
  protocol: number | null
  dst_ports: number[]
  src_ports?: number[]
  tcp_flags?: TcpFlagsMatch
  scope?: VpnScopeIdentity | null
}

export interface DiversionRule {
  nlri: DiversionMatch
  target?: string
  redirect_route_target?: string
  owner: string
  revision: number
  route_targets?: string[]
  export_community?: string
}

export interface DiversionExportObservation {
  observed_at: string
  peers: PeerExport[]
  error?: string | null
}

export interface DiversionRequest {
  profile: string
  scope: DiversionMatch
  ttl_seconds: number
  reason: string
  confirmation?: string
}

export interface ScrubberDiversion {
  id: string
  /** The controller POP that owns this diversion. */
  pop: string
  customer_id?: string
  created_at?: string
  /** Who started it, and why. */
  actor?: string
  reason?: string
  profile: { id: string; revision: string; scope?: string; return_leg?: ScrubberReturnLeg }
  rule: DiversionRule
  expires_at: string
  status: "pending" | "active" | "withdrawing" | "withdrawn" | "simulated"
  dry_run: boolean
  withdrawal_reason: string | null
  last_error: string | null
  export_observation?: DiversionExportObservation | null
  /** The pair's destination-less return leg; absent for inbound-only rows. */
  return_rule?: DiversionRule
  return_export_observation?: DiversionExportObservation | null
}

export interface DiversionPreview {
  candidate: ScrubberDiversion
  confirmation: string
  readiness: ScrubberState | null
  evidence: string
}

export const getScrubbers = () => fetchApi<ScrubberProfiles>("/v1/scrubbers")
export const getDiversions = () => fetchApi<ScrubberDiversion[]>("/v1/diversions")

function requireDiversionScope(preview: DiversionPreview, request: DiversionRequest, expectedScope: string): void {
  const candidate = preview.candidate
  const identity = candidate?.rule?.nlri?.scope
  const acknowledged = identity && vpnIdentity({ ...identity })
  const hasIpTarget = isText(candidate?.rule?.target) && Boolean(candidate.rule.target)
  const hasVrfTarget = isText(candidate?.rule?.redirect_route_target) && Boolean(candidate.rule.redirect_route_target)

  if (candidate?.profile?.id !== request.profile || candidate?.profile?.scope !== expectedScope ||
    !acknowledged || hasIpTarget === hasVrfTarget || !isNonemptyTextList(candidate.rule.route_targets) ||
    !isText(preview.confirmation) || !preview.confirmation) {
    throw new Error("The controller did not acknowledge the requested VPN diversion scope. No global request was sent.")
  }

  const destination = parseDestination(candidate.rule.nlri.dst_prefix)
  const requestedDestination = parseDestination(request.scope.dst_prefix)

  if (!destination || !requestedDestination || destination.prefix !== requestedDestination.prefix ||
    destination.ipv6 !== (acknowledged.family === "ipv6")) {
    throw new Error("The VPN diversion response does not preserve the requested address family.")
  }
}

export async function previewDiversion(request: DiversionRequest, expectedScope = "global"): Promise<DiversionPreview> {
  if (expectedScope === "global") return fetchApi<DiversionPreview>("/v1/diversions/preview", { method: "POST", body: JSON.stringify(request) })
  const result = await fetchApi<DiversionPreview>("/v1/vpn/diversions/preview", { method: "POST", body: JSON.stringify({ scope: expectedScope, diversion: request }) })
  requireDiversionScope(result, request, expectedScope)

  return result
}

export async function createDiversion(request: DiversionRequest, expectedScope = "global"): Promise<ScrubberDiversion> {
  if (expectedScope === "global") return fetchApi<ScrubberDiversion>("/v1/diversions", { method: "POST", body: JSON.stringify(request) })
  const preview = await previewDiversion(request, expectedScope)

  if (preview.confirmation !== request.confirmation) {
    throw new Error("The VPN diversion changed after confirmation. Preview and confirm it again before creating.")
  }

  return fetchApi<ScrubberDiversion>("/v1/vpn/diversions", { method: "POST", body: JSON.stringify({ scope: expectedScope, diversion: request }) })
}

export const armScrubber = (id: string, revision: string) => fetchApi<null>(`/v1/scrubbers/${encodeURIComponent(id)}/arm`, { method: "POST", body: JSON.stringify({ revision }) })
export const withdrawDiversion = (id: string, reason: string) => fetchApi<ScrubberDiversion>(`/v1/diversions/${encodeURIComponent(id)}/withdraw`, { method: "POST", body: JSON.stringify({ reason }) })

// Cache for deduplicating in-flight requests (client-swr-dedup pattern)
const requestCache = new Map<string, Promise<unknown>>()

/** Forget reads of these paths that are still running, so the next read cannot get an older answer. */
export function forgetPendingReads(...paths: string[]) {
  for (const key of requestCache.keys()) {
    if (paths.some((path) => key.startsWith(`${API_BASE}${path}`))) requestCache.delete(key)
  }
}

/** Drop in-flight mitigation reads so post-mutation revalidation cannot reuse an older response. */
export const invalidateMitigationRequestCache = () => forgetPendingReads("/v1/mitigations")

// Debounce auth-expired events: only dispatch once per 2s window
let authExpiredTimer: ReturnType<typeof setTimeout> | null = null

function dispatchAuthExpired() {
  if (authExpiredTimer) return
  authExpiredTimer = setTimeout(() => { authExpiredTimer = null }, 2000)
  window.dispatchEvent(new CustomEvent("prefixd:auth-expired"))
}

/** A decoded JSON value, for payloads the dashboard displays without interpreting. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue }

/**
 * A durable withdrawal request that has not completed. The controller saves it
 * before the first speaker attempt; dry run, standby and rows of another POP
 * are not retried by this controller.
 */
export interface WithdrawalPending {
  requested_at: string
  operation_id: string
  /** Absent below the operator role. */
  actor?: string
  /** Absent below the operator role. */
  reason?: string
}

export interface CorrelationContext {
  signal_group_id: string
  derived_confidence: number
  source_count: number
  corroboration_met: boolean
  /** Populated on detail endpoint only (null/absent on list endpoint) */
  contributing_sources?: string[] | null
  /** Recorded at admission; detail endpoint only. Legacy rows without a recorded decision omit it. */
  explanation?: string | null
}

type AdmissionCorrelation = { status: "disabled" } | {
  status: "recorded"
  signal_group_id: string
  min_sources: number
  confidence_threshold: number
  gate_playbook: string | null
  derived_confidence: number
  source_count: number
  contributing_sources: string[]
  explanation: string
}

type PolicyDecision = { status: "unreadable" } | {
  status: "recorded"
  version: "v1"
  reason: string
  selection: {
    playbook: string
    step_index: number
    rule_index: number | null
    chunk_index: number
    original_vector: AttackVector
    effective_vector: AttackVector
    fallback_reason: "no_matching_playbook" | "no_reflector_ports" | null
  }
  /** Detail only. The list and WebSocket carry the selection and reason. */
  correlation?: AdmissionCorrelation
}

export type AnnouncementOutcome = "unconfirmed"

/** Next hop and communities frozen into a blackhole at admission: saved intent, not router state. */
export interface BlackholeRoute {
  warning?: string
  next_hop: string
  /** `ASN:value`, always including BLACKHOLE `65535:666`. */
  communities: string[]
  large_communities: string[]
}

/**
 * A mitigation's export toward one Established peer. `committed` means the
 * speaker holds it in that peer's Adj-RIB-Out: not receipt, installation or
 * enforcement, which BGP does not report.
 */
export type ExportDisposition = "committed" | "withheld" | "pending" | "not_established"

export interface PeerExport {
  peer_address: string
  disposition: ExportDisposition
  /** Bounded speaker code, e.g. `export_policy`; empty when committed. */
  reason: string
  explain_code: string
  /** Speaker text; not stable. */
  detail: string
  advertised_path_id: number
}

export interface ExportWarning {
  reason: string
  message: string
}

interface UnexportedRule extends ExportWarning {
  mitigation_id: string
  prefix: string
  observed_at: string
  /** This warning came from a previous pass, not the latest one. */
  retained: boolean
}

export interface DispositionCounts {
  committed: number
  withheld: number
  pending: number
}

/** Shared export evidence for active rules, excluding those recorded as dry-run. */
export interface BlackholeExportEvidence {
  /** `error` means current export is unknown; historical rows may remain. */
  status: "observed" | "no_local_route" | "error" | "unsupported" | "not_observed"
  /** Retained evidence from before the controller last lost ownership. */
  historical: boolean
  observed_at: string | null
  peers: PeerExport[]
  /** Membership from export; FSM state is optional separate session evidence. */
  not_established_peers: { peer_address: string; state: string | null }[] | null
  counts: DispositionCounts
  warning: ExportWarning | null
  error: string | null
}

/** What the latest report of one router says about a rule: a matching entry, not dropped traffic. */
export interface RouterEvidence {
  peer_address: string
  state: "matching" | "adding" | "refused" | "not_seen" | "unknown" | "not_checked"
  /** Code for `unknown` and `not_checked`, in words in lib/router-words.ts. */
  reason: string | null
  router: string | null
  version: string | null
  version_tested: boolean | null
  read_at: string | null
}

export type FragmentMatch = "non_first"

export interface PacketLengthRange {
  min: number
  max: number
}

export type TcpFlag = "fin" | "syn" | "rst" | "psh" | "ack" | "urg" | "ece" | "cwr"

/** TCP flags (RFC 8955 type 9): every `set` flag is set and every `not_set` flag is clear. */
export interface TcpFlagsMatch {
  set?: TcpFlag[]
  not_set?: TcpFlag[]
}

export type ActionType = "police" | "discard" | "mark" | "blackhole"

export interface Mitigation {
  /** This creation request had no successful speaker reply; not persisted status. */
  announcement_outcome?: AnnouncementOutcome
  /**
   * A durable withdrawal that has not completed. `null` means the controller
   * checked and none is pending; absent means the response or controller did
   * not report the withdrawal state (unknown), including mutation responses
   * and WebSocket mitigation messages.
   */
  withdrawal_pending?: WithdrawalPending | null
  mitigation_id: string
  scope_hash: string
  // Live statuses are active and legacy escalated. Stored pending and legacy
  // rejected rows still parse but are not live; filters offer current statuses.
  status: "pending" | "active" | "escalated" | "expired" | "withdrawn" | "rejected"
  customer_id: string | null
  service_id: string | null
  pop: string
  victim_ip: string
  vector: string
  action_type: ActionType
  rate_bps: number | null
  dscp?: number | null
  dst_prefix: string
  vpn_scope?: VpnScopeSnapshot | null
  /** Source CIDR; null or absent means no source constraint. */
  src_prefix?: string | null
  protocol: number | null
  dst_ports: number[]
  /** UDP source ports (ADR 028), sorted; absent from controllers that predate them. */
  src_ports?: number[]
  /** `non_first` when the rule matches non-first IP fragments. */
  fragment?: FragmentMatch | null
  /** Inclusive total IP packet length. */
  packet_length?: PacketLengthRange | null
  /** TCP flags; absent from controllers that predate them. */
  tcp_flags?: TcpFlagsMatch | null
  created_at: string
  updated_at: string
  expires_at: string
  withdrawn_at: string | null
  triggering_event_id: string
  last_event_id: string
  reason: string
  acknowledged_at: string | null
  acknowledged_by: string | null
  /** A detector unban before this time is deferred (ADR 036); null without a hold. */
  unban_hold_until?: string | null
  /** The detector unban that will withdraw this active mitigation at `expires_at`. */
  deferred_by?: {
    operation_id: string
    event_id: string
    source: string
    deferred_at: string
  } | null
  /** Mode that admitted this row; null (or absent from older controllers) is unknown, not enforced. */
  origin_mode?: "dry-run" | "enforced" | null
  /** Original detector decision. Manual and older rows have no record. */
  policy_decision?: PolicyDecision | null
  /** Correlation context (present when mitigation was created via corroboration) */
  correlation?: CorrelationContext | null
  /** Present only for a blackhole, which drops all traffic to the victim. */
  blackhole?: BlackholeRoute | null
  /** The transit providers of a blackhole; absent for a local one. No ban extends such a blackhole. */
  upstreams?: UpstreamLine[]
  /** Detail endpoint only, on active mitigations excluding those recorded as dry-run. */
  export_evidence?: BlackholeExportEvidence | null
  /** Detail endpoint only: one entry per peer that the rule is exported to now. */
  router_evidence?: RouterEvidence[] | null
}

/** What prefixd knows about a route to one transit provider. None of them says that the provider drops anything. */
export type UpstreamState = "sent_to_edge_router" | "waiting_for_session" | "unknown" | "not_selected"

export interface UpstreamLine {
  name: string
  selected: boolean
  /** Only in the record of one live rule, not in a list. */
  state?: UpstreamState
  /** Why, or what to check. */
  warning?: string
}

/** Three-state withdrawal ledger report: absent means the controller did not check. */
export function withdrawalState(mitigation: Pick<Mitigation, "withdrawal_pending"> | null | undefined): "pending" | "none" | "unknown" {
  if (!mitigation || mitigation.withdrawal_pending === undefined) return "unknown"

  return mitigation.withdrawal_pending === null ? "none" : "pending"
}

export function liveMitigationStatus(status: unknown): status is "active" | "escalated" {
  return status === "active" || status === "escalated"
}

export type WithdrawalTargetState = "actionable" | "pending" | "unknown" | "inactive"

/** Absence from the current page is not evidence the rule ended. */
export function withdrawalTargetState(mitigation: Mitigation | null | undefined): WithdrawalTargetState {
  if (!mitigation) return "actionable"

  if (!liveMitigationStatus(mitigation.status)) return "inactive"

  const state = withdrawalState(mitigation)

  return state === "none" ? "actionable" : state
}

type WithdrawalReadResult =
  | { kind: "withdrawn"; row: Mitigation }
  | { kind: "inactive"; row: Mitigation }
  | { kind: "pending"; row: Mitigation; status: "active" | "escalated"; pending: WithdrawalPending }
  | { kind: "retryable"; row: Mitigation }
  | { kind: "unknown"; row: Mitigation }

/** Classify a fresh by-ID read while recovering an unknown withdrawal outcome. */
function classifyWithdrawalRead(row: Mitigation): WithdrawalReadResult {
  const status = row.status

  if (!liveMitigationStatus(status)) return { kind: status === "withdrawn" ? "withdrawn" : "inactive", row }

  const state = withdrawalState(row)

  if (state === "pending" && row.withdrawal_pending) {
    return { kind: "pending", row, status, pending: row.withdrawal_pending }
  }

  return state === "none" ? { kind: "retryable", row } : { kind: "unknown", row }
}

export type WithdrawalRead = { kind: "fresh"; result: WithdrawalReadResult } | { kind: "unreadable" }

/** A failed, malformed or mismatched read decides nothing. */
export async function checkWithdrawalById(id: string): Promise<WithdrawalRead> {
  try {
    // A poll started before the POST cannot settle its outcome.
    const fresh = await getMitigation(id, "no-store")

    if (!fresh || fresh.mitigation_id !== id || !["pending", "active", "escalated", "withdrawn", "expired", "rejected"].includes(fresh.status)) {
      return { kind: "unreadable" }
    }

    const pending = fresh.withdrawal_pending

    if (pending != null && (!pending.operation_id || !Number.isFinite(Date.parse(pending.requested_at)))) {
      return { kind: "unreadable" }
    }

    return { kind: "fresh", result: classifyWithdrawalRead(fresh) }
  } catch {
    return { kind: "unreadable" }
  }
}

export interface Event {
  event_id: string
  external_event_id: string | null
  source: string
  event_timestamp: string
  ingested_at: string
  victim_ip: string
  vector: string
  /** The location whose controller received it. Locations that share a database list each other's reports. Null for old ones. */
  pop: string | null
  /** An unban says that the attack is over; it is never an attack itself. */
  action: "ban" | "unban"
  protocol: number | null
  bps: number | null
  pps: number | null
  top_dst_ports_json: string
  /** Absent or null when the detector sent no source ports; "[]" when it sent an empty list. */
  top_src_ports_json?: string | null
  confidence: number | null
  /** What ingestion did with the event; absent from older controllers. */
  outcome?: EventOutcome
  outcome_reason?: string | null
  outcome_mitigation_ids?: string[]
  /** Rules that an unban left as they were. Absent for none. */
  kept_mitigation_ids?: string[]
  /** Destination admission gaps. Null or absent means not recorded. */
  port_coverage?: { omitted: number[]; refused: number[]; unknown: number[]; port_zero_reported?: boolean } | null
  /** What the detector sent beside the fields above. `_prefixd` is the controller's own. */
  raw_details?: JsonValue
  /** The attack that this ban opened. Null for none, absent from older controllers. */
  attack?: Attack | null
}

export type AttackRule = Pick<Mitigation, "mitigation_id" | "action_type" | "expires_at">

export type RenewalBlockedReason = "blackhole" | "withdrawal_waiting" | "paused" | "safelisted"
  | "ownership_conflict" | "policy_changed" | "no_renewing_attack" | "limit_reached"

export interface DetailedRule extends AttackRule {
  automatic_stop_at: string
  renewal_blocked_reason?: RenewalBlockedReason
}

export interface DetailedEvent extends Event {
  attack: (Omit<Attack, "rules"> & { rules: DetailedRule[] }) | null
}

export interface Attack {
  state: "open" | "ended" | "unknown"
  /** Absent once ended. */
  coverage?: "all" | "some" | "none" | "unknown"
  rules_refused: number
  rules_live: number
  rule_expires_at?: string
  /** First 20 live links by expiry, then ID. Absent on older controllers. */
  rules?: AttackRule[]
  closes_at: string
  ended_at?: string
  ended_by?: AttackEnd
}

export type AttackEnd = "unban" | "withdrawal" | "safelist" | "setting" | "max_age" | "mode"

export interface EventDirection {
  direction: "incoming" | "outgoing"
  /** What the address sends; `bps` and `pps` of the event are what it receives. Null when it was not reported. */
  bps: number | null
  pps: number | null
}

/** The direction of the attack, or null when the detector did not send it. */
export function eventDirection({ raw_details: raw }: Pick<Event, "raw_details">): EventDirection | null {
  const own = isRecord(raw) ? raw._prefixd : null

  if (!isRecord(own) || (own.direction !== "incoming" && own.direction !== "outgoing")) return null
  const rate = (value: JsonValue | undefined) => (typeof value === "number" ? value : null)

  return { direction: own.direction, bps: rate(own.outgoing_bps), pps: rate(own.outgoing_pps) }
}

export const EVENT_OUTCOMES = [
  "mitigated", "extended", "covered", "dry_run", "guardrail_rejected", "safelisted", "no_playbook",
  "not_owned", "outgoing_only", "awaiting_corroboration", "conflict", "failed", "withdrawn",
  "no_active_mitigation", "attack_already_ended", "unban_deferred", "rule_kept", "paused", "not_recorded",
] as const

export type EventOutcome = (typeof EVENT_OUTCOMES)[number]

export interface Stats {
  total_active: number
  total_mitigations: number
  total_events: number
  pops: PopStats[]
}

export interface PopStats {
  pop: string
  active: number
  total: number
}

export interface PopInfo {
  pop: string
  active_mitigations: number
  total_mitigations: number
}

export interface PublicHealthResponse {
  oidc_enabled?: boolean
  status: string
  version: string
  auth_mode: string
}

export interface HealthReason {
  code: string
  message: string
}

export interface RouterDownPeer {
  peer: string
  state: string
  description?: string
}

export type PeerAdminState =
  | "enabled" | "unspecified" | "admin_disabled" | "operator_disabled" | "config_admin_down"
  | "max_prefix_latched" | "session_crash_latched" | "pfx_ct" | "unknown"

export interface RouterSessionsHealth {
  status: "observed" | "no_peers" | "unknown" | "error"
  configured?: number
  disabled?: number
  established?: number
  down?: RouterDownPeer[]
  /**
   * Per-peer administrative state, keyed exactly like `bgp_sessions`.
   * Absent when observation is unsupported, failed or from an older
   * controller; `{}` means a successful read with no peers.
   */
  admin_state?: Record<string, string>
}

export type ControllerBuildChannel = "main" | "release" | "dev" | "unknown"

export interface ControllerBuildIdentity {
  channel: ControllerBuildChannel
  commit: string | null
  dirty: boolean | null
}

export interface PeerSessionEntry {
  /** Peer identity as the speaker reports it, usually the address. */
  peer: string
  /** Peer address; differs from peer for interface-only peers. */
  address: string
  /** Raw BGP FSM state. Session health is not mitigation enforcement evidence. */
  state: string
  /** Administrative or latch state reported by the speaker. */
  admin_state: PeerAdminState
  /** Age of the current session in seconds, when reported. */
  session_age_seconds?: number
}

export interface PeerSessionsResponse {
  /** observed, no_peers, unsupported or error. */
  status: "observed" | "no_peers" | "unsupported" | "error"
  /** Controller time when the peer read started. */
  observed_at: string
  /** Per-peer rows for observed and no_peers; absent for unsupported or error. */
  peers?: PeerSessionEntry[]
}

export type HeartbeatLiveness = "waiting" | "current" | "silent" | "unknown"

export type HeartbeatTraffic = "not_monitored" | "waiting" | "current" | "stale" | "unobserved"

/** One watched detector source from a fresh health snapshot. */
export interface DetectorWatch {
  source: string
  interval_seconds: number
  /** Null while the watch is not observed, such as on standby or during a token store outage. */
  watch_elapsed_seconds: number | null
  /** Null before the first beat since the watch started. */
  last_heartbeat_age_seconds: number | null
  liveness: HeartbeatLiveness
  traffic: HeartbeatTraffic
  traffic_age_seconds: number | null
  reset_reason: "standby" | "credential_store_unavailable" | (string & {}) | null
}

export interface HealthResponse {
  status: string
  mode?: "dry-run" | "enforced"
  version: string
  /** Build identity; additive, absent from older controllers. */
  build?: ControllerBuildIdentity
  pop: string
  uptime_seconds: number
  bgp_sessions: Record<string, string>
  active_mitigations: number | null
  withdrawal_backlog?: {
    status: string
    pending?: number
    oldest_age_seconds?: number
  }
  database: string
  gobgp: {
    status: string
    error?: string
  }
  auth_mode: string
  speaker?: {
    backend: string
    scrubbers_unavailable?: boolean
    lease?: {
      state: "none" | "live" | "renewal_failing" | "estimate_lapsed" | "expired" | "not_renewing" | "standby" | "unknown"
      /**
       * Local monotonic estimate, not proof of installation or forwarding.
       * Positive while live or renewal-failing, zero only after confirmed
       * expiry, and null when absent, waiting for confirmation or unknown.
       */
      remaining_seconds: number | null
      renewal_overdue?: boolean
      /** Local desired intent; false only after a successful empty observation. */
      has_leased_intent?: boolean | null
    }
    daemon?: {
      status: "observed" | "error" | "unsupported"
      version: string | null
      uptime_seconds: number | null
      ready: boolean | null
      observed_at: string | null
    }
    capabilities: {
      rule_reader: boolean
      peer_observer: boolean
      daemon_health?: boolean
      blackhole_export?: boolean
      flowspec_export?: boolean
      flowspec_match?: {
        source_prefix?: boolean
        source_ports?: boolean
        fragment?: boolean
        packet_length?: boolean
        tcp_flags?: boolean
      }
    }
    /** Present when the speaker reports blackhole export. */
    blackhole_exports?: {
      historical: boolean
      observed_at: string | null
      blackholes: number
      counts: DispositionCounts
      errors: number
      no_local_route: number
      unexported: UnexportedRule[]
    }
    /** Present when the speaker reports exact-key FlowSpec export. */
    flowspec_exports?: {
      historical: boolean
      observed_at: string | null
      rules: number
      counts: DispositionCounts
      errors: number
      no_local_route: number
      unexported: UnexportedRule[]
    }
  }
  /** Operations incident state; additive, absent from older controllers. */
  operations?: {
    status: "ok" | "degraded" | "unknown" | "not_evaluated"
    /** Why `status` is `unknown`: the read failed, no fresh clean evaluation yet, or only a detector has not checked in yet. */
    reason?: "read_failed" | "not_confirmed" | "detector_waiting"
    incidents: OperationsIncident[]
  }
  /** Stable degraded causes; empty unless status is degraded. */
  reasons?: HealthReason[]
  /** Local detector receipts; additive, absent from older controllers. */
  detector_watches?: DetectorWatch[]
  /** Configured router session summary from the same fresh peer read. */
  router_sessions?: RouterSessionsHealth
  /** Loaded playbooks that only observe and install no rules. */
  observing_playbooks?: string[]
  /** Loaded playbooks whose FlowSpec first step would fail the running TTL limits. */
  playbook_ttl_warnings?: string[]
  /** Current inventory and safelist warnings; null when coverage could not be read. */
  protection_warnings?: string[] | null
  /** Whether detectors add and extend rules; additive, absent from older controllers. */
  automation?: AutomationStatus
  // True only after successful observation of at least one peer, all established.
  bgp_session_up: boolean
}

export interface AutomationStatus {
  state: "active" | "paused" | "unknown"
  /** Changes with every pause and every resume; absent when unknown. */
  revision?: number
  paused_at?: string
  /** `paused_by` and `reason` are only sent to operators and administrators. */
  paused_by?: string
  reason?: string
}

export interface AutomationChangeResponse extends AutomationStatus {
  /** False when it was in this state already: nothing was written, also not the reason. */
  changed: boolean
  durable: boolean
  /** Only after a pause. `unknown`: a report from before it may still add a rule. */
  local_drain?: "finished" | "unknown"
}

/** What a pause held back. The API sends more. */
export interface AutomationReview extends AutomationStatus {
  paused_events_total: number
  expiring_soon: { mitigation_id: string; victim_ip: string; expires_at: string }[]
  /** Rules of open attacks that ended during the pause; the list has the last 100. */
  unprotected_attacks_total: number
  unprotected_attacks: { mitigation_id: string; victim_ip: string }[]
}

export type OperationsIncidentKind = "controller" | "detector"

export interface OperationsIncident {
  incident_id: string
  pop: string
  kind: OperationsIncidentKind
  causes: string[]
  detail?: string
  opened_at: string
  updated_at: string
  resolved_at: string | null
}

export interface SafelistEntry {
  prefix: string
  reason: string | null
  added_by: string
  added_at: string
  expires_at: string | null
}

export interface AddSafelistResponse {
  withdrawn_mitigation_ids: string[]
  /** Present when covered withdrawals did not all finish; the entry is still saved. */
  withdrawal_error?: string
}

async function fetchApi<T>(endpoint: string, options?: Omit<RequestInit, "headers">): Promise<T> {
  const headers: HeadersInit = {
    "Content-Type": "application/json",
  }

  const url = `${API_BASE}${endpoint}`
  const method = options?.method || "GET"
  const signal = options?.signal ?? AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS)
  
  // Only cache GET requests (client-swr-dedup pattern)
  if (method === "GET") {
    const cacheKey = url
    const fresh = options?.cache === "no-store"
    const cached = fresh ? undefined : requestCache.get(cacheKey)

    if (cached) {
      // SAFETY: the key is the request URL, and every endpoint is read with one response type.
      return cached as Promise<T>
    }
    
    const request = doFetch<T>(url, { ...options, headers, signal })
    request.then(() => recordApiResponse(true), () => recordApiResponse(false))

    if (fresh) return request

    const promise = request.finally(() => {
      if (requestCache.get(cacheKey) === promise) requestCache.delete(cacheKey)
    })

    requestCache.set(cacheKey, promise)
    
    return promise
  }

  return doFetch<T>(url, { ...options, headers, signal })
}

export function apiErrorStatus(error: Error): number | null {
  return error instanceof ApiError ? error.status : null
}

/** Only an unanswered request, a mutation-unknown code or a gateway failure leaves the outcome unknown. */
export function requestOutcomeUnknown(error: Error): boolean {
  if (error instanceof UnansweredRequestError) return true

  if (error instanceof ApiError) {
    if (error.code === "mutation_outcome_unknown" || error.code === "withdrawal_unknown" || error.code === "creation_unknown" || error.code === "upstream_unreachable") return true

    return error.status === 502 || error.status === 504
  }

  return false
}

const refusalStatus = {
  invalid_reason: 400, mitigation_not_active: 400, malformed_json: 400, untested_provider_confirmation_required: 400,
  authentication_required: 401, invalid_credentials: 401, invalid_token: 401, token_revoked: 401,
  token_expired: 401, ambiguous_authorization: 401, webhook_signature_invalid: 401, session_ended: 401,
  forbidden: 403, session_required: 403, ingest_token_forbidden: 403,
  token_pop_mismatch: 403, source_not_bound: 403, login_disabled: 403, login_disabled_mtls: 403,
  route_not_found: 404, not_found: 404, method_not_allowed: 405, request_body_timeout: 408,
  conflict: 409, conflict_active_mitigation: 409, conflict_automation_revision: 409, conflict_pending_withdrawal: 409,
  conflict_wrong_pop: 409, conflict_ownership_changed: 409, conflict_speaker_target: 409,
  conflict_withdrawal_state: 409, conflict_lifetime_state: 409, conflict_source_scope: 409,
  conflict_pair_overlap: 409, conflict_untracked_route: 409, conflict_dry_run_owner: 409,
  conflict_manual_marking: 409, retired_at_admission: 409, protection_loss_unconfirmed: 409,
  payload_too_large: 413, unsupported_media_type: 415,
  invalid_body: 422, config_invalid: 422, invalid_action: 422, ttl_required: 422,
  ttl_out_of_bounds: 422, attack_age_exceeded: 422, lifetime_cap_exceeded: 422, prefix_length_violation: 422,
  safelisted: 422, not_owned: 422, too_many_ports: 422, too_many_source_ports: 422,
  invalid_match: 422, fragment_match_not_allowed: 422, packet_length_match_not_allowed: 422,
  tcp_flags_match_not_allowed: 422, quota_exceeded: 422, new_mitigation_rate_exceeded: 422,
  src_prefix_not_allowed: 422, detector_prefix_not_allowed: 422, detector_prefix_source_not_allowed: 422,
  prefix_match_requires_ports: 422, prefix_blackhole_not_allowed: 422, no_allowed_ports: 422,
  destination_ports_required: 422, blackhole_disabled: 422, invalid_blackhole: 422,
  blackhole_source_not_allowed: 422, unsupported_flowspec_scope: 422, no_playbook_found: 422,
  rate_limited: 429, standby: 503, fence_lost: 503, shutting_down: 503,
} satisfies Record<string, number>

function knownRefusal(code: string): code is keyof typeof refusalStatus {
  return Object.hasOwn(refusalStatus, code)
}

function authFailure(status: number, code: JsonValue | undefined) {
  return status === 401 && isText(code) && knownRefusal(code) && refusalStatus[code] === 401
}

function checkSession(status: number, code: JsonValue | undefined) {
  if (authFailure(status, code) && typeof window !== "undefined") dispatchAuthExpired()
}

export function isAuthenticationFailure(error: Error): boolean {
  return error instanceof ApiError && authFailure(error.status, error.code)
}

/** Each code's documented HTTP status; a Rust test pins this file to the controller's registry. */
const apiErrorCodes: Readonly<Record<string, number>> = apiErrorCodeFile

/** The controller's confirmed withdrawal refusals; a Rust test pins this file to its list. */
const withdrawalNotSaved: Readonly<Record<string, number>> = withdrawalNotSavedFile
const diversionOnlyRefusals: Readonly<Record<string, number>> = diversionOnlyRefusalsFile

/** Match the registered status (500 for `internal_error`). Only `validation_failed` accepts any 4xx. */
function documentedStatus(code: string, status: number): boolean {
  if (!Object.hasOwn(apiErrorCodes, code)) return false

  if (code === "validation_failed") return status >= 400 && status < 500

  return apiErrorCodes[code] === status
}

/**
 * A documented 4xx answer that repeating the same read cannot change: a missing resource, role
 * or session, or invalid input. A 4xx without the controller's code may come from a proxy, and a
 * timeout or a rate limit passes, so those are not permanent.
 */
export function isPermanentFailure(error: Error): boolean {
  return error instanceof ApiError && error.code !== null && documentedStatus(error.code, error.status) &&
    error.status < 500 && error.status !== 408 && error.status !== 429
}

function refusalMatches(code: string, status: number) {
  return code === "validation_failed" ? status >= 400 && status < 500 : knownRefusal(code) && refusalStatus[code] === status
}

/** A failed extension may already have changed the mitigation. Only a refusal proves otherwise. */
export function apiErrorRefused(error: Error): boolean {
  return error instanceof ApiError && error.code !== null && refusalMatches(error.code, error.status)
}

function requireMutationField<T extends object, K extends keyof T>(
  response: T | null,
  field: K,
  present: (value: T[K]) => boolean = (value) => value !== undefined && value !== null,
): T {
  if (response === null || response === undefined) {
    throw new UnansweredRequestError(REQUEST_OUTCOME_UNKNOWN_MESSAGE)
  }

  if (!present(response[field])) {
    throw new UnansweredRequestError(REQUEST_OUTCOME_UNKNOWN_MESSAGE)
  }

  return response
}

/** One wording for single and bulk withdrawals whose outcome is unknown. */
export function withdrawalUnknownOutcomeMessage(count: number): string {
  return `No response arrived from the controller. The outcome is unknown for ${count} target${count === 1 ? "" : "s"} in this attempt.`
}

/** True only for the controller's coded not-found cause; status and wording decide nothing. */
export function isNotFound(error: Error): boolean {
  return error instanceof ApiError && error.code === "not_found"
}

async function doFetch<T>(url: string, options: RequestInit): Promise<T> {
  const method = options.method || "GET"
  const mutation = method !== "GET" && method !== "HEAD"
  const timeoutMessage = mutation ? REQUEST_TIMEOUT_MUTATION : REQUEST_TIMEOUT_READ
  let res: Response

  try {
    res = await fetch(url, {
      ...options,
      credentials: "include", // Send session cookies for hybrid auth
    })
  } catch (error) {
    if (options.signal?.aborted === true) throw new UnansweredRequestError(timeoutMessage)
    throw new UnansweredRequestError(error instanceof Error && error.message ? error.message : timeoutMessage)
  }

  if (!res.ok) {
    let error = ""

    try {
      error = await res.text()
    } catch {
      // Keep the status-derived error even when the error body cannot be read.
    }

    const failure = new ApiError(res.status, error)

    checkSession(res.status, failure.code)
    throw failure
  }

  recordAnswerTime(res.headers.get("date"))
  let text: string

  try {
    text = await res.text()
  } catch {
    if (mutation) throw new UnansweredRequestError(REQUEST_OUTCOME_UNKNOWN_MESSAGE)
    throw new Error("Could not read the controller response.")
  }

  try {
    // SAFETY: T is the controller's documented response type for this endpoint. The
    // dashboard trusts its own controller and does not re-validate responses.
    return (text.trim() ? JSON.parse(text) : null) as T
  } catch {
    if (mutation) throw new UnansweredRequestError(REQUEST_OUTCOME_UNKNOWN_MESSAGE)
    throw new Error("Could not parse the controller response.")
  }
}

export async function getHealth(): Promise<PublicHealthResponse> {
  return fetchApi<PublicHealthResponse>("/v1/health")
}

/** Never display an arbitrary ref or path supplied by a controller. */
function parseControllerBuild(value: JsonValue | undefined): ControllerBuildIdentity | undefined {
  if (!isRecord(value)) return undefined

  const { channel, commit, dirty } = value

  return {
    channel: channel === "main" || channel === "release" || channel === "dev" ? channel : "unknown",
    commit: isText(commit) && /^[0-9a-f]{12}$/.test(commit) ? commit : null,
    dirty: dirty === true || dirty === false ? dirty : null,
  }
}

const peerStates = new Set(["idle", "connect", "active", "opensent", "openconfirm", "established"])

const peerAdminStates: Record<PeerAdminState, true> = {
  enabled: true, unspecified: true, admin_disabled: true, operator_disabled: true, config_admin_down: true,
  max_prefix_latched: true, session_crash_latched: true, pfx_ct: true, unknown: true,
}

function isPeerAdminState(value: string): value is PeerAdminState {
  return Object.hasOwn(peerAdminStates, value)
}

function isSessionAge(value: JsonValue): value is number {
  return Number.isFinite(value) && Number(value) >= 0
}

function invalidPeerObservation(): never {
  throw new Error("Invalid peer observation")
}

export async function getPeerSessions(): Promise<PeerSessionsResponse> {
  const data = await fetchApi<JsonValue>("/v1/health/peers")

  if (!isRecord(data)) return invalidPeerObservation()

  const { status, observed_at, peers } = data

  if (!nonEmptyString(observed_at) || !Number.isFinite(Date.parse(observed_at))) return invalidPeerObservation()

  if (status === "unsupported" || status === "error") {
    if (peers !== undefined) return invalidPeerObservation()

    return { status, observed_at }
  }

  if (!Array.isArray(peers)) return invalidPeerObservation()

  if (status === "no_peers" && peers.length === 0) return { status, observed_at, peers: [] }

  if (status !== "observed" || peers.length === 0) return invalidPeerObservation()

  // A partial roster is not a successful observation. Keep only display fields.
  const identities = new Set<string>()
  const addresses = new Set<string>()
  const rows: PeerSessionEntry[] = []

  for (const row of peers) {
    if (!isRecord(row)) return invalidPeerObservation()
    const { peer, address, state, admin_state, session_age_seconds } = row

    if (!nonEmptyString(peer) || identities.has(peer) || !nonEmptyString(address) || addresses.has(address) ||
        !isText(state) || !peerStates.has(state) || !isText(admin_state) || !isPeerAdminState(admin_state) ||
        (session_age_seconds !== undefined && !isSessionAge(session_age_seconds))) return invalidPeerObservation()

    identities.add(peer)
    addresses.add(address)
    rows.push({ peer, address, state, admin_state, session_age_seconds })
  }

  return { status, observed_at, peers: rows }
}

/** Never shares an in-flight read, for the same reason as `getSpeakerRoutes`. */
export async function getHealthDetail(): Promise<HealthResponse> {
  const data = await fetchApi<Omit<HealthResponse, "bgp_session_up" | "build"> & { build?: JsonValue }>("/v1/health/detail", { cache: "no-store" })
  const sessions = Object.values(data.bgp_sessions ?? {})
  const router = data.router_sessions

  const bgpSessionUp = router
    ? router.status === "observed"
      && (router.configured ?? 0) - (router.disabled ?? 0) > 0
      && (router.established ?? 0) === (router.configured ?? 0) - (router.disabled ?? 0)
      && (router.down ?? []).length === 0
    : data.gobgp.status === "connected" && sessions.length > 0 && sessions.every((s) => s === "established")

  return {
    ...data,
    build: parseControllerBuild(data.build),
    bgp_session_up: bgpSessionUp,
  }
}

/** The controller answers these reads within 5 seconds, or says that it cannot. */
const automationRead = () => ({ cache: "no-store", signal: AbortSignal.timeout(10_000) }) as const

export const getAutomation = () => fetchApi<AutomationStatus>("/v1/automation", automationRead())
export const getAutomationReview = () => fetchApi<AutomationReview>("/v1/automation/review", automationRead())

/** An answer without the wanted state confirms nothing. */
function requireAutomation(answer: AutomationChangeResponse | null, state: "active" | "paused"): AutomationChangeResponse {
  const saved = requireMutationField(answer, "durable", (durable) => durable === true)

  return requireMutationField(saved, "state", (now) => now === state)
}

function automationBody(reason: string, expectedRevision?: number) {
  return JSON.stringify(expectedRevision === undefined ? { reason } : { reason, expected_revision: expectedRevision })
}

export async function pauseAutomation(reason: string, expectedRevision?: number): Promise<AutomationChangeResponse> {
  return requireAutomation(await fetchApi("/v1/automation/pause", { method: "POST", body: automationBody(reason, expectedRevision) }), "paused")
}

export async function resumeAutomation(reason: string, expectedRevision?: number): Promise<AutomationChangeResponse> {
  return requireAutomation(await fetchApi("/v1/automation/resume", { method: "POST", body: automationBody(reason, expectedRevision) }), "active")
}

export async function getStats(): Promise<Stats> {
  return fetchApi<Stats>("/v1/stats")
}

export interface LocalFlowSpecRule {
  nlri: {
    dst_prefix: string
    src_prefix?: string | null
    protocol: number | null
    dst_ports: number[]
    src_ports?: number[]
    fragment?: FragmentMatch | null
    packet_length?: PacketLengthRange | null
    tcp_flags?: TcpFlagsMatch | null
    scope?: VpnScopeIdentity | null
  }
  route_targets?: string[]
  actions: { action_type: "police" | "discard" | "mark"; rate_bps?: number; dscp?: number }[]
  /** Injection identity only; absent or empty does not establish controller ownership. */
  owner?: string
}

export interface SpeakerRoutesResponse {
  backend: string
  read_at: string
  observation_scope: "retained_local_flow_spec_intent" | "accepted_local_flow_spec_rib" | "adapter_local_flow_spec"
  routes: LocalFlowSpecRule[]
}

/**
 * Never shares an in-flight read: the evidence for rules stamps each read with its
 * start time, and a shared older request would carry a later stamp.
 */
export async function getSpeakerRoutes(): Promise<SpeakerRoutesResponse> {
  return fetchApi<SpeakerRoutesResponse>("/v1/speaker/routes", { cache: "no-store" })
}

export interface MitigationsResponse {
  mitigations: Mitigation[]
  count: number
  next_cursor: string | null
  has_more: boolean
}

export async function getMitigations(params?: {
  status?: string[]
  customer_id?: string
  q?: string
  victim_ip?: string
  pop?: string
  acknowledged?: boolean
  /** The newest first, or the next to expire first. */
  sort?: "created_at" | "expires_at"
  limit?: number
  cursor?: string
  start?: string
  end?: string
}): Promise<MitigationsResponse> {
  const searchParams = new URLSearchParams()

  if (params?.status && params.status.length > 0) {
    searchParams.set("status", params.status.join(","))
  }

  if (params?.customer_id) searchParams.set("customer_id", params.customer_id)

  if (params?.q) searchParams.set("q", params.q)

  if (params?.victim_ip) searchParams.set("victim_ip", params.victim_ip)

  if (params?.pop) searchParams.set("pop", params.pop)

  if (params?.acknowledged !== undefined) searchParams.set("acknowledged", params.acknowledged.toString())

  if (params?.sort) searchParams.set("sort", params.sort)

  if (params?.limit) searchParams.set("limit", params.limit.toString())

  if (params?.cursor) searchParams.set("cursor", params.cursor)

  if (params?.start) searchParams.set("start", params.start)

  if (params?.end) searchParams.set("end", params.end)

  const query = searchParams.toString()

  return fetchApi<MitigationsResponse>(`/v1/mitigations${query ? `?${query}` : ""}`)
}

/** Walk the complete matching listing; a failed page never produces a partial export. */
export async function getAllMitigations(params: Omit<NonNullable<Parameters<typeof getMitigations>[0]>, "limit" | "cursor">): Promise<Mitigation[]> {
  const rows: Mitigation[] = []
  const cursors = new Set<string>()
  let cursor: string | undefined

  do {
    const page = await getMitigations({ ...params, limit: 1000, cursor })
    rows.push(...page.mitigations)

    if (!page.has_more) break

    if (!page.next_cursor || cursors.has(page.next_cursor)) throw new Error("Incomplete mitigation export: invalid continuation")
    cursors.add(page.next_cursor)
    cursor = page.next_cursor
  } while (cursor)

  return rows
}

export async function getMitigation(id: string, cache?: RequestCache): Promise<Mitigation> {
  return fetchApi<Mitigation>(`/v1/mitigations/${encodeURIComponent(id)}`, { cache })
}

type RawWithdrawalResponse =
  | { kind: "response"; status: number; body: JsonValue | undefined }
  | { kind: "unreachable" }

function nonEmptyString(value: JsonValue | undefined): value is string {
  return isText(value) && value.trim().length > 0
}

function isNonNegativeInteger(value: JsonValue | undefined): value is number {
  return isWholeNumber(value) && value >= 0
}

function parsePendingFields(
  body: { [key: string]: JsonValue },
  statusField: "status" | "mitigation_status",
): { status: "active" | "escalated"; pending: WithdrawalPending } | null {
  const status = body[statusField]
  const { operation_id, requested_at, actor, reason } = body

  if (
    !liveMitigationStatus(status) ||
    !nonEmptyString(operation_id) ||
    !nonEmptyString(requested_at) ||
    !Number.isFinite(Date.parse(requested_at)) ||
    !nonEmptyString(actor) ||
    !nonEmptyString(reason)
  ) {
    return null
  }

  return {
    status,
    pending: { operation_id, requested_at, actor, reason },
  }
}

/**
 * Mitigations also require the narrower refusal set, with internal_error only at 500.
 * A bulk item has no HTTP status of its own, so its code's status applies.
 */
function withdrawalRefused(code: string, status?: number): boolean {
  if (!Object.hasOwn(withdrawalNotSaved, code)) return false

  return documentedStatus(code, status ?? withdrawalNotSaved[code])
}

function diversionWithdrawalRefused(code: string, status: number): boolean {
  return withdrawalRefused(code, status)
    || (Object.hasOwn(diversionOnlyRefusals, code) && diversionOnlyRefusals[code] === status)
}

function parseWithdrawalErrorBody(
  body: JsonValue | undefined, status: number,
): { outcome: "not_saved" | "unknown"; error: string; code: string } | null {
  if (!isRecord(body)) return null
  const withdrawal = body.withdrawal
  const { error, code } = body

  if (withdrawal !== "not_saved" && withdrawal !== "unknown") return null

  if (!nonEmptyString(error) || !nonEmptyString(code)) return null

  if (withdrawal === "not_saved" && !withdrawalRefused(code, status)) return null

  return { outcome: withdrawal, error, code }
}

/** Read a withdrawal response without collapsing status and body into a bare error. */
async function fetchWithdrawalResponse(endpoint: string, init: Omit<RequestInit, "headers">): Promise<RawWithdrawalResponse> {
  const headers: HeadersInit = {
    "Content-Type": "application/json",
  }

  let res: Response

  try {
    res = await fetch(`${API_BASE}${endpoint}`, {
      ...init,
      headers,
      credentials: "include",
    })
  } catch {
    return { kind: "unreachable" }
  }

  let text: string

  try {
    text = await res.text()
  } catch {
    return { kind: "response", status: res.status, body: undefined }
  }

  if (!text.trim()) return { kind: "response", status: res.status, body: undefined }

  try {
    // SAFETY: JSON.parse returns a JSON value; readers check each field.
    const body = JSON.parse(text) as JsonValue

    if (isRecord(body)) checkSession(res.status, body.code)

    return { kind: "response", status: res.status, body }
  } catch {
    return { kind: "response", status: res.status, body: undefined }
  }
}

export type WithdrawalResult =
  | { outcome: "withdrawn"; mitigation: { mitigation_id: string; status: "withdrawn" | "expired" } }
  | { outcome: "pending"; mitigation_id: string; status: "active" | "escalated"; pending: WithdrawalPending }
  | { outcome: "not_saved"; error: string; code: string }
  | { outcome: "unknown"; error: string; code?: string }

/** The controller records the authenticated principal as the actor; the body names no operator. */
export async function withdrawMitigation(id: string, reason: string): Promise<WithdrawalResult> {
  const response = await fetchWithdrawalResponse(`/v1/mitigations/${encodeURIComponent(id)}/withdraw`, {
    method: "POST",
    body: JSON.stringify({ reason }),
    signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
  })

  if (response.kind === "unreachable") {
    return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(1) }
  }

  if (response.status === 200) {
    const body = response.body

    if (
      isRecord(body) &&
      body.mitigation_id === id &&
      (body.status === "withdrawn" || body.status === "expired")
    ) {
      return { outcome: "withdrawn", mitigation: { mitigation_id: id, status: body.status } }
    }

    return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(1) }
  }

  if (response.status === 202) {
    const body = response.body

    if (isRecord(body) && body.mitigation_id === id && body.withdrawal === "pending") {
      const parsed = parsePendingFields(body, "status")

      if (parsed) {
        return { outcome: "pending", mitigation_id: id, status: parsed.status, pending: parsed.pending }
      }
    }

    return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(1) }
  }

  const failure = response.status >= 400 ? parseWithdrawalErrorBody(response.body, response.status) : null

  if (failure) return failure

  return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(1) }
}

export interface CreateBlackholeRequest {
  victim_ip: string
  /** Must exactly equal `victim_ip`; the controller returns 400 otherwise. */
  confirm_victim_ip: string
  reason: string
  ttl_seconds: number
  action: "blackhole"
  /** Names of transit providers; without them the blackhole is local (ADR 029). */
  upstreams?: string[]
  /** Exactly those of them without a test for the address family. */
  confirm_untested_providers?: string[]
}

/** Admin-only manual blackhole (ADR 027). Operator sessions and operator tokens get 403. */
export async function createBlackhole(request: Omit<CreateBlackholeRequest, "action">): Promise<Mitigation> {
  const response = await fetchApi<Mitigation>("/v1/mitigations", {
    method: "POST",
    body: JSON.stringify({ ...request, action: "blackhole" } satisfies CreateBlackholeRequest),
  })

  return requireMutationField(response, "mitigation_id")
}

export interface ChangeUpstreamsRequest {
  /** Names to add. A provider cannot be taken away. */
  upstreams: string[]
  /** From now. Required for the first provider, and else only for a later end. */
  ttl_seconds?: number
  /** `updated_at` of the record that the operator decided on; another one is refused with 409. */
  expected_updated_at: string
  reason: string
  confirm_untested_providers?: string[]
}

/** Admin-only: adds transit providers to a live blackhole or gives it a new end (ADR 029). */
export async function changeUpstreams(id: string, request: ChangeUpstreamsRequest): Promise<Mitigation> {
  const response = await fetchApi<Mitigation>(`/v1/mitigations/${encodeURIComponent(id)}/upstreams`, {
    method: "POST",
    body: JSON.stringify(request),
  })

  return requireMutationField(response, "mitigation_id")
}

export interface CreateFlowSpecRequest {
  /** IP or aligned destination CIDR; subnet admission requires configured prefix bounds and ownership. */
  victim_ip: string
  /** Same-family source CIDR; requires guardrails.allow_src_prefix_match. */
  src_prefix?: string
  /** udp, tcp, icmp, icmpv6 or any. Source ports, fragment and packet length need udp. */
  protocol: string
  action: "discard" | "police" | "mark"
  rate_bps?: number
  dscp?: number
  ttl_seconds: number
  reason: string
  dst_ports?: number[]
  src_ports?: number[]
  fragment?: FragmentMatch
  packet_length?: PacketLengthRange
}

export interface FlowSpecAdmissionPreview {
  outcome: "admissible" | "refused" | "unavailable"
  checked_at: string
  mode: "dry-run" | "enforced"
  speaker_state: "unobserved"
  candidate: {
    victim_ip: string
    destination?: "any"
    vpn_scope?: VpnScopeSnapshot
    customer_id: string | null
    service_id: string | null
    pop: string
    scope: {
      dst_prefix: string
      src_prefix?: string | null
      protocol: number | null
      dst_ports: number[]
      src_ports?: number[]
      fragment?: FragmentMatch | null
      packet_length?: PacketLengthRange | null
      scope?: VpnScopeIdentity | null
    }
    action: { action_type: "discard" | "police" | "mark"; rate_bps?: number | null; dscp?: number | null }
    ttl_seconds: number
    expires_at_cap: string | null
  } | null
  failed_check: "input" | "target" | "ownership" | "safelist" | "guardrails" | "creation_rate" | "capability" | "lifetime" | "timeout" | null
  reason: string | null
  /** Stable refusal or unavailable cause; absent when admissible. */
  code?: string
  warning?: string | null
}

export function isRecord(value: JsonValue | undefined): value is { [key: string]: JsonValue } {
  return value instanceof Object && !Array.isArray(value)
}

/** JSON.parse supplies only JSON values; boxed primitive identity distinguishes text. */
export function isText(value: JsonValue | undefined): value is string {
  return Object(value) instanceof String
}

function isWholeNumber(value: JsonValue | undefined): value is number {
  return Number.isSafeInteger(value)
}

function isBoolean(value: JsonValue | undefined): value is boolean {
  return value === true || value === false
}

function isPortList(value: JsonValue | undefined): value is number[] {
  return Array.isArray(value) && value.every((port: JsonValue) => isWholeNumber(port) && port >= 0 && port <= 65535)
}

function isNonemptyTextList(value: JsonValue | undefined): value is string[] {
  return Array.isArray(value) && value.length > 0 && value.every((entry) => isText(entry) && entry.length > 0)
}

function vpnIdentity(value: JsonValue | undefined): VpnScopeIdentity | undefined {
  if (!isRecord(value) || Object.keys(value).some((key) => key !== "family" && key !== "rd") ||
    (value.family !== "ipv4" && value.family !== "ipv6") || !isText(value.rd) || !value.rd) return undefined

  return { family: value.family, rd: value.rd }
}

function vpnSnapshot(value: JsonValue | undefined): VpnScopeSnapshot | undefined {
  if (!isRecord(value) || !isText(value.name) || !value.name || value.name === "global" ||
    Object.keys(value).some((key) => !["name", "identity", "route_targets"].includes(key)) ||
    !isNonemptyTextList(value.route_targets)) return undefined
  const identity = vpnIdentity(value.identity)

  return identity ? { name: value.name, identity, route_targets: value.route_targets } : undefined
}

function admissionCandidate(value: JsonValue | undefined): FlowSpecAdmissionPreview["candidate"] | undefined {
  if (value === null) return null
  const snapshot = isRecord(value) ? vpnSnapshot(value.vpn_scope) : undefined
  const sourceOnly = isRecord(value) && value.destination === "any" && snapshot !== undefined

  if (!isRecord(value) || !isText(value.victim_ip) || (!value.victim_ip && !sourceOnly) ||
    !(value.customer_id === null || isText(value.customer_id)) ||
    !(value.service_id === null || isText(value.service_id)) ||
    !isText(value.pop) || !value.pop ||
    !isWholeNumber(value.ttl_seconds) || value.ttl_seconds < 0 ||
    !(value.expires_at_cap === null || (isText(value.expires_at_cap) && Number.isFinite(Date.parse(value.expires_at_cap)))) ||
    !isRecord(value.scope) || !isRecord(value.action)) return undefined

  const scope = value.scope
  const action = value.action
  const scopeKeys = new Set(["dst_prefix", "src_prefix", "protocol", "dst_ports", "src_ports", "fragment", "packet_length", "scope"])

  // A future match component must not be silently dropped from an operator preview.
  if (Object.keys(scope).some((key) => !scopeKeys.has(key)) ||
    Object.keys(action).some((key) => key !== "action_type" && key !== "rate_bps" && key !== "dscp") ||
    !isText(scope.dst_prefix) || (!scope.dst_prefix && !sourceOnly) ||
    !(scope.src_prefix === undefined || scope.src_prefix === null || isText(scope.src_prefix)) ||
    !(scope.protocol === null || (isWholeNumber(scope.protocol) && scope.protocol >= 0 && scope.protocol <= 255)) ||
    !isPortList(scope.dst_ports) || !(scope.src_ports === undefined || isPortList(scope.src_ports)) ||
    !(scope.fragment === undefined || scope.fragment === null || scope.fragment === "non_first") ||
    (action.action_type !== "discard" && action.action_type !== "police" && action.action_type !== "mark") ||
    !(action.rate_bps === undefined || action.rate_bps === null || (isWholeNumber(action.rate_bps) && action.rate_bps > 0))) return undefined

  const destination = parseDestination(scope.dst_prefix)
  const source = isText(scope.src_prefix) ? parseDestination(scope.src_prefix) : null
  const identity = vpnIdentity(scope.scope)

  if (action.action_type === "mark" ? !identity || sourceOnly || !isWholeNumber(action.dscp) || action.dscp < 0 || action.dscp > 63 || action.rate_bps != null : action.dscp != null) return undefined

  if ((value.destination !== undefined && !sourceOnly) ||
    (value.vpn_scope !== undefined && !snapshot) || (scope.scope !== undefined && scope.scope !== null && !identity) ||
    (snapshot && (!identity || identity.family !== snapshot.identity.family || identity.rd !== snapshot.identity.rd)) ||
    (identity && !snapshot)) return undefined
  const ipv6 = identity ? identity.family === "ipv6" : destination?.ipv6

  if (sourceOnly ? scope.dst_prefix !== "" || !source?.isCidr || !source.networkAligned
    : !destination?.isCidr || !destination.networkAligned) return undefined

  if ((destination && identity && destination.ipv6 !== ipv6) ||
    (isText(scope.src_prefix) && (!source?.isCidr || !source.networkAligned || source.ipv6 !== ipv6))) return undefined

  let packetLength: PacketLengthRange | null | undefined

  if (scope.packet_length === undefined || scope.packet_length === null) packetLength = scope.packet_length
  else {
    const length = scope.packet_length

    if (!isRecord(length) || Object.keys(length).some((key) => key !== "min" && key !== "max") || !isWholeNumber(length.min) || !isWholeNumber(length.max) || length.min < 0 || length.max < length.min || length.min > 65535 || length.max > 65535) return undefined
    packetLength = { min: length.min, max: length.max }
  }

  if ((action.action_type === "police" && !(isWholeNumber(action.rate_bps) && action.rate_bps > 0)) ||
    (action.action_type === "discard" && action.rate_bps !== undefined && action.rate_bps !== null)) return undefined

  const candidate: NonNullable<FlowSpecAdmissionPreview["candidate"]> = {
    victim_ip: value.victim_ip, customer_id: value.customer_id, service_id: value.service_id, pop: value.pop,
    ttl_seconds: value.ttl_seconds, expires_at_cap: value.expires_at_cap,
    scope: {
      dst_prefix: scope.dst_prefix, src_prefix: scope.src_prefix, protocol: scope.protocol,
      dst_ports: scope.dst_ports, src_ports: scope.src_ports, fragment: scope.fragment, packet_length: packetLength,
    },
    action: { action_type: action.action_type, rate_bps: action.rate_bps },
  }

  if (isWholeNumber(action.dscp)) candidate.action.dscp = action.dscp

  if (snapshot) candidate.vpn_scope = snapshot

  if (sourceOnly) candidate.destination = "any"

  if (identity) candidate.scope.scope = identity

  return candidate
}

/** A malformed, contradictory or newer unsupported result is never shown as passing. */
export function parseFlowSpecAdmissionPreview(value: JsonValue, status: number): FlowSpecAdmissionPreview | null {
  if (!isRecord(value) || !isText(value.checked_at) || !Number.isFinite(Date.parse(value.checked_at)) ||
    (value.mode !== "dry-run" && value.mode !== "enforced") || value.speaker_state !== "unobserved" ||
    (value.reason !== null && !isText(value.reason)) ||
    (value.warning !== undefined && value.warning !== null && !isText(value.warning))) return null

  const outcome = value.outcome

  if (!((outcome === "admissible" && status === 200) ||
    (outcome === "refused" && status >= 400 && status < 500) || (outcome === "unavailable" && status === 503))) return null

  if (outcome === "admissible" && value.code !== undefined) return null

  if (outcome === "unavailable" && value.code !== "lookup_unavailable") return null

  // Any coded client refusal carries the preview's check and reason; a malformed request or
  // broken config has no preview to show.
  if (outcome === "refused" && (!isText(value.code) || !documentedStatus(value.code, status)
    || value.code === "invalid_body" || value.code === "malformed_json" || value.code === "config_invalid")) return null

  const failedCheck = value.failed_check

  if (!(failedCheck === null || failedCheck === "input" || failedCheck === "target" || failedCheck === "ownership" ||
    failedCheck === "safelist" || failedCheck === "guardrails" || failedCheck === "creation_rate" || failedCheck === "capability" || failedCheck === "lifetime" || failedCheck === "timeout")) return null

  if (failedCheck === "timeout" && outcome !== "unavailable") return null

  const candidate = admissionCandidate(value.candidate)

  if (candidate === undefined || (outcome === "admissible" && (candidate === null || failedCheck !== null || value.reason !== null)) ||
    (outcome !== "admissible" && (failedCheck === null || !value.reason))) return null

  const parsed: FlowSpecAdmissionPreview = {
    outcome, checked_at: value.checked_at, mode: value.mode, speaker_state: "unobserved", candidate, failed_check: failedCheck, reason: value.reason,
  }

  if (isText(value.code)) parsed.code = value.code

  if (isText(value.warning)) parsed.warning = value.warning

  return parsed
}

/** Read-only snapshot. Creation always repeats admission; a preview reserves nothing. */
type FlowSpecAdmissionRequest = CreateFlowSpecRequest | { scope: string; rule: CreateFlowSpecRequest } | SourceOnlyVpnRequest

async function previewAdmission(path: string, request: FlowSpecAdmissionRequest): Promise<FlowSpecAdmissionPreview> {
  const signal = AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS)
  let response: Response

  try {
    response = await fetch(`${API_BASE}${path}`, {
      method: "POST", credentials: "include", headers: { "Content-Type": "application/json" }, body: JSON.stringify(request), signal,
    })
  } catch (error) {
    if (signal.aborted) throw new Error(REQUEST_TIMEOUT_READ, { cause: error })
    throw error
  }

  const body = await response.text()
  let result: FlowSpecAdmissionPreview | null = null

  try {
    // SAFETY: JSON.parse returns a JSON value; the parser checks each field.
    const value = JSON.parse(body) as JsonValue
    result = parseFlowSpecAdmissionPreview(value, response.status)
  } catch {
    // A proxy, authentication boundary or old controller may return plain text.
  }

  if (result) return result

  if (!response.ok) {
    const failure = new ApiError(response.status, body)

    checkSession(response.status, failure.code)

    if (failure.code === "route_not_found") {
      throw new Error(path.startsWith("/v1/vpn/")
        ? "This controller does not provide VPN admission. Upgrade the controller; no global request was sent."
        : "This controller does not provide admission checks. Upgrade the controller or create the rule with its usual guardrails.")
    }

    if (failure.code !== null) throw new Error(apiErrorMessage(failure))
  }

  throw new Error(`Admission check unavailable (HTTP ${response.status}). Retry the check; no preview result is available.`)
}

export function previewFlowSpecAdmission(request: CreateFlowSpecRequest): Promise<FlowSpecAdmissionPreview> {
  return previewAdmission("/v1/mitigations/preview", request)
}

export interface SourceOnlyVpnRequest {
  scope: string
  src_prefix: string
  protocol: string
  action: "discard" | "police"
  rate_bps?: number
  ttl_seconds: number
  reason: string
  confirm_destination_any?: boolean
}

export function previewVpnFlowSpec(scope: string, rule: CreateFlowSpecRequest): Promise<FlowSpecAdmissionPreview> {
  return previewAdmission("/v1/vpn/mitigations/preview", { scope, rule })
}

export function previewSourceOnlyVpn(request: SourceOnlyVpnRequest): Promise<FlowSpecAdmissionPreview> {
  return previewAdmission("/v1/vpn/source-rules/preview", request)
}

function requireVpnAcknowledgement(preview: FlowSpecAdmissionPreview, scope: string, sourceOnly: boolean) {
  if (preview.outcome !== "admissible") throw new Error(preview.reason ?? "VPN admission was not accepted.")

  if (preview.candidate?.vpn_scope?.name !== scope || (sourceOnly && preview.candidate.destination !== "any")) {
    throw new Error("The controller did not acknowledge the requested VPN scope. Upgrade or refresh the controller before creating this rule.")
  }
}

export async function createVpnFlowSpec(scope: string, rule: CreateFlowSpecRequest, checked?: FlowSpecAdmissionPreview): Promise<Mitigation> {
  const preview = checked ?? await previewVpnFlowSpec(scope, rule)
  requireVpnAcknowledgement(preview, scope, false)

  if (rule.action === "mark" && (preview.candidate?.action.action_type !== "mark" || preview.candidate.action.dscp !== rule.dscp)) throw new Error("The controller did not acknowledge the requested DSCP marking action.")

  const response = await fetchApi<Mitigation>("/v1/vpn/mitigations", { method: "POST", body: JSON.stringify({ scope, rule }) })

  return requireMutationField(response, "mitigation_id")
}

export async function createSourceOnlyVpn(request: SourceOnlyVpnRequest, checked?: FlowSpecAdmissionPreview): Promise<Mitigation> {
  if (request.confirm_destination_any !== true) throw new Error("Confirm that this rule affects every destination in the VPN.")
  requireVpnAcknowledgement(checked ?? await previewSourceOnlyVpn(request), request.scope, true)

  const response = await fetchApi<Mitigation>("/v1/vpn/source-rules", { method: "POST", body: JSON.stringify(request) })

  return requireMutationField(response, "mitigation_id")
}

/** Manual FlowSpec rule; the controller applies the same guardrails as playbooks. */
export async function createMitigation(request: CreateFlowSpecRequest): Promise<Mitigation> {
  // Older controllers ignore unknown request fields. Never send a source
  // constraint unless a fresh capability read confirms it will be preserved.
  if (request.src_prefix !== undefined) {
    let health: HealthResponse

    try {
      health = await getHealthDetail()
    } catch (error) {
      const reason = error instanceof Error ? apiErrorMessage(error) : "capability check failed"
      throw new Error(`Could not check source prefix support: ${reason}`, { cause: error })
    }

    if (health.speaker?.capabilities.flowspec_match?.source_prefix !== true) {
      throw new Error("This controller does not support source prefix matching. Upgrade the controller before creating this rule.")
    }
  }

  const response = await fetchApi<Mitigation>("/v1/mitigations", {
    method: "POST",
    body: JSON.stringify(request),
  })

  return requireMutationField(response, "mitigation_id")
}

export interface ExtendMitigationResponse {
  extended: boolean
  previous_expires_at: string
  mitigation: Mitigation
}

/** Update saved lifetime only; router enforcement remains independently observed. */
export async function extendMitigation(id: string, ttl_seconds: number, reason: string): Promise<ExtendMitigationResponse> {
  const response = await fetchApi<ExtendMitigationResponse>(`/v1/mitigations/${encodeURIComponent(id)}/extend`, {
    method: "POST",
    body: JSON.stringify({ ttl_seconds, reason }),
  })

  return requireMutationField(response, "extended")
}

export type BulkWithdrawResult =
  | { mitigation_id: string; status: "withdrawn" }
  | {
      mitigation_id: string
      status: "pending"
      mitigation_status: "active" | "escalated"
      pending: WithdrawalPending
    }
  | { mitigation_id: string; status: "not_saved"; error: string; code: string }
  | { mitigation_id: string; status: "unknown"; error?: string; code?: string }

export interface BulkWithdrawResponse {
  withdrawn: number
  pending: number
  failed: number
  unknown: number
  results: BulkWithdrawResult[]
}

export type BulkWithdrawEvent =
  | { outcome: "response"; response: BulkWithdrawResponse }
  | { outcome: "not_saved"; error: string; code: string }
  | { outcome: "unknown"; error: string; code?: string }

function parseBulkResult(id: string, entry: { [key: string]: JsonValue }): BulkWithdrawResult | null {
  switch (entry.status) {
    case "withdrawn":
      return { mitigation_id: id, status: "withdrawn" }
    case "pending": {
      const parsed = parsePendingFields(entry, "mitigation_status")

      if (!parsed) return null

      return { mitigation_id: id, status: "pending", mitigation_status: parsed.status, pending: parsed.pending }
    }

    case "not_saved": {
      const error = entry.error
      const code = entry.code

      if (!nonEmptyString(error) || !nonEmptyString(code) || !withdrawalRefused(code)) return null

      return { mitigation_id: id, status: "not_saved", error, code }
    }

    case "unknown": {
      const error = entry.error
      const code = entry.code

      return { mitigation_id: id, status: "unknown", error: isText(error) ? error : undefined, code: isText(code) ? code : undefined }
    }

    default:
      return null
  }
}

function parseBulkWithdrawResponse(body: JsonValue | undefined, requestedIds: string[]): BulkWithdrawResponse | null {
  if (!isRecord(body)) return null
  const rawResults = body.results

  if (
    !isNonNegativeInteger(body.withdrawn) ||
    !isNonNegativeInteger(body.pending) ||
    !isNonNegativeInteger(body.failed) ||
    !isNonNegativeInteger(body.unknown) ||
    !Array.isArray(rawResults)
  ) {
    return null
  }

  const requested = new Set(requestedIds)
  const byId = new Map<string, { [key: string]: JsonValue }>()

  for (const entry of rawResults) {
    if (!isRecord(entry)) return null
    const id = entry.mitigation_id

    if (!nonEmptyString(id) || !requested.has(id)) return null

    if (byId.has(id)) return null
    byId.set(id, entry)
  }

  const results: BulkWithdrawResult[] = []
  let withdrawn = 0
  let pending = 0
  let failed = 0
  let unknown = 0

  for (const id of requestedIds) {
    const entry = byId.get(id)
    const result = entry ? parseBulkResult(id, entry) : { mitigation_id: id, status: "unknown" as const }

    if (!result) {
      results.push({ mitigation_id: id, status: "unknown" })
      unknown++
      continue
    }

    results.push(result)

    if (result.status === "withdrawn") withdrawn++
    else if (result.status === "pending") pending++
    else if (result.status === "not_saved") failed++
    else unknown++
  }

  return { withdrawn, pending, failed, unknown, results }
}

export async function bulkWithdrawMitigations(ids: string[], reason: string): Promise<BulkWithdrawEvent> {
  const response = await fetchWithdrawalResponse("/v1/mitigations/withdraw", {
    method: "POST",
    body: JSON.stringify({ mitigation_ids: ids, reason }),
    signal: AbortSignal.timeout(bulkWithdrawalTimeoutMs(ids.length)),
  })

  if (response.kind === "unreachable") {
    return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(ids.length) }
  }

  if (response.status === 200) {
    const parsed = parseBulkWithdrawResponse(response.body, ids)

    if (parsed) return { outcome: "response", response: parsed }

    return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(ids.length) }
  }

  const failure = response.status >= 400 ? parseWithdrawalErrorBody(response.body, response.status) : null

  if (failure) return failure

  return { outcome: "unknown", error: withdrawalUnknownOutcomeMessage(ids.length) }
}

export interface EventsResponse {
  events: Event[]
  count: number
  next_cursor: string | null
  has_more: boolean
}

export interface EventQuery {
  q?: string
  source?: string
  vector?: string
  /** Comma-separated outcomes. */
  outcome?: string
  /** Only open attacks, by comma-separated coverage. */
  attack?: string
  /** Only bans whose outcome_mitigation_ids contains this rule. */
  mitigation_id?: string
  limit?: number
  cursor?: string
  start?: string
  end?: string
}

export async function getEvents(params?: EventQuery): Promise<EventsResponse> {
  const searchParams = new URLSearchParams()

  if (params?.limit) searchParams.set("limit", params.limit.toString())

  if (params?.cursor) searchParams.set("cursor", params.cursor)

  if (params?.start) searchParams.set("start", params.start)

  if (params?.end) searchParams.set("end", params.end)

  for (const name of ["q", "source", "vector", "outcome", "attack", "mitigation_id"] as const) {
    if (params?.[name] !== undefined) searchParams.set(name, params[name])
  }

  const query = searchParams.toString()

  return fetchApi<EventsResponse>(`/v1/events${query ? `?${query}` : ""}`)
}

/** One report, which also has when each rule of its attack stops by itself. */
export function getEvent(id: string): Promise<DetailedEvent> {
  return fetchApi<DetailedEvent>(`/v1/events/${encodeURIComponent(id)}`)
}

interface ExportPage<T> {
  rows: T[]
  next_cursor: string | null
  has_more: boolean
}

/**
 * Every page of a list that is ordered by time and ID, the newest first. A live traversal,
 * retained in memory; rejects any incomplete or nonadvancing listing.
 */
async function getAllRows<T>(read: (cursor?: string) => Promise<ExportPage<T>>, name: string, keyOf: (row: T) => { time: string; id: string }): Promise<T[]> {
  const rows: T[] = []
  const ids = new Set<string>()
  const cursors = new Set<string>()
  let cursor: string | undefined
  let previous: { millis: number; fraction: string; id: string } | undefined

  do {
    const page = await read(cursor)

    for (const row of page.rows) {
      const { time, id } = keyOf(row)
      // PostgreSQL timestamps retain microseconds that Date.parse alone would discard.
      const position = { millis: Date.parse(time), fraction: (time.match(/\.(\d+)/)?.[1] ?? "").padEnd(9, "0"), id }

      const advancing = !previous || position.millis < previous.millis ||
        (position.millis === previous.millis && (position.fraction < previous.fraction ||
          (position.fraction === previous.fraction && position.id < previous.id)))

      if (!Number.isFinite(position.millis) || !advancing || ids.has(id)) {
        throw new Error(`Incomplete ${name} export: duplicate or nonadvancing row`)
      }

      ids.add(id)
      rows.push(row)
      previous = position
    }

    if (!page.has_more) break

    if (!page.rows.length || !page.next_cursor || cursors.has(page.next_cursor)) {
      throw new Error(`Incomplete ${name} export: invalid continuation`)
    }

    cursors.add(page.next_cursor)
    cursor = page.next_cursor
  } while (cursor)

  return rows
}

export function getAllEvents(params: Omit<EventQuery, "limit" | "cursor">): Promise<Event[]> {
  return getAllRows(
    async (cursor) => {
      const { events, ...page } = await getEvents({ ...params, limit: 1000, cursor })

      return { ...page, rows: events }
    },
    "event", (event) => ({ time: event.ingested_at, id: event.event_id }),
  )
}

export function getAllAuditEntries(params: Omit<AuditQuery, "limit" | "cursor" | "include_actions">): Promise<AuditEntry[]> {
  return getAllRows(
    async (cursor) => {
      const { entries, ...page } = await getAuditLog({ ...params, limit: 1000, cursor })

      return { ...page, rows: entries }
    },
    "change", (entry) => ({ time: entry.timestamp, id: entry.audit_id }),
  )
}

/** What a playbook that only observes would have done with a report. None of these rules exists. */
export interface ObservedRule {
  observation_id: string
  sequence: number
  event_id: string
  victim_ip: string
  observed_at: string
  playbook: string
  /** Changes when the playbook is edited, not when it is renamed or switched. */
  playbook_hash: string
  scope_hash: string
  result: "would_apply" | "refused" | "awaiting_corroboration" | "not_evaluated"
  code: string | null
  reason: string | null
  /** Null, like the action, when policy refused before it made a rule. */
  match_criteria: { scope?: VpnScopeSnapshot | null; dst_prefix: string; src_prefix?: string | null; protocol: number | null; dst_ports: number[]; src_ports?: number[]; fragment?: FragmentMatch | null; packet_length?: PacketLengthRange | null; tcp_flags?: TcpFlagsMatch | null } | null
  action_type: Mitigation["action_type"] | null
  rate_bps: number | null
  /** For one that would apply. An extended rule keeps its own action and rate, which are the effective ones. */
  effect: "create" | "extend" | "covered" | null
  effective_action_type: Mitigation["action_type"] | null
  effective_rate_bps: number | null
}

interface ObservedRulesQuery {
  event_id?: string
  playbook?: string
  start?: string
  limit?: number
}

const observedQuery = (query: ObservedRulesQuery) =>
  new URLSearchParams(Object.entries(query).flatMap(([name, value]) => (value === undefined ? [] : [[name, String(value)]])))

interface ObservedRulesResponse {
  observations: ObservedRule[]
  has_more: boolean
}

export async function getObservedRules(query: ObservedRulesQuery): Promise<ObservedRulesResponse> {
  return fetchApi<ObservedRulesResponse>(`/v1/playbooks/observations/rules?${observedQuery(query)}`)
}

/** What was recorded for one policy. An edit of the playbook starts another version. */
export interface ObservedVersion {
  playbook: string
  playbook_hash: string
  /** A playbook observes with exactly this policy now, under any name. */
  observing: boolean
  first_observed_at: string
  last_observed_at: string
  /** Distinct reports. */
  events: number
  /** Records by result; one report has one for each rule. */
  results: Record<ObservedRule["result"], number>
  /** Records that were refused or not evaluated, by code. */
  refusals: Record<string, number>
  /** Reports that it would have answered, by what really came of them. */
  real_outcomes: Record<string, number>
  added_rules: number
  added_rule_seconds: number
}

export interface ObservedTotals {
  start: string
  end: string
  /** The oldest record that is still kept, whatever the filters. */
  oldest_kept: string | null
  playbooks: ObservedVersion[]
  has_more: boolean
  /** Playbooks that observe now and have no record for their policy in this time. */
  observing_without_records: string[]
  not_checked: string[]
}

export async function getObservedTotals(query: Pick<ObservedRulesQuery, "playbook" | "start">): Promise<ObservedTotals> {
  return fetchApi<ObservedTotals>(`/v1/playbooks/observations?${observedQuery(query)}`)
}

export interface AuditEntry {
  audit_id: string
  timestamp: string
  schema_version: number
  actor_type: "system" | "detector" | "operator"
  actor_id?: string | null
  action: string
  target_type?: string | null
  target_id?: string | null
  details: AuditDetails
  /** The address it is about, also when only its rule has it. Absent from older controllers. */
  victim_ip?: string | null
}

/** Action-specific audit context. Fields the dashboard reads are typed; the rest render as JSON. */
export type AuditDetails = {
  victim_ip?: string
  reason?: string
  operation_id?: string | null
  requested_at?: string
  /** Expiry before an extend, withdraw or expire. */
  previous_expires_at?: string
  /** Expiry after a create or extend. */
  expires_at?: string
  /** When a withdraw or expire ended the lifetime. */
  ended_at?: string | null
} & { [key: string]: JsonValue }

export interface AuditResponse {
  entries: AuditEntry[]
  count: number
  next_cursor: string | null
  has_more: boolean
  /** The names of all actions in the log, when they were asked for. */
  actions?: string[]
}

export interface AuditQuery {
  /** An address finds what is about it; other text is looked for in the names and IDs. */
  q?: string
  action?: string
  actor_type?: string
  actor_id?: string
  operation_id?: string
  victim_ip?: string
  /** Exact target filters, e.g. one mitigation's history. */
  target_type?: string
  target_id?: string
  start?: string
  end?: string
  limit?: number
  cursor?: string
  /** Also answers with `actions`. It reads the whole log, so only the first page asks for it. */
  include_actions?: boolean
}

export async function getAuditLog(params: AuditQuery = {}): Promise<AuditResponse> {
  const searchParams = new URLSearchParams()

  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== false) searchParams.set(name, String(value))
  }

  const query = searchParams.toString()

  return fetchApi<AuditResponse>(`/v1/audit${query ? `?${query}` : ""}`)
}

export async function getSafelist(): Promise<SafelistEntry[]> {
  return fetchApi<SafelistEntry[]>("/v1/safelist")
}

/** For a read after a change: a shared request may have started before it. */
export async function getSafelistFresh(): Promise<SafelistEntry[]> {
  return fetchApi<SafelistEntry[]>("/v1/safelist", { cache: "no-store" })
}

export interface AddSafelistOptions {
  /** The digest from a `409 protection_loss_unconfirmed` preview. */
  confirmProtectionLoss?: string
}

export async function addSafelist(prefix: string, reason: string, options: AddSafelistOptions = {}): Promise<AddSafelistResponse> {
  const body: { prefix: string; reason: string; confirm_protection_loss?: string } = { prefix, reason }

  if (options.confirmProtectionLoss !== undefined) body.confirm_protection_loss = options.confirmProtectionLoss

  const value = await fetchApi<JsonValue>("/v1/safelist", {
    method: "POST",
    body: JSON.stringify(body),
  })

  if (!isRecord(value)) return { withdrawn_mitigation_ids: [] }

  const withdrawn = Array.isArray(value.withdrawn_mitigation_ids)
    ? value.withdrawn_mitigation_ids.filter(isText)
    : []

  const withdrawalError = isText(value.withdrawal_error) ? value.withdrawal_error : undefined
  const response: AddSafelistResponse = { withdrawn_mitigation_ids: withdrawn }

  if (withdrawalError !== undefined) response.withdrawal_error = withdrawalError

  return response
}

export async function removeSafelist(prefix: string): Promise<void> {
  await fetchApi(`/v1/safelist/${encodeURIComponent(prefix)}`, {
    method: "DELETE",
  })
}

export async function getPops(): Promise<PopInfo[]> {
  return fetchApi<PopInfo[]>("/v1/pops")
}

export interface ReloadResponse {
  reloaded: string[]
  /** Changed `prefixd.yaml` keys that apply only after a restart. */
  restart_required: string[]
  /** Playbooks the reloaded file moved from enforce to observe. */
  observe_switches?: ObserveSwitchReport[]
  /** The file moved several playbooks or also changed others, so the switch list may be incomplete. */
  observe_switches_incomplete?: boolean
  /** Limit issues the next start would only warn about. */
  warnings?: string[]
  /** Address and customer protection counts for the applied reload; absent from older controllers. */
  protection?: ProtectionLossImpact
  timestamp: string
}

/** One line of every affected count, by family, in the contract's field order. */
export function protectionLossCountText(impact: ProtectionLossImpact): string {
  const family = (name: string, delta: ProtectionLossDelta) =>
    `${name}: addresses added ${delta.addresses_added}, addresses removed ${delta.addresses_removed}, customers added ${delta.customers_added}, customers removed ${delta.customers_removed}`

  return `${family("IPv4", impact.ipv4)}; ${family("IPv6", impact.ipv6)}`
}

/** A bounded plain-text sample for toasts; React renders it as text, never markup. */
export function protectionLossSamplesText(impact: ProtectionLossImpact): string | null {
  const listed = impact.customers.map((customer) => customer.name ? `${customer.name} (${customer.id})` : customer.id).join(", ")
  const omitted = impact.omitted > 0
    ? `${impact.omitted} more affected ${impact.omitted === 1 ? "customer" : "customers"} not shown`
    : null

  if (listed && omitted) return `${listed}; ${omitted}`
  if (omitted) return omitted

  return listed || null
}

/** What a playbook taking over a report does to traffic. */
export function takeoverConsequence(action: string): string {
  if (action === "blackhole") return "drop all traffic to the target"

  if (action === "discard") return "drop the matching traffic"

  return "police the matching traffic"
}

export interface ReloadConfigOptions {
  /** The digest from a `409 protection_loss_unconfirmed` preview. */
  confirmProtectionLoss?: string
}

export async function reloadConfig(options: ReloadConfigOptions = {}): Promise<ReloadResponse> {
  const init: Omit<RequestInit, "headers"> = { method: "POST" }

  if (options.confirmProtectionLoss !== undefined) {
    init.body = JSON.stringify({ confirm_protection_loss: options.confirmProtectionLoss })
  }

  const raw = await fetchApi<Omit<ReloadResponse, "protection"> & { protection?: JsonValue }>("/v1/config/reload", init)
  const { protection: rawProtection, ...rest } = raw
  const protection = parseProtectionLossImpact(rawProtection)

  return protection ? { ...rest, protection } : rest
}

export interface ReloadStatus {
  tone: "ok" | "warning" | "error"
  text: string
  /** Present when a successful reload carried valid protection counts. */
  protection?: ProtectionLossImpact
}

/** The status line after a reload: keys still waiting on a restart, or the controller's reason. */
export function reloadStatus(outcome: ReloadResponse | Error): ReloadStatus {
  if (outcome instanceof Error) {
    const reason = serverErrors(outcome).join("; ").replace(/^reload failed[:;]\s*/i, "")

    return { tone: "error", text: `Reload failed: ${reason}` }
  }

  const notes: string[] = []

  if (outcome.restart_required.length > 0) notes.push(`restart required for ${outcome.restart_required.join(", ")}`)

  for (const warning of outcome.warnings ?? []) notes.push(warning)

  const switches = outcome.observe_switches ?? []

  if (switches.length > 0) {
    const described = switches.map((report) => {
      const consequences: string[] = []

      for (const takeover of report.may_take_over) {
        consequences.push(`${takeover.playbook} may ${takeoverConsequence(takeover.action)}`)
      }

      if (report.may_match_nothing) consequences.push("some or all of these reports may match no enforced playbook")

      if (report.live_rule_count !== null && report.live_rule_count > 0) {
        consequences.push(`${report.live_rule_count} active ${report.live_rule_count === 1 ? "rule" : "rules"} recorded under this name`)
      }

      return consequences.length > 0
        ? `${report.playbook} now observes (${consequences.join("; ")})`
        : `${report.playbook} now observes`
    })

    notes.push(`moved to observe: ${described.join("; ")}`)
  }

  if (outcome.observe_switches_incomplete) {
    notes.push("more than one playbook moved to observe or other playbooks changed, so the switch list may be incomplete")
  }

  const protection = outcome.protection
  const counts = protection ? protectionLossCountText(protection) : null

  if (notes.length > 0) {
    return {
      tone: "warning",
      text: `Reloaded; ${notes.join(". ")}${counts ? `. ${counts}` : ""}`,
      protection,
    }
  }

  if (counts) return { tone: "ok", text: `Configuration reloaded; ${counts}`, protection }

  return { tone: "ok", text: "Configuration reloaded" }
}

export const reloadStatusClass: Record<ReloadStatus["tone"], string> = {
  ok: "text-sm text-muted-foreground",
  warning: "text-sm text-warning",
  error: "text-sm text-destructive",
}

/** Only a configuration validation response can supply a list of field errors. */
export function serverErrors(input: Error): string[] {
  if (input instanceof ApiError && input.detailErrors.length > 0) return [...input.detailErrors]

  return [apiErrorMessage(input)]
}

// Operator management (admin only)

export interface OperatorInfo {
  operator_id: string
  username: string
  role: "admin" | "operator" | "viewer"
  created_at: string
  created_by: string | null
  last_login_at: string | null
}

export interface OperatorListResponse {
  operators: OperatorInfo[]
  count: number
}

export async function getOperators(): Promise<OperatorInfo[]> {
  const response = await fetchApi<OperatorListResponse>("/v1/operators")

  return response.operators
}

export async function createOperator(
  username: string,
  password: string,
  role: "admin" | "operator" | "viewer"
): Promise<OperatorInfo> {
  return fetchApi<OperatorInfo>("/v1/operators", {
    method: "POST",
    body: JSON.stringify({ username, password, role }),
  })
}

export async function deleteOperator(id: string): Promise<void> {
  await fetchApi(`/v1/operators/${id}`, { method: "DELETE" })
}

export async function changePassword(
  id: string,
  newPassword: string,
  currentPassword?: string
): Promise<void> {
  const body = currentPassword
    ? { new_password: newPassword, current_password: currentPassword }
    : { new_password: newPassword }

  await fetchApi(`/v1/operators/${id}/password`, {
    method: "PUT",
    body: JSON.stringify(body),
  })
}

// Directory accounts (ADR 035). Both calls need an Admin session; tokens, mTLS and `none` mode get 403.

export interface SsoAccount {
  account_id: string
  /** The audit actor, `oidc:<account_id>`. It never changes. */
  actor: string
  issuer: string
  subject: string
  display_name: string | null
  first_login_at: string
  last_login_at: string
  deleted_at: string | null
}

export async function getSsoAccounts(): Promise<SsoAccount[]> {
  const response = await fetchApi<{ accounts: SsoAccount[]; count: number }>("/v1/sso-accounts")

  return response.accounts
}

export async function deleteSsoAccount(id: string): Promise<void> {
  await fetchApi(`/v1/sso-accounts/${id}`, { method: "DELETE" })
}

// API tokens (ADR 034). Every call needs an Admin session; tokens, mTLS and `none` mode get 403.

export type TokenScope = "ingest" | "operator" | "admin"

/** A stored token. The controller never returns its secret or hash here. */
export interface ApiToken {
  token_id: string
  name: string
  scope: TokenScope
  source: string | null
  pop: string | null
  created_at: string
  created_by: string
  expires_at: string | null
  last_used_at: string | null
  revoked_at: string | null
  revoked_by: string | null
}

export interface NewApiToken {
  name: string
  scope: TokenScope
  source?: string
  pop?: string
  expires_at?: string
}

/** The create response: the only time `token`, the secret, appears. Never cache it. */
export interface CreatedApiToken extends ApiToken {
  token: string
}

export async function getApiTokens(): Promise<ApiToken[]> {
  const response = await fetchApi<{ tokens: ApiToken[]; count: number }>("/v1/tokens")

  return response.tokens
}

export async function createApiToken(request: NewApiToken): Promise<CreatedApiToken> {
  return fetchApi<CreatedApiToken>("/v1/tokens", { method: "POST", body: JSON.stringify(request) })
}

/** A one-time receipt, never an SWR value. Only the controller supplies the binding. */
export async function rotateApiToken(original: string, request: { name: string; expires_at: string | null }): Promise<CreatedApiToken> {
  return fetchApi<CreatedApiToken>(`/v1/tokens/${encodeURIComponent(original)}/rotate`, {
    method: "POST",
    body: JSON.stringify(request),
    cache: "no-store",
    redirect: "error",
  })
}

export async function revokeApiToken(name: string): Promise<ApiToken> {
  return fetchApi<ApiToken>(`/v1/tokens/${encodeURIComponent(name)}/revoke`, { method: "POST" })
}

// Config endpoints (read-only)

export interface ConfigSettingsResponse {
  settings: { [key: string]: JsonValue }
  loaded_at: string
}

export interface ConfigCustomer {
  customer_id: string
  name: string
  prefixes: string[]
  services: ConfigService[]
}

export interface ConfigService {
  service_id: string
  name: string
  assets: ConfigAsset[]
  allowed_ports: {
    udp?: number[]
    tcp?: number[]
  }
}

export interface ConfigAsset {
  ip: string
  role?: string | null
  interface?: string | null
}

export interface ConfigInventoryResponse {
  customers: ConfigCustomer[]
  total_customers: number
  total_services: number
  total_assets: number
  loaded_at: string
}

export type PlaybookMode = "enforce" | "observe"

export type AttackVector = "udp_flood" | "syn_flood" | "ack_flood" | "icmp_flood" | "udp_amplification" | "unknown"

export interface ConfigPlaybook {
  name: string
  /** Missing on older controllers; the API sends `observe` or `enforce` for every entry. */
  mode?: PlaybookMode
  match: {
    vector: AttackVector
    require_top_ports?: boolean
    /** `prefix` playbooks handle detector CIDR events only (ADR 033); omitted means `host`. */
    scope?: "host" | "prefix"
    /** Absent when unset; the controller refuses null. Editors must round-trip all five: a dropped matcher widens the playbook. */
    source?: string
    customer_id?: string
    service_id?: string
    min_pps?: number
    min_bps?: number
  }
  /** Per-playbook correlation override; the API sends null when none is set. Editors must round-trip it. */
  correlation?: {
    min_sources?: number | null
    confidence_threshold?: number | null
    confidence_decay_half_life_seconds?: number | null
  } | null
  /** Per-playbook detector unban hold; null inherits `timers.unban_hold_seconds`, `0` turns it off. */
  unban_hold_seconds?: number | null
  steps: PlaybookStep[]
}

/**
 * A step has either one `action` or `rules` (ADR 028, udp_amplification only). Editors keep
 * keys this type does not name as sent, so saving never drops a field they do not know.
 */
export interface PlaybookStep {
  action?: "police" | "discard" | "blackhole" | null
  rate_bps?: number | null
  ttl_seconds: number
  rules?: PlaybookRule[]
  require_confidence_at_least?: number | null
  require_persistence_seconds?: number | null
}

export interface PlaybookRule {
  match: {
    /** `from_event`: the event's source ports intersected with the reflector-port library. */
    src_ports?: "from_event" | number[]
    fragment?: FragmentMatch
    packet_length?: PacketLengthRange
  }
  action: "police" | "discard"
  rate_bps?: number | null
}

export interface ObserveSwitchTakeover {
  playbook: string
  action: "police" | "discard" | "blackhole"
}

export interface SwitchedRule {
  mitigation_id: string
  victim_ip: string
  action_type: Mitigation["action_type"]
  rate_bps: number | null
  expires_at: string
}

/** One playbook that stops enforcing, for the switch confirmation dialog. */
export interface ObserveSwitchReport {
  playbook: string
  may_take_over: ObserveSwitchTakeover[]
  may_match_nothing: boolean
  needs_confirmation: boolean
  /** Null means the controller could not check within its deadline, never zero. */
  live_rules: SwitchedRule[] | null
  /** Null means the controller could not check within its deadline, never zero. */
  live_rule_count: number | null
  /** Null means the controller could not check within its deadline, never zero. */
  unattributed_rule_count: number | null
}

export interface ConfirmedTakeover {
  playbook: string
  takes_over: string
  action: string
}

export interface ConfigPlaybooksResponse {
  playbooks: ConfigPlaybook[]
  total_playbooks: number
  loaded_at: string
  revision: string
  /** Present when the save or check moves an enforced playbook to observe. */
  observe_switches?: ObserveSwitchReport[]
  /** Limit issues that only warn, such as unreadable next-start limits. */
  warnings?: string[]
}

// Editors save against these answers, so a read must not join one that started before a save.
const UNSHARED: RequestInit = { cache: "no-store" }

export async function getConfigSettings(cache?: RequestCache): Promise<ConfigSettingsResponse> {
  return fetchApi<ConfigSettingsResponse>("/v1/config/settings", { cache })
}

export async function getConfigInventory(): Promise<ConfigInventoryResponse> {
  return fetchApi<ConfigInventoryResponse>("/v1/config/inventory")
}

export async function getConfigPlaybooks(): Promise<ConfigPlaybooksResponse> {
  return fetchApi<ConfigPlaybooksResponse>("/v1/config/playbooks", UNSHARED)
}

export interface UpdatePlaybooksOptions {
  /** Check everything and report switches without saving. */
  checkOnly?: boolean
  /** The exact discard and blackhole takeovers the operator confirmed. */
  confirmTakeover?: ConfirmedTakeover[]
}

interface UpdatePlaybooksBody {
  playbooks: ConfigPlaybook[]
  revision: string
  check_only?: boolean
  confirm_takeover?: ConfirmedTakeover[]
}

export async function updatePlaybooks(
  playbooks: ConfigPlaybook[],
  revision: string,
  options: UpdatePlaybooksOptions = {},
): Promise<ConfigPlaybooksResponse> {
  const body: UpdatePlaybooksBody = { playbooks, revision }

  if (options.checkOnly) body.check_only = true

  if (options.confirmTakeover?.length) body.confirm_takeover = options.confirmTakeover

  return fetchApi<ConfigPlaybooksResponse>("/v1/config/playbooks", {
    method: "PUT",
    body: JSON.stringify(body),
  })
}

/** One made-up ban. Leave out what the detector would not report: zero is a measured value. */
export interface SampleBan {
  source: string
  victim_ip: string
  vector: AttackVector
  bps?: number
  pps?: number
  confidence?: number
  top_dst_ports?: number[]
  top_src_ports?: number[]
}

export type PreviewPolicy = { kind: "loaded" } | { kind: "draft"; playbooks: ConfigPlaybook[] }

export interface PreviewAttempt {
  vector: AttackVector
  fallback_reason: "no_matching_playbook" | "no_reflector_ports" | null
  /** One-based position of the winner. */
  selected: number | null
  entries: {
    playbook: string
    result: "failed" | "selected" | "shadowed" | "not_reached" | "observing"
    /** The first condition the sample did not meet. */
    failure: string | null
    shadowed_by: number | null
  }[]
}

export interface PreviewRule {
  match_criteria: {
    scope?: VpnScopeSnapshot
    dst_prefix: string
    src_prefix?: string
    protocol: number | null
    dst_ports: number[]
    src_ports?: number[]
    fragment?: FragmentMatch
    packet_length?: PacketLengthRange
    tcp_flags?: TcpFlagsMatch
  }
  action_type: ActionType
  rate_bps: number | null
  ttl_seconds: number
  unban_hold_seconds: number
  /** Configuration checks for a new rule only. */
  check: "passed" | "refused" | "not_run"
  code: string | null
}

export interface ObservedPreview {
  playbook: string
  /** `too_large` only when its rules exceed the 256-rule preview limit. */
  status: "selected" | "refused" | "too_large"
  code: string | null
  thresholds: {
    min_sources: number | null
    confidence_threshold: number | null
    confidence_decay_half_life_seconds: number | null
  }
  rules: PreviewRule[]
  omitted_dst_ports: number[]
  port_zero_reported?: boolean
}

export interface EventPreview {
  notice: string
  pop: string
  mode: string
  read_at: string
  playbooks_version: string
  inventory: {
    status: "owned" | "unowned" | "prefix_conflict"
    customer_id: string | null
    service_id: string | null
  }
  policy: {
    /** Which playbooks the controller tested. */
    kind: PreviewPolicy["kind"]
    status: "not_reached" | "outgoing_only" | "no_match" | "refused" | "selected"
    attempts: PreviewAttempt[]
    rules: PreviewRule[]
    /** Allowed ports over the limit. */
    omitted_dst_ports: number[]
    /** Removed by the service's allowed ports in the inventory. */
    disallowed_dst_ports: number[]
    /** The allowed ports list that removed them. */
    disallowed_protocol: "udp" | "tcp" | null
    /** Port 0 was reported (fragments or unknown ports) and destination-port rules miss non-first fragments. */
    port_zero_reported?: boolean
    correlation_enabled: boolean
    corroborating_only: boolean
    thresholds: { min_sources: number; confidence_threshold: number } | null
    code: string | null
    /** One entry per observing playbook, tried alone as if enforced. */
    observed?: ObservedPreview[]
  }
  not_checked: string[]
}

/** Explains a sample ban. The controller saves and sends nothing. */
export async function previewEvent(event: SampleBan, policy: PreviewPolicy): Promise<EventPreview> {
  return fetchApi<EventPreview>("/v1/events/preview", {
    method: "POST",
    body: JSON.stringify({ event, policy }),
  })
}

// IP History

export interface IpHistoryResponse {
  ip: string
  customer: { customer_id: string; name: string } | null
  service: { service_id: string; name: string } | null
  events: IpHistoryEvent[]
  mitigations: Mitigation[]
}

export interface IpHistoryEvent {
  event_id: string
  source: string
  event_timestamp: string
  ingested_at: string
  vector: string
  bps: number | null
  pps: number | null
  confidence: number | null
  port_coverage?: Event["port_coverage"]
}

// Alerting

interface AlertingDestinationFields {
  /** 0-based position in the saved list; sent back on PUT to keep redacted secrets. */
  saved_index?: number
  webhook_url?: string
  webhook_url_env?: string | null
  channel?: string | null
  chat_id?: string
  bot_token?: string
  bot_token_env?: string | null
  routing_key?: string
  routing_key_env?: string | null
  events_url?: string
  api_key?: string
  api_key_env?: string | null
  region?: string
  url?: string
  url_env?: string | null
  secret?: string | null
  secret_env?: string | null
  headers?: Record<string, string>
  events?: string[]
  /** Receives operations.degraded and operations.recovered. Absent means false. */
  operations?: boolean
}

export type AlertingDestination =
  | (AlertingDestinationFields & { type: "slack" })
  | (AlertingDestinationFields & { type: "discord" })
  | (AlertingDestinationFields & { type: "teams" })
  | (AlertingDestinationFields & { type: "telegram"; chat_id: string })
  | (AlertingDestinationFields & { type: "pagerduty" })
  | (AlertingDestinationFields & { type: "opsgenie" })
  | (AlertingDestinationFields & { type: "generic" })

export interface AlertingConfigResponse {
  destinations: AlertingDestination[]
  events: string[]
  revision: string
}

export interface AlertingTestResult {
  /** Position of the destination in the running configuration; clients key results by it. */
  index: number
  destination: string
  status: "ok" | "error"
  error: string | null
}

export interface AlertingTestResponse {
  results: AlertingTestResult[]
}

export async function getAlertingConfig(): Promise<AlertingConfigResponse> {
  return fetchApi<AlertingConfigResponse>("/v1/config/alerting", UNSHARED)
}

export async function testAlerting(): Promise<AlertingTestResponse> {
  return fetchApi<AlertingTestResponse>("/v1/config/alerting/test", {
    method: "POST",
    signal: AbortSignal.timeout(ALERT_TEST_TIMEOUT_MS),
  })
}

export interface UpdateAlertingRequest {
  destinations: AlertingDestination[]
  events: string[]
  revision: string
}

export async function updateAlertingConfig(config: UpdateAlertingRequest): Promise<AlertingConfigResponse> {
  return fetchApi<AlertingConfigResponse>("/v1/config/alerting", {
    method: "PUT",
    body: JSON.stringify(config),
  })
}

export async function getIpHistory(ip: string, limit?: number): Promise<IpHistoryResponse> {
  const searchParams = new URLSearchParams()

  if (limit) searchParams.set("limit", limit.toString())
  const query = searchParams.toString()

  return fetchApi<IpHistoryResponse>(`/v1/ip/${encodeURIComponent(ip)}/history${query ? `?${query}` : ""}`)
}

// Addresses that sent attacks

/** Reports of one address and customer without a gap of more than an hour. */
export interface SentAttack {
  /** When the first and the last of its reports were stored. */
  first_at: string
  last_at: string
  kinds: string[]
  /** Each the highest of any single report. */
  max_bps: number
  max_pps: number
  reports: number
  sources: string[]
  pops: string[]
}

export interface AttackSender {
  /** One address, or a network in CIDR form. */
  address: string
  /** The customer at the time of the reports. Null when none was recorded. */
  customer_id: string | null
  /** Null when the inventory no longer has that ID. */
  customer_name: string | null
  attack_count: number
  /** UTC dates on which an attack started. */
  day_count: number
  max_bps: number
  max_pps: number
  first_at: string
  last_at: string
  /** Newest first. */
  attacks: SentAttack[]
}

export interface OutgoingReportResponse {
  start: string
  end: string
  /** False when there were too many attacks: an entry can show too few, or be missing. */
  complete: boolean
  senders: AttackSender[]
}

/** Both ends, because the controller refuses more than 90 days up to its own clock. */
export async function getOutgoingReport(period: { start: string; end: string }): Promise<OutgoingReportResponse> {
  return fetchApi<OutgoingReportResponse>(`/v1/reports/outgoing?${new URLSearchParams(period).toString()}`)
}

// Notification preferences

export interface NotificationPreferences {
  muted_events: string[]
  quiet_hours_start: number | null
  quiet_hours_end: number | null
}

// Incident reports

export async function getIncidentReport(params: { mitigation_id?: string; ip?: string }): Promise<string> {
  const searchParams = new URLSearchParams()

  if (params.mitigation_id) searchParams.set("mitigation_id", params.mitigation_id)

  if (params.ip) searchParams.set("ip", params.ip)

  const res = await fetch(`${API_BASE}/v1/reports/incident?${searchParams}`, {
    credentials: "include",
    signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
  })

  if (!res.ok) {
    const failure = new ApiError(res.status, await res.text().catch(() => ""))

    checkSession(res.status, failure.code)
    throw failure
  }

  return res.text()
}

export async function getNotificationPreferences(): Promise<NotificationPreferences> {
  return fetchApi<NotificationPreferences>("/v1/preferences")
}

export async function updateNotificationPreferences(prefs: NotificationPreferences): Promise<void> {
  await fetchApi<void>("/v1/preferences", {
    method: "PUT",
    body: JSON.stringify(prefs),
  })
}

// Signal Groups (Correlation Engine)

export interface SignalGroup {
  group_id: string
  victim_ip: string
  vector: string
  created_at: string
  window_expires_at: string
  derived_confidence: number
  source_count: number
  status: "open" | "resolved" | "expired"
  corroboration_met: boolean
  /** Name of the playbook that matched the group's primary event, when one was recorded. */
  playbook_name?: string | null
  /** Where the attack was reported. */
  primary_dimensions?: PrimaryDimensions
}

export interface PrimaryDimensions {
  customer_ids?: string[]
  pops?: string[]
  service_ids?: string[]
  interfaces?: string[]
}

export interface SignalGroupEvent {
  group_id: string
  event_id: string
  source: string | null
  confidence: number | null
  source_weight: number
  ingested_at: string | null
  is_corroborating?: boolean
}

export interface SignalGroupsResponse {
  groups: SignalGroup[]
  count: number
  next_cursor: string | null
  has_more: boolean
}

export interface SignalGroupDetailResponse extends SignalGroup {
  events: SignalGroupEvent[]
  /** Linked mitigation ID (present when group status is resolved) */
  mitigation_id?: string | null
}

export async function getSignalGroups(params?: {
  status?: string
  vector?: string
  limit?: number
  cursor?: string
  start?: string
  end?: string
}): Promise<SignalGroupsResponse> {
  const searchParams = new URLSearchParams()

  if (params?.status) searchParams.set("status", params.status)

  if (params?.vector) searchParams.set("vector", params.vector)

  if (params?.limit) searchParams.set("limit", params.limit.toString())

  if (params?.cursor) searchParams.set("cursor", params.cursor)

  if (params?.start) searchParams.set("start", params.start)

  if (params?.end) searchParams.set("end", params.end)

  const query = searchParams.toString()

  return fetchApi<SignalGroupsResponse>(`/v1/signal-groups${query ? `?${query}` : ""}`)
}

export async function getSignalGroupDetail(id: string): Promise<SignalGroupDetailResponse> {
  return fetchApi<SignalGroupDetailResponse>(`/v1/signal-groups/${id}`)
}

// Correlation Config

export type SourceMode = "primary" | "corroborating"

export type MatchDimension = "customer_id" | "pop" | "service_id" | "interface"

export interface SourceConfig {
  weight: number
  type: string
  confidence_mapping: Record<string, number>
  mode?: SourceMode
  match_dimensions?: MatchDimension[]
  /** The source reports the end of each attack. Missing or null means off. */
  reports_end?: boolean | null
  /** Maximum gap between heartbeats in seconds. Missing means no heartbeat watch. */
  heartbeat_interval_seconds?: number
  /** The heartbeat watch expects traffic counters to advance. Missing means off. */
  heartbeat_traffic?: boolean
}

export interface WebhookFieldMap {
  victim_ip: string
  vector?: string | null
  timestamp?: string | null
  bps?: string | null
  pps?: string | null
  confidence?: string | null
  source_id?: string | null
  top_dst_ports?: string | null
  top_src_ports?: string | null
  action?: string | null
}

export type WebhookAuth =
  | { type: "hmac"; /** Left out when it is not a PREFIXD_WEBHOOK_ name. */ secret_env?: string; header: string; algorithm: string }
  | { type: "bearer" }
  | { type: "none" }

export interface WebhookAdapter {
  name: string
  description: string
  enabled: boolean
  auth: WebhookAuth
  root_path?: string | null
  fields: WebhookFieldMap
  vector_map?: Record<string, string>
  default_vector?: string | null
  confidence_scale?: number | null
  source_id_prefix?: string | null
}

export interface CorrelationConfig {
  enabled: boolean
  window_seconds: number
  min_sources: number
  confidence_threshold: number
  default_weight: number
  confidence_decay_half_life_seconds?: number
  sources: Record<string, SourceConfig>
  webhook_adapters?: WebhookAdapter[]
}

export interface CorrelationConfigResponse {
  config: CorrelationConfig
  loaded_at: string
  revision: string
}

export async function getCorrelationConfigResponse(): Promise<CorrelationConfigResponse> {
  return fetchApi<CorrelationConfigResponse>("/v1/config/correlation", UNSHARED)
}

export async function updateCorrelationConfig(config: CorrelationConfig, revision: string): Promise<CorrelationConfigResponse> {
  return fetchApi<CorrelationConfigResponse>("/v1/config/correlation", {
    method: "PUT",
    body: JSON.stringify({ config, revision }),
  })
}

// What the detectors that only confirm reported

export interface CorroboratorActivityEntry {
  source: string
  last_seen: string | null
  count: number
}

interface CorroboratorActivityResponse {
  since: string
  sources: CorroboratorActivityEntry[]
}

export interface CachedCorroboratorSignal {
  signal_id: string
  source: string
  vector: string | null
  customer_id: string | null
  pop: string | null
  service_id: string | null
  interface: string | null
  confidence: number | null
  weight: number
  ingested_at: string
  expires_at: string
  raw_details: unknown
  attached_group_ids: string[]
}

export interface CachedCorroboratorBySource {
  source: string
  count: number
}

export interface CachedCorroboratorsResponse {
  now: string
  total: number
  by_source: CachedCorroboratorBySource[]
  signals: CachedCorroboratorSignal[]
}

export async function getCachedCorroborators(
  params: { source?: string; limit?: number } = {},
): Promise<CachedCorroboratorsResponse> {
  const qs = new URLSearchParams()

  if (params.source) qs.set("source", params.source)

  if (params.limit) qs.set("limit", String(params.limit))
  const suffix = qs.toString() ? `?${qs}` : ""

  return fetchApi<CachedCorroboratorsResponse>(
    `/v1/signals/corroborator/cache${suffix}`,
  )
}

/** Of the last 24 hours, the most that the controller looks back. */
export async function getCorroboratorActivity(): Promise<CorroboratorActivityEntry[]> {
  return (await fetchApi<CorroboratorActivityResponse>("/v1/signals/corroborator/activity?minutes=1440")).sources
}
