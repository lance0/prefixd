"use client"

import { useRef, useState, type FormEvent, type RefObject } from "react"
import { useRouter } from "next/navigation"
import { RefreshCw, ShieldPlus } from "lucide-react"
import { toast } from "sonner"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useConfigPlaybooks, useConfigSettings } from "@/hooks/use-api"
import { useTimeFormat } from "@/components/time-zone-provider"
import { apiErrorMessage, createMitigation, createVpnFlowSpec, createSourceOnlyVpn, previewVpnFlowSpec, previewSourceOnlyVpn, readVpnScopes, formatRoutingScope, previewFlowSpecAdmission, requestOutcomeUnknown, REQUEST_OUTCOME_UNKNOWN_MESSAGE, type SourceOnlyVpnRequest, type VpnScopePolicy, type CreateFlowSpecRequest, type FlowSpecAdmissionPreview, type JsonValue, type ConfigPlaybook } from "@/lib/api"
import { parseDestination } from "@/lib/destination"
import { playbookMode } from "@/lib/playbook-mode"
import { formatFlowSpecRule } from "./flowspec-preview"
import { StatusPill } from "./status-pill"

const PROTOCOLS = ["udp", "tcp", "icmp", "icmpv6", "any"] as const
const DEFAULT_TTL_SECONDS = "300"
const OWNERSHIP_UNCHECKED = "Ownership could not be checked"
const ADMISSION_UNCHECKED = "Admission checks could not finish"

export interface RuleForm {
  routingScope?: string
  sourceOnly?: boolean
  confirmDestinationAny?: boolean
  victimIp: string
  protocol: string
  action: "" | "discard" | "police" | "mark"
  dscp?: string
  rateBps: string
  dstPorts: string
  srcPrefix: string
  srcPorts: string
  nonFirstFragments: boolean
  lengthMin: string
  lengthMax: string
  ttl: string
  reason: string
}

/** The guardrails this form checks before the controller does; absent settings skip the opt-ins. */
export interface RuleGuardrails {
  maxPorts: number
  vpnScope?: VpnScopePolicy
  dstPrefixMinlen?: number
  dstPrefixMaxlen?: number
  dstPrefixMinlenV6?: number
  dstPrefixMaxlenV6?: number
  allowSrcPrefixMatch?: boolean
  allowFragmentMatch?: boolean
  allowPacketLengthMatch?: boolean
}

export type RuleErrors = Partial<Record<keyof RuleForm, string>>

const EMPTY_FORM: RuleForm = {
  victimIp: "",
  protocol: "udp",
  action: "discard",
  rateBps: "",
  dstPorts: "",
  srcPrefix: "",
  srcPorts: "",
  nonFirstFragments: false,
  lengthMin: "",
  lengthMax: "",
  ttl: DEFAULT_TTL_SECONDS,
  reason: "",
}

function isIPv4(ip: string): boolean {
  const parts = ip.split(".")

  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function isIPv6(ip: string): boolean {
  return ip.includes(":") && /^[0-9a-fA-F:.]+$/.test(ip)
}

/** Comma-separated u16 ports, or null when any entry is not one. */
function parsePorts(input: string): number[] | null {
  if (!input.trim()) return []
  const ports = input.split(",").map((part) => part.trim())

  return ports.every((port) => /^\d{1,5}$/.test(port) && Number(port) <= 65535) ? ports.map(Number) : null
}

function parseBound(input: string): number | null {
  return /^\d{1,5}$/.test(input.trim()) && Number(input) <= 65535 ? Number(input) : null
}

/**
 * Mirrors the controller's checks for a manual FlowSpec rule (ADR 028), naming the invariant
 * or guardrail each error comes from. The controller re-checks everything and stays authoritative.
 */
export function validateRule(form: RuleForm, guardrails: RuleGuardrails): RuleErrors {
  const errors: RuleErrors = {}
  const destination = parseDestination(form.victimIp)
  const v4 = form.sourceOnly ? guardrails.vpnScope?.family === "ipv4" : destination !== null && !destination.ipv6
  const v6 = form.sourceOnly ? guardrails.vpnScope?.family === "ipv6" : destination?.ipv6 === true

  if (form.sourceOnly) {
    if (!guardrails.vpnScope?.allow_source_only || !form.routingScope || form.routingScope === "global") errors.routingScope = "Source-only rules need an explicitly enabled VPN scope."

    if (!form.srcPrefix.trim()) errors.srcPrefix = "Source-only rules require a source prefix."
  } else if (!destination) {
    errors.victimIp = "Enter an IPv4 or IPv6 address, or a network in CIDR notation."
  } else if (!destination.networkAligned) {
    errors.victimIp = `Host bits are set. Use ${destination.prefix} if you intend to match that entire network.`
  } else {
    const min = v6 ? guardrails.dstPrefixMinlenV6 : guardrails.dstPrefixMinlen
    const max = v6 ? guardrails.dstPrefixMaxlenV6 : guardrails.dstPrefixMaxlen
    const key = v6 ? "dst_prefix_minlen_v6" : "dst_prefix_minlen"

    if (min !== undefined && destination.prefixLength < min) {
      errors.victimIp = `Destination is broader than allowed (guardrails.${key}=${min}).`
    } else if (max !== undefined && destination.prefixLength > max) {
      errors.victimIp = `Destination is narrower than allowed (guardrails.${v6 ? "dst_prefix_maxlen_v6" : "dst_prefix_maxlen"}=${max}).`
    }
  }

  if (!form.sourceOnly && destination && guardrails.vpnScope && destination.ipv6 !== (guardrails.vpnScope.family === "ipv6")) {
    errors.victimIp = "Destination must match the selected VPN scope address family."
  }

  const source = form.srcPrefix.trim()

  if (source) {
    const [address, length, extra] = source.split("/")
    const sourceV4 = isIPv4(address)
    let sourceV6 = false

    if (isIPv6(address)) {
      try {
        sourceV6 = new URL(`http://[${address}]/`).hostname.startsWith("[")
      } catch {
        sourceV6 = false
      }
    }

    if (extra !== undefined || !/^\d{1,3}$/.test(length ?? "") ||
      !(sourceV4 || sourceV6) || Number(length) > (sourceV6 ? 128 : 32)) {
      errors.srcPrefix = "Enter an IPv4 or IPv6 network in CIDR notation."
    } else if ((v4 && !sourceV4) || (v6 && !sourceV6)) {
      errors.srcPrefix = "Source prefix must match the destination's address family."
    } else if (form.sourceOnly && guardrails.vpnScope && Number(length) < guardrails.vpnScope.min_source_prefix_length) {
      errors.srcPrefix = `Source prefix must be /${guardrails.vpnScope.min_source_prefix_length} or narrower in this scope.`
    } else if (guardrails.allowSrcPrefixMatch === false) {
      errors.srcPrefix = "Source prefix matching is off (guardrails.allow_src_prefix_match=false)."
    }
  }

  if ((form.protocol === "icmp" && v6) || (form.protocol === "icmpv6" && v4)) {
    errors.protocol = "Protocol does not match the destination's address family."
  }

  if (form.action === "") {
    errors.action = "Choose an action."
  } else if (form.action === "mark") {
    if (!form.routingScope || form.routingScope === "global" || form.sourceOnly) errors.action = "Marking requires a VPN destination rule."

    if (!/^\d{1,2}$/.test(form.dscp ?? "") || Number(form.dscp) > 63) errors.dscp = "Enter an exact DSCP value from 0 to 63."
  }

  const rate = Number(form.rateBps)

  if (form.action === "police" && !(Number.isInteger(rate) && rate > 0)) {
    errors.rateBps = "Police needs a positive rate in bps."
  }

  const dstPorts = parsePorts(form.dstPorts)

  if (dstPorts === null) {
    errors.dstPorts = "Comma-separated ports, 0-65535."
  } else if (new Set(dstPorts).size > guardrails.maxPorts) {
    errors.dstPorts = `Too many ports: ${new Set(dstPorts).size} (guardrails.max_ports=${guardrails.maxPorts}).`
  }

  const srcPorts = parsePorts(form.srcPorts)
  const hasSrc = srcPorts !== null && srcPorts.length > 0
  const hasLength = form.lengthMin.trim() !== "" || form.lengthMax.trim() !== ""
  const narrowed = hasSrc || form.nonFirstFragments || hasLength

  if (srcPorts === null) {
    errors.srcPorts = "Comma-separated ports, 0-65535."
  } else if (new Set(srcPorts).size > guardrails.maxPorts) {
    errors.srcPorts = `Too many source ports: ${new Set(srcPorts).size} (guardrails.max_ports=${guardrails.maxPorts}).`
  }

  if (narrowed && form.protocol !== "udp") {
    errors.protocol = "Source ports, fragments and packet length require protocol UDP."
  }

  if (form.nonFirstFragments) {
    if (hasSrc) {
      errors.nonFirstFragments = "Source ports and fragment cannot share a rule: ports never match a non-first fragment."
    } else if (guardrails.allowFragmentMatch === false) {
      errors.nonFirstFragments = "Fragment matching is off (guardrails.allow_fragment_match=false)."
    }
  }

  if (hasLength) {
    const min = parseBound(form.lengthMin)
    const max = parseBound(form.lengthMax)
    const floor = v6 ? 48 : 28

    if (!hasSrc) {
      errors.lengthMin = "Packet length requires source ports."
    } else if (min === null || max === null || min <= floor || min > max) {
      errors.lengthMin = `Packet length needs min above ${floor} (IP plus UDP header) and min ≤ max ≤ 65535.`
    } else if (guardrails.allowPacketLengthMatch === false) {
      errors.lengthMin = "Packet length matching is off (guardrails.allow_packet_length_match=false)."
    }
  }

  const ttl = Number(form.ttl)

  if (!Number.isInteger(ttl) || ttl <= 0) errors.ttl = "TTL must be a positive whole number of seconds."

  if (form.sourceOnly && guardrails.vpnScope && ttl > guardrails.vpnScope.max_source_only_ttl_seconds) {
    errors.ttl = `Source-only TTL must not exceed ${guardrails.vpnScope.max_source_only_ttl_seconds} seconds.`
  }

  if (!form.reason.trim()) errors.reason = "A reason is required for the audit log."

  return errors
}

/** The request body for a valid form; optional components are sent only when set. */
export function toRequest(form: RuleForm): CreateFlowSpecRequest {
  const request: CreateFlowSpecRequest = {
    victim_ip: form.victimIp.trim(),
    protocol: form.protocol,
    // SAFETY: validation blocks an empty action before any request is sent.
    action: form.action as CreateFlowSpecRequest["action"],
    ttl_seconds: Number(form.ttl),
    reason: form.reason,
  }

  const dstPorts = parsePorts(form.dstPorts) ?? []
  const srcPorts = parsePorts(form.srcPorts) ?? []

  if (form.action === "police") request.rate_bps = Number(form.rateBps)

  if (form.action === "mark") request.dscp = Number(form.dscp)

  if (dstPorts.length > 0) request.dst_ports = dstPorts

  if (form.srcPrefix.trim()) request.src_prefix = form.srcPrefix.trim()

  if (srcPorts.length > 0) request.src_ports = srcPorts

  if (form.nonFirstFragments) request.fragment = "non_first"

  if (form.lengthMin.trim() || form.lengthMax.trim()) {
    request.packet_length = { min: Number(form.lengthMin), max: Number(form.lengthMax) }
  }

  return request
}

function readGuardrails(settings: { [key: string]: JsonValue } | undefined): RuleGuardrails {
  const value = settings?.guardrails
  const loaded = value instanceof Object && !Array.isArray(value)
  const guardrails: { [key: string]: JsonValue } = loaded ? value : {}
  const maxPorts = Number(guardrails.max_ports)
  const flag = (key: string) => (guardrails[key] === true ? true : guardrails[key] === false ? false : undefined)

  const prefixBound = (key: string, maximum: 32 | 128, fallback?: number) => {
    const input = guardrails[key]
    const value = Number(input)

    return Number.isInteger(input) && value >= 0 && value <= maximum ? value : fallback
  }

  return {
    maxPorts: Number.isInteger(maxPorts) && maxPorts > 0 ? maxPorts : 5,
    dstPrefixMinlen: prefixBound("dst_prefix_minlen", 32),
    dstPrefixMaxlen: prefixBound("dst_prefix_maxlen", 32),
    dstPrefixMinlenV6: prefixBound("dst_prefix_minlen_v6", 128, loaded ? 128 : undefined),
    dstPrefixMaxlenV6: prefixBound("dst_prefix_maxlen_v6", 128, loaded ? 128 : undefined),
    allowSrcPrefixMatch: flag("allow_src_prefix_match"),
    allowFragmentMatch: flag("allow_fragment_match"),
    allowPacketLengthMatch: flag("allow_packet_length_match"),
  }
}

/** The host vectors whose playbooks a single FlowSpec rule can carry, with the protocol each implies. */
export const MITIGATE_NOW_VECTORS = [
  { value: "udp_flood", label: "UDP flood", protocol: "udp" },
  { value: "syn_flood", label: "SYN flood", protocol: "tcp" },
  { value: "ack_flood", label: "ACK flood", protocol: "tcp" },
  { value: "icmp_flood", label: "ICMP flood", protocol: "icmp" },
  { value: "unknown", label: "Unknown", protocol: "any" },
] as const

export interface PlaybookPrefill {
  /** The matching playbook, or null when none matches. */
  playbook: string | null
  fields: Partial<RuleForm>
  /** Why the action was not prefilled, if it was not. */
  note?: string
}

/**
 * The rule fields implied by the first general playbook for `vector`: host scope, and none of the
 * matchers on source, customer, service or size. The dialog doesn't know those values, so a
 * playbook that sets one never fills the form, even if policy would pick it for an event. A
 * single-action step names no destination ports, so the operator's ports stay as entered.
 */
export function playbookPrefill(vector: string, playbooks: ConfigPlaybook[], form: Pick<RuleForm, "victimIp" | "dstPorts">): PlaybookPrefill {
  const entry = MITIGATE_NOW_VECTORS.find((candidate) => candidate.value === vector)
  const ipv6 = parseDestination(form.victimIp)?.ipv6 === true
  const protocol = entry?.protocol === "icmp" && ipv6 ? "icmpv6" : entry?.protocol ?? "any"
  const hasPorts = (parsePorts(form.dstPorts) ?? []).length > 0

  const general = playbooks.filter((candidate) => candidate.match.vector === vector &&
    (candidate.match.scope ?? "host") === "host" && (!candidate.match.require_top_ports || hasPorts) &&
    [candidate.match.source, candidate.match.customer_id, candidate.match.service_id, candidate.match.min_pps, candidate.match.min_bps].every((matcher) => matcher === undefined))

  const observing = general.find((candidate) => playbookMode(candidate) === "observe")
  const playbook = general.find((candidate) => playbookMode(candidate) === "enforce")

  if (!playbook) {
    return {
      playbook: null,
      fields: { protocol },
      note: observing
        ? "Only observing playbooks match this vector; they install no rules. Choose the action."
        : "No general playbook matches this vector. Choose the action.",
    }
  }

  const step = playbook.steps[0]
  const fields: Partial<RuleForm> = { protocol }

  if (step && step.ttl_seconds > 0) fields.ttl = String(step.ttl_seconds)

  if (step?.action === "police" && step.rate_bps) {
    fields.action = "police"
    fields.rateBps = String(step.rate_bps)
  } else if (step?.action === "discard") {
    fields.action = "discard"
    fields.rateBps = ""
  } else {
    return { playbook: playbook.name, fields, note: `Playbook ${playbook.name} has no single police or discard action. Choose the action.` }
  }

  return { playbook: playbook.name, fields }
}

function prefillKey(prefill: PlaybookPrefill): string {
  return JSON.stringify([prefill.playbook, prefill.fields])
}

const REASON_PREFIX = "Mitigate now: "

/**
 * Writes the picker's fields into the form, except the ones the operator has edited since
 * choosing the vector, and clears picker-filled fields the new match no longer supplies.
 * Rerun when the destination or ports change, since both can select a different playbook or
 * protocol family.
 */
export function applyPrefill(
  form: RuleForm,
  vector: string,
  playbooks: ConfigPlaybook[],
  own: ReadonlySet<keyof RuleForm>,
  filled: Set<keyof RuleForm>,
): RuleForm {
  const next = playbookPrefill(vector, playbooks, form)
  const result = { ...form }

  if (own.has("protocol")) {
    filled.delete("protocol")
  } else if (next.fields.protocol !== undefined) {
    result.protocol = next.fields.protocol
    filled.add("protocol")
  }

  if (own.has("action")) {
    filled.delete("action")
  } else if (next.fields.action !== undefined) {
    result.action = next.fields.action
    filled.add("action")
  } else {
    // No enforced playbook supplies an action; never fall back to the blank form's discard.
    result.action = ""
    filled.delete("action")
  }

  if (own.has("rateBps")) {
    filled.delete("rateBps")
  } else if (next.fields.rateBps !== undefined) {
    result.rateBps = next.fields.rateBps
    filled.add("rateBps")
  } else if (filled.has("rateBps")) {
    result.rateBps = EMPTY_FORM.rateBps
    filled.delete("rateBps")
  }

  if (own.has("ttl")) {
    filled.delete("ttl")
  } else if (next.fields.ttl !== undefined) {
    result.ttl = next.fields.ttl
    filled.add("ttl")
  } else if (filled.has("ttl")) {
    result.ttl = DEFAULT_TTL_SECONDS
    filled.delete("ttl")
  }

  // A reason the operator typed is kept; one the picker wrote follows the playbook.
  if (own.has("reason")) {
    filled.delete("reason")
  } else {
    result.reason = `${REASON_PREFIX}${vector}${next.playbook ? ` (playbook ${next.playbook})` : ""}`
    filled.add("reason")
  }

  return result
}

function previewProtocol(protocol: string): number | null {
  switch (protocol) {
    case "udp": return 17
    case "tcp": return 6
    case "icmp": return 1
    case "icmpv6": return 58
    default: return null
  }
}

interface FlowSpecRuleDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Source-only rules deny every destination in a VRF and require an administrator. */
  canSourceOnly?: boolean
  /** Mitigate now: start from the first general playbook for a chosen attack vector. */
  fromPlaybook?: boolean
  /** Opened without a trigger (shortcut, palette, deep link): focus here on close. */
  fallbackFocus?: RefObject<HTMLElement | null>
}

/**
 * Manual FlowSpec rule (POST /v1/mitigations), including the ADR 028 source-port, fragment
 * and packet-length matches. Errors appear once a field is edited or submission is attempted.
 */
export function FlowSpecRuleDialog({ open, onOpenChange, canSourceOnly = true, fromPlaybook = false, fallbackFocus }: FlowSpecRuleDialogProps) {
  const { formatTime } = useTimeFormat()
  const router = useRouter()
  const returnFocus = useRef<HTMLElement | null>(null)
  const navigating = useRef(false)
  const { data: settings } = useConfigSettings()
  const { data: playbooks, error: playbooksError } = useConfigPlaybooks(fromPlaybook && open)
  const [form, setForm] = useState<RuleForm>(EMPTY_FORM)
  const [vector, setVector] = useState("")
  const [appliedPrefill, setAppliedPrefill] = useState<{ playbook: string | null; key: string } | null>(null)
  // Fields the operator changed after choosing a vector; a later prefill leaves them alone.
  const ownEdits = useRef(new Set<keyof RuleForm>())
  // Fields the picker filled; a match change clears the ones the operator has not edited.
  const pickerFilled = useRef(new Set<keyof RuleForm>())
  const [touched, setTouched] = useState<Set<keyof RuleForm>>(new Set())
  const [submitted, setSubmitted] = useState(false)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [admission, setAdmission] = useState<FlowSpecAdmissionPreview | null>(null)
  const [admissionError, setAdmissionError] = useState<string | null>(null)
  const [knownWarning, setKnownWarning] = useState<string | null>(null)
  const [ownershipUnchecked, setOwnershipUnchecked] = useState(false)
  // undefined = no confirmation; null = confirmation without a preview (global unchecked error).
  const [pendingPreview, setPendingPreview] = useState<FlowSpecAdmissionPreview | null | undefined>(undefined)
  const [isChecking, setIsChecking] = useState(false)
  const admissionGeneration = useRef(0)

  const scopes = readVpnScopes(settings?.settings)
  const scopeName = form.routingScope ?? "global"
  const scopePolicy = scopes[scopeName]
  const errors = validateRule(form, { ...readGuardrails(settings?.settings), vpnScope: scopePolicy })

  if (scopeName !== "global" && !scopePolicy) errors.routingScope = "This VPN scope is unavailable. Refresh settings before creating a rule."
  const isValid = Object.keys(errors).length === 0
  const destination = parseDestination(form.victimIp)
  const request = toRequest(form)
  const matchValid = !Object.keys(errors).some((field) => field !== "reason" && field !== "ttl")

  const selectedSnapshot = scopePolicy ? { name: scopeName, identity: { family: scopePolicy.family, rd: scopePolicy.rd }, route_targets: scopePolicy.route_targets } : undefined

  const sourceRequest = (): SourceOnlyVpnRequest => {
    if (form.action === "mark") throw new Error("Source-only marking is unavailable.")

    const request: SourceOnlyVpnRequest = {
      scope: scopeName, src_prefix: form.srcPrefix.trim(), protocol: form.protocol,
      // SAFETY: validation blocks an empty action before this request is built.
      action: form.action as SourceOnlyVpnRequest["action"],
      ttl_seconds: Number(form.ttl), reason: form.reason,
    }

    if (form.action === "police") request.rate_bps = Number(form.rateBps)

    if (form.confirmDestinationAny) request.confirm_destination_any = true

    return request
  }

  const preview = (form.sourceOnly || destination?.networkAligned) && matchValid ? formatFlowSpecRule({
    vpn_scope: selectedSnapshot,
    dst_prefix: form.sourceOnly ? "" : destination?.prefix ?? "",
    src_prefix: request.src_prefix ? parseDestination(request.src_prefix)?.prefix : undefined,
    protocol: previewProtocol(form.protocol),
    dst_ports: request.dst_ports ?? [],
    src_ports: request.src_ports,
    fragment: request.fragment,
    packet_length: request.packet_length,
    action_type: form.action,
    rate_bps: form.action === "police" ? Number(form.rateBps) : null,
    dscp: form.action === "mark" ? Number(form.dscp) : undefined,
  }) : null

  const shown = (field: keyof RuleForm) => (submitted || touched.has(field) ? errors[field] : undefined)

  const invalidateAdmission = () => {
    admissionGeneration.current += 1
    setAdmission(null)
    setAdmissionError(null)
    setKnownWarning(null)
    setOwnershipUnchecked(false)
    setPendingPreview(undefined)
    setIsChecking(false)
  }

  const update = <K extends keyof RuleForm>(field: K, value: RuleForm[K]) => {
    invalidateAdmission()
    const matchInput = field === "victimIp" || field === "dstPorts"

    // A typed reason stays the operator's even before a vector is chosen.
    if ((vector || field === "reason") && !matchInput) {
      ownEdits.current.add(field)
      pickerFilled.current.delete(field)
    }

    const next = { ...form, [field]: value }

    if (vector && matchInput) {
      const nextPrefill = playbookPrefill(vector, playbooks?.playbooks ?? [], next)

      setAppliedPrefill({ playbook: nextPrefill.playbook, key: prefillKey(nextPrefill) })
      setForm(applyPrefill(next, vector, playbooks?.playbooks ?? [], ownEdits.current, pickerFilled.current))
    } else {
      setForm(next)
    }

    setTouched((prev) => new Set(prev).add(field))
  }

  const reset = () => {
    invalidateAdmission()
    setForm(EMPTY_FORM)
    setVector("")
    setAppliedPrefill(null)
    ownEdits.current = new Set()
    pickerFilled.current = new Set()
    setTouched(new Set())
    setSubmitted(false)
    setError(null)
  }

  // Choosing a vector is explicit, so it rewrites every field the playbook sets, except a
  // reason the operator wrote, which stays theirs across vectors.
  const chooseVector = (value: string) => {
    invalidateAdmission()
    setVector(value)
    ownEdits.current = new Set(ownEdits.current.has("reason") ? ["reason"] : [])

    if (ownEdits.current.has("reason")) pickerFilled.current.delete("reason")
    const nextPrefill = playbookPrefill(value, playbooks?.playbooks ?? [], form)

    setAppliedPrefill({ playbook: nextPrefill.playbook, key: prefillKey(nextPrefill) })
    setForm(applyPrefill(form, value, playbooks?.playbooks ?? [], ownEdits.current, pickerFilled.current))
  }

  const prefill = fromPlaybook && vector ? playbookPrefill(vector, playbooks?.playbooks ?? [], form) : null
  const appliedCurrent = prefill !== null && appliedPrefill?.key === prefillKey(prefill)

  const stalePickerFields = appliedPrefill !== null && !appliedCurrent && appliedPrefill.playbook !== null &&
    pickerFilled.current.size > 0

  const handleCheckAdmission = async () => {
    setSubmitted(true)

    if (!isValid || stalePickerFields || isChecking || isSubmitting) return
    const generation = ++admissionGeneration.current
    setIsChecking(true)
    setAdmission(null)
    setAdmissionError(null)
    setOwnershipUnchecked(false)
    setPendingPreview(undefined)

    try {
      const result = form.sourceOnly ? await previewSourceOnlyVpn(sourceRequest())
        : scopeName !== "global" ? await previewVpnFlowSpec(scopeName, toRequest(form))
          : await previewFlowSpecAdmission(toRequest(form))

      if (generation === admissionGeneration.current) {
        setAdmission(result)

        if (result.warning) setKnownWarning(result.warning)
        else if (result.outcome !== "unavailable") setKnownWarning(null)

        if (!form.sourceOnly && scopeName === "global" && result.outcome === "unavailable") setOwnershipUnchecked(true)
      }
    } catch (error) {
      if (generation === admissionGeneration.current) {
        setAdmissionError(error instanceof Error ? apiErrorMessage(error) : "Admission check unavailable. Retry the check.")

        if (!form.sourceOnly && scopeName === "global") setOwnershipUnchecked(true)
      }
    } finally {
      if (generation === admissionGeneration.current) setIsChecking(false)
    }
  }

  const requestPreview = () => form.sourceOnly ? previewSourceOnlyVpn(sourceRequest())
    : scopeName !== "global" ? previewVpnFlowSpec(scopeName, toRequest(form))
      : previewFlowSpecAdmission(toRequest(form))

  const createRule = async (preview: FlowSpecAdmissionPreview | null) => {
    setIsSubmitting(true)
    setError(null)
    setPendingPreview(undefined)

    try {
      const mitigation = form.sourceOnly ? await createSourceOnlyVpn(sourceRequest(), preview ?? undefined)
        : scopeName !== "global" ? await createVpnFlowSpec(scopeName, toRequest(form), preview ?? undefined)
          : await createMitigation(toRequest(form))

      const unowned = !form.sourceOnly && mitigation.customer_id === null

      if (mitigation.announcement_outcome === "unconfirmed") {
        toast.warning(unowned
          ? "Rule intent saved; announcement unconfirmed and destination belongs to no customer"
          : "Rule intent saved; announcement unconfirmed", {
          description: unowned
            ? `${form.victimIp} is saved for reconciliation. Check speaker state and mitigation details.`
            : "Intent is saved for reconciliation. Check speaker state and mitigation details.",
        })
      } else if (unowned) {
        toast.warning("Destination belongs to no customer; rule saved", { description: form.victimIp })
      } else {
        toast.success("Rule created", { description: form.sourceOnly ? `Source ${form.srcPrefix} to any destination in ${scopeName}` : form.victimIp })
      }

      reset()
      navigating.current = true
      onOpenChange(false)
      router.push(`/mitigations/${mitigation.mitigation_id}`)
    } catch (e) {
      const error = e instanceof Error ? e : new Error("Failed to create rule")
      // The controller's reason, verbatim: it names the guardrail that refused the rule.
      setError(requestOutcomeUnknown(error) ? REQUEST_OUTCOME_UNKNOWN_MESSAGE : apiErrorMessage(error))
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()
    setSubmitted(true)

    if (!isValid || stalePickerFields || isSubmitting) return
    setError(null)
    setIsSubmitting(true)
    setIsChecking(false)
    setAdmission(null)
    setAdmissionError(null)
    setOwnershipUnchecked(false)
    setPendingPreview(undefined)
    const generation = ++admissionGeneration.current
    const vpn = form.sourceOnly || scopeName !== "global"
    let preview: FlowSpecAdmissionPreview | null = null

    try {
      preview = await requestPreview()

      if (generation !== admissionGeneration.current) {
        setIsSubmitting(false)

        return
      }

      setAdmission(preview)
    } catch (e) {
      if (generation !== admissionGeneration.current) {
        setIsSubmitting(false)

        return
      }

      const message = e instanceof Error ? apiErrorMessage(e) : "Admission check unavailable. Retry the check."
      setAdmissionError(message)

      if (vpn) {
        setError(message)
        setIsSubmitting(false)

        return
      }

      setOwnershipUnchecked(true)
      setPendingPreview(null)
      setIsSubmitting(false)

      return
    }

    if (!preview) {
      if (vpn) {
        setIsSubmitting(false)

        return
      }

      setOwnershipUnchecked(true)
      setPendingPreview(null)
      setIsSubmitting(false)

      return
    }

    if (preview.warning) setKnownWarning(preview.warning)

    if (preview.outcome === "refused") {
      setError(preview.reason ?? "Admission was refused.")
      setIsSubmitting(false)

      return
    }

    if (preview.outcome === "unavailable") {
      if (vpn) {
        setError(preview.reason ?? "Admission check unavailable. Retry the check.")
        setIsSubmitting(false)

        return
      }

      setOwnershipUnchecked(true)
      setPendingPreview(preview)
      setIsSubmitting(false)

      return
    }

    if (preview.warning) {
      setPendingPreview(preview)
      setIsSubmitting(false)

      return
    }

    setKnownWarning(null)
    await createRule(preview)
  }

  const pendingConfirmation = pendingPreview !== undefined && !isChecking && (
    pendingPreview === null
      ? admission === null && ownershipUnchecked
      : pendingPreview === admission
  )

  const handleCreateAnyway = async () => {
    if (pendingPreview === undefined || stalePickerFields || isSubmitting) return
    await createRule(pendingPreview)
  }

  const fieldError = (field: keyof RuleForm, id: string) => {
    const message = shown(field)

    return message ? <p id={`${id}-error`} className="text-xs text-destructive">{message}</p> : null
  }

  const describedBy = (field: keyof RuleForm, id: string) => (shown(field) ? `${id}-error` : undefined)

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (isSubmitting) return
        onOpenChange(next)

        if (!next) reset()
      }}
    >
      <DialogContent
        className="max-h-[90dvh] overflow-y-auto bg-card sm:max-w-lg"
        // Radix's modal dialog focuses the trigger on close, but these dialogs open
        // without one. Capture what opened it before the focus scope moves inside.
        onOpenAutoFocus={() => {
          const active = document.activeElement
          navigating.current = false

          returnFocus.current = active instanceof HTMLElement && active.tabIndex >= 0 &&
            !active.closest('[role="dialog"], [role="alertdialog"]') ? active : null
        }}
        onCloseAutoFocus={(event) => {
          event.preventDefault()

          if (navigating.current || (event.currentTarget instanceof Element && event.currentTarget.isConnected)) return

          const opener = returnFocus.current
          const target = opener?.isConnected && !opener.matches(":disabled") ? opener : fallbackFocus?.current
          target?.focus()
        }}
      >
        <form onSubmit={handleSubmit} noValidate className="grid gap-4">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-balance text-sm">
              <ShieldPlus className="size-4 text-muted-foreground" aria-hidden="true" />
              {fromPlaybook ? "Mitigate now" : "Create FlowSpec rule"}
            </DialogTitle>
            <DialogDescription className="text-pretty text-xs">
              {fromPlaybook ? "Start from the first general enforced playbook for the attack vector, then adjust the rule. It is created as a manual mitigation, audited under your account. " : ""}
              Define the traffic match and action. The controller checks ownership, safelists
              and deployment guardrails before saving intent.
            </DialogDescription>
          </DialogHeader>

          {fromPlaybook ? <div className="space-y-1.5">
            <Label htmlFor="fs-vector">Attack vector</Label>
            <Select value={vector} onValueChange={chooseVector} disabled={!playbooks}>
              <SelectTrigger id="fs-vector" className="h-9" aria-describedby="fs-vector-help">
                <SelectValue placeholder={playbooks ? "Select vector…" : playbooksError ? "Playbooks unavailable" : "Loading playbooks…"} />
              </SelectTrigger>
              <SelectContent>
                {MITIGATE_NOW_VECTORS.map((entry) => <SelectItem key={entry.value} value={entry.value}>{entry.label}</SelectItem>)}
              </SelectContent>
            </Select>
            <p id="fs-vector-help" className="text-xs text-muted-foreground" aria-live="polite">
              {playbooksError ? "Playbooks could not be loaded. Set the rule fields directly."
                : appliedPrefill && !appliedCurrent
                  ? "The playbook match changed after fields were filled; those fields were not updated. Choose the vector again to update them."
                  : appliedCurrent && prefill?.playbook ? `Protocol, action, rate and TTL from playbook ${prefill.playbook}, unless you change them. Destination ports stay as entered.`
                    : "Sets protocol, action, rate and TTL from the first general enforced playbook for this vector. Observing playbooks and those limited to a source, customer, service or attack size are skipped."}
            </p>
            {prefill?.note ? <p className="text-xs text-warning">{prefill.note}</p> : null}
          </div> : null}

          {Object.keys(scopes).length > 0 || scopeName !== "global" ? <div className="space-y-1.5">
            <Label htmlFor="fs-scope">Routing scope</Label>
            <Select value={scopeName} onValueChange={(value) => {
              invalidateAdmission()
              setForm((prev) => ({ ...prev, routingScope: value, action: value === "global" && prev.action === "mark" ? "discard" : prev.action, sourceOnly: false, confirmDestinationAny: false }))
            }}>
              <SelectTrigger id="fs-scope" className="h-9" aria-invalid={Boolean(shown("routingScope"))} aria-describedby={describedBy("routingScope", "fs-scope")}><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="global">Global</SelectItem>
                {Object.entries(scopes).map(([name, policy]) => <SelectItem key={name} value={name}>{name} (VPN{policy.family === "ipv4" ? "v4" : "v6"})</SelectItem>)}
              </SelectContent>
            </Select>
            {selectedSnapshot ? <p className="break-words font-mono text-xs">{formatRoutingScope(selectedSnapshot)}</p> : null}
            {fieldError("routingScope", "fs-scope")}
            {scopePolicy && canSourceOnly ? <div className="flex items-center gap-2">
              <Checkbox id="fs-source-only" checked={form.sourceOnly === true} disabled={!scopePolicy.allow_source_only} onCheckedChange={(checked) => {
                invalidateAdmission()
                setForm((prev) => ({ ...prev, action: checked === true && prev.action === "mark" ? "discard" : prev.action, sourceOnly: checked === true, confirmDestinationAny: false, victimIp: "", dstPorts: "", srcPorts: "", nonFirstFragments: false, lengthMin: "", lengthMax: "", ttl: String(scopePolicy.max_source_only_ttl_seconds) }))
              }} />
              <Label htmlFor="fs-source-only">Source-only rule (destination: any)</Label>
            </div> : null}
            {scopePolicy && !canSourceOnly ? <p className="text-xs text-muted-foreground">Source-only rules require an administrator.</p> : null}
            {scopePolicy && canSourceOnly && !scopePolicy.allow_source_only ? <p className="text-xs text-muted-foreground">Source-only rules are disabled for this scope.</p> : null}
          </div> : null}

          {!form.sourceOnly ? <div className="space-y-1.5">
            <Label htmlFor="fs-ip">Destination IP or CIDR</Label>
            <Input
              id="fs-ip"
              placeholder="203.0.113.10 or 203.0.112.0/22"
              value={form.victimIp}
              onChange={(e) => update("victimIp", e.target.value)}
              aria-invalid={Boolean(shown("victimIp"))}
              aria-describedby={["fs-ip-help", describedBy("victimIp", "fs-ip")].filter(Boolean).join(" ")}
              className="h-9 font-mono"
              spellCheck={false}
              autoComplete="off"
            />
            <p id="fs-ip-help" className="text-xs text-muted-foreground">
              Subnets require explicitly relaxed prefix bounds and one configured customer prefix covering the entire range.
            </p>
            {fieldError("victimIp", "fs-ip")}
          </div> : <div className="space-y-2 rounded-md border border-warning/50 p-3 text-xs">
            <p>Destination: any. This rule affects traffic from the selected source to every destination in this VRF, including safelisted destinations.</p>
            <p>The controller protects safelisted and infrastructure source ranges. Receiver acceptance and enforcement require platform qualification.</p>
            <div className="flex items-start gap-2">
              <Checkbox id="fs-confirm-any" checked={form.confirmDestinationAny === true} onCheckedChange={(checked) => update("confirmDestinationAny", checked === true)} />
              <Label htmlFor="fs-confirm-any">I confirm that this source-only rule may affect every destination in this VPN.</Label>
            </div>
          </div>}

          <div className="space-y-1.5">
            <Label htmlFor="fs-src-prefix">Source prefix{form.sourceOnly ? " (required)" : " (optional)"}</Label>
            <Input
              id="fs-src-prefix"
              placeholder="e.g. 198.51.100.0/24"
              value={form.srcPrefix}
              onChange={(e) => update("srcPrefix", e.target.value)}
              aria-invalid={Boolean(shown("srcPrefix"))}
              aria-describedby={["fs-src-prefix-help", describedBy("srcPrefix", "fs-src-prefix")].filter(Boolean).join(" ")}
              className="h-9 font-mono"
              spellCheck={false}
              autoComplete="off"
            />
            <p id="fs-src-prefix-help" className="text-xs text-muted-foreground">
              {form.sourceOnly ? `Requires /${scopePolicy?.min_source_prefix_length} or narrower; TTL ≤ ${scopePolicy?.max_source_only_ttl_seconds}s. ` : "Limits which sources match this destination. "}Requires source prefix matching to be enabled.
            </p>
            {fieldError("srcPrefix", "fs-src-prefix")}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="fs-protocol">Protocol</Label>
              <Select value={form.protocol} onValueChange={(value) => update("protocol", value)}>
                <SelectTrigger id="fs-protocol" className="h-9" aria-describedby={describedBy("protocol", "fs-protocol")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {PROTOCOLS.map((protocol) => (
                    <SelectItem key={protocol} value={protocol}>{protocol}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="fs-action">Action</Label>
            <Select value={form.action} onValueChange={(value) => { if (value === "discard" || value === "police" || value === "mark") update("action", value) }}>
              <SelectTrigger id="fs-action" className="h-9" aria-invalid={Boolean(shown("action"))} aria-describedby={describedBy("action", "fs-action")}>
                <SelectValue placeholder="Choose action…" />
              </SelectTrigger>
                <SelectContent>
                  <SelectItem value="discard">discard</SelectItem>
                  <SelectItem value="police">police</SelectItem>
                  {scopePolicy && !form.sourceOnly && <SelectItem value="mark">mark DSCP</SelectItem>}
                </SelectContent>
              </Select>
            </div>
            {form.action === "mark" && <div className="space-y-1.5">
              <Label htmlFor="fs-dscp">DSCP (0–63)</Label>
              <Input id="fs-dscp" inputMode="numeric" value={form.dscp ?? ""} onChange={(event) => update("dscp", event.target.value)} aria-invalid={Boolean(shown("dscp"))} aria-describedby={describedBy("dscp", "fs-dscp")} className="h-9 font-mono tabular-nums" />
            </div>}
            {form.action === "police" && (
              <div className="space-y-1.5">
                <Label htmlFor="fs-rate">Rate (bps)</Label>
                <Input
                  id="fs-rate"
                  inputMode="numeric"
                  value={form.rateBps}
                  onChange={(e) => update("rateBps", e.target.value)}
                  aria-invalid={Boolean(shown("rateBps"))}
                  aria-describedby={describedBy("rateBps", "fs-rate")}
                  className="h-9 font-mono tabular-nums"
                />
              </div>
            )}
          </div>
          {fieldError("protocol", "fs-protocol")}
          {fieldError("rateBps", "fs-rate")}
          {fieldError("action", "fs-action")}
          {fieldError("dscp", "fs-dscp")}

          {!form.sourceOnly ? <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="fs-dst">Destination ports</Label>
              <Input
                id="fs-dst"
                placeholder="any"
                value={form.dstPorts}
                onChange={(e) => update("dstPorts", e.target.value)}
                aria-invalid={Boolean(shown("dstPorts"))}
                aria-describedby={describedBy("dstPorts", "fs-dst")}
                className="h-9 font-mono"
              />
              {fieldError("dstPorts", "fs-dst")}
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="fs-src">Source ports</Label>
              <Input
                id="fs-src"
                placeholder="e.g. 123, 389"
                value={form.srcPorts}
                onChange={(e) => update("srcPorts", e.target.value)}
                aria-invalid={Boolean(shown("srcPorts"))}
                aria-describedby={describedBy("srcPorts", "fs-src")}
                className="h-9 font-mono"
              />
              {fieldError("srcPorts", "fs-src")}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <Checkbox
                id="fs-fragment"
                checked={form.nonFirstFragments}
                onCheckedChange={(checked) => update("nonFirstFragments", checked === true)}
                aria-describedby={describedBy("nonFirstFragments", "fs-fragment")}
              />
              <Label htmlFor="fs-fragment">Match non-first fragments only</Label>
            </div>
            {fieldError("nonFirstFragments", "fs-fragment")}
          </div>

          <fieldset className="space-y-1.5">
            <legend className="text-sm font-medium">Packet length (bytes, with source ports)</legend>
            <div className="grid grid-cols-2 gap-3">
              <Input
                id="fs-length-min"
                aria-label="Minimum packet length"
                placeholder="min"
                inputMode="numeric"
                value={form.lengthMin}
                onChange={(e) => update("lengthMin", e.target.value)}
                aria-invalid={Boolean(shown("lengthMin"))}
                aria-describedby={describedBy("lengthMin", "fs-length")}
                className="h-9 font-mono tabular-nums"
              />
              <Input
                id="fs-length-max"
                aria-label="Maximum packet length"
                placeholder="max"
                inputMode="numeric"
                value={form.lengthMax}
                onChange={(e) => update("lengthMax", e.target.value)}
                aria-invalid={Boolean(shown("lengthMin"))}
                aria-describedby={describedBy("lengthMin", "fs-length")}
                className="h-9 font-mono tabular-nums"
              />
            </div>
            {fieldError("lengthMin", "fs-length")}
          </fieldset>
          </> : null}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-[8rem_1fr]">
            <div className="space-y-1.5">
              <Label htmlFor="fs-ttl">TTL (seconds)</Label>
              <Input
                id="fs-ttl"
                inputMode="numeric"
                value={form.ttl}
                onChange={(e) => update("ttl", e.target.value)}
                aria-invalid={Boolean(shown("ttl"))}
                aria-describedby={describedBy("ttl", "fs-ttl")}
                className="h-9 font-mono tabular-nums"
              />
              {fieldError("ttl", "fs-ttl")}
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="fs-reason">Reason</Label>
              <Input
                id="fs-reason"
                placeholder="e.g., NTP reflection toward the victim"
                value={form.reason}
                onChange={(e) => update("reason", e.target.value)}
                aria-invalid={Boolean(shown("reason"))}
                aria-describedby={describedBy("reason", "fs-reason")}
                className="h-9"
              />
              {fieldError("reason", "fs-reason")}
            </div>
          </div>

          <section aria-labelledby="fs-preview-title" className="rounded-md border bg-muted/30 p-3">
            <h3 id="fs-preview-title" className="text-xs font-semibold">Rule preview</h3>
            <p className="mt-2 break-words font-mono text-xs" aria-live="polite">
              {preview ?? "Complete the match fields to preview the rule."}
            </p>
            <p className="mt-2 text-xs text-muted-foreground">
              {Number.isInteger(Number(form.ttl)) && Number(form.ttl) > 0
                ? `Requested lifetime: ${Number(form.ttl)} seconds. ` : "Set a valid TTL. "}
              {form.action === "police" ? "The rate applies to the matching flow, across the whole destination. " : ""}
              Router enforcement is unobserved. Expiry needs the running controller.
            </p>
          </section>

          <section aria-labelledby="fs-admission-title" className="space-y-3 rounded-md border p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 id="fs-admission-title" className="text-xs font-semibold">Controller admission</h3>
              <Button type="button" variant="outline" size="sm" onClick={handleCheckAdmission} disabled={isChecking || isSubmitting || stalePickerFields}>
                {isChecking && <RefreshCw className="size-3.5 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
                {isChecking ? "Checking…" : "Check admission"}
              </Button>
            </div>
            <div role="status" aria-live="polite" className="space-y-2 text-xs">
              {admission ? (
                <>
                  <StatusPill tone={admission.outcome === "admissible" ? "success" : admission.outcome === "refused" ? "danger" : "warning"}>
                    {admission.outcome === "admissible" ? "Controller checks passed" : admission.outcome === "refused" ? "Admission refused" : "Checks unavailable"}
                  </StatusPill>
                  {admission.warning && <div role="alert" className="break-words rounded-md border border-warning/50 bg-warning/10 p-2 text-xs text-warning">{admission.warning}</div>}
                  {admission.reason && <p className="break-words">{admission.reason}</p>}
                  {admission.candidate && (
                    <>
                      <p className="break-words font-mono">{formatFlowSpecRule({ ...admission.candidate.scope, vpn_scope: admission.candidate.vpn_scope, action_type: admission.candidate.action.action_type, dscp: admission.candidate.action.dscp, rate_bps: admission.candidate.action.rate_bps ?? null })}</p>
                      {admission.candidate.action.action_type === "police" && <p className="font-mono">Police rate: {admission.candidate.action.rate_bps} bps</p>}
                      <p className="text-muted-foreground">
                        {admission.candidate.customer_id ? `Customer ${admission.candidate.customer_id}` : "No customer attribution"}
                        {` · POP ${admission.candidate.pop} · ${admission.candidate.ttl_seconds}s requested · ${admission.mode}`}
                      </p>
                      {admission.candidate.expires_at_cap && <p className="text-muted-foreground">Lifetime cap <time dateTime={admission.candidate.expires_at_cap}>{formatTime(admission.candidate.expires_at_cap)}</time>.</p>}
                    </>
                  )}
                  <p className="text-muted-foreground">Checked <time dateTime={admission.checked_at}>{formatTime(admission.checked_at)}</time>.</p>
                </>
              ) : admissionError ? <p className="break-words text-warning">{admissionError}</p>
                : <p className="text-muted-foreground">Optionally check current ownership, safelists, limits and adapter support before creating.</p>}
              {ownershipUnchecked && (
                <p className="break-words text-warning">
                  {admission?.candidate ? ADMISSION_UNCHECKED : OWNERSHIP_UNCHECKED}
                </p>
              )}
              {knownWarning && admission?.warning !== knownWarning && (
                <div role="alert" className="break-words rounded-md border border-warning/50 bg-warning/10 p-2 text-xs text-warning">{knownWarning}</div>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              No intent is saved and no capacity is reserved. Creation rechecks. Speaker availability and route ownership at the speaker, acceptance, export and router enforcement are unobserved.
            </p>
          </section>

          {error && (
            <div role="alert" className="break-words rounded-md border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive">
              {error}
            </div>
          )}

          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => {
              invalidateAdmission()
              onOpenChange(false)
            }} disabled={isSubmitting}>
              Cancel
            </Button>
            {pendingConfirmation ? (
              <Button type="button" size="sm" onClick={handleCreateAnyway} disabled={isSubmitting}>
                {isSubmitting ? (
                  <>
                    <RefreshCw className="size-3.5 animate-spin" aria-hidden="true" />
                    Submitting…
                  </>
                ) : (
                  "Create anyway"
                )}
              </Button>
            ) : (
              <Button type="submit" size="sm" disabled={isSubmitting || stalePickerFields || (form.sourceOnly === true && form.confirmDestinationAny !== true)}>
                {isSubmitting ? (
                  <>
                    <RefreshCw className="size-3.5 animate-spin" aria-hidden="true" />
                    Submitting…
                  </>
                ) : (
                  "Create rule"
                )}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
