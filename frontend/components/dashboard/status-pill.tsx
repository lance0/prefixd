import type { ReactNode } from "react"
import { cn } from "@/lib/utils"
import { EVENT_OUTCOMES, type Attack, type EventOutcome, type Mitigation, type SignalGroup } from "@/lib/api"

/**
 * Status colour is reserved for state. Every pill pairs a dot (or icon) and a
 * text label with the hue, so it still reads in grayscale. Unknown values map
 * to neutral: an unrecognised state must never look healthy.
 */
export type StatusTone = "success" | "warning" | "danger" | "info" | "neutral"

const TONE_CLASSES: Record<StatusTone, string> = {
  success: "border-success/30 bg-success/10 text-success",
  warning: "border-warning/30 bg-warning/10 text-warning",
  danger: "border-destructive/30 bg-destructive/10 text-destructive",
  info: "border-info/30 bg-info/10 text-info",
  neutral: "border-border bg-muted/50 text-muted-foreground",
}

export function mitigationTone(status: Mitigation["status"] | string): StatusTone {
  switch (status) {
    case "active":
      return "success"
    case "pending":
      return "warning"
    case "escalated":
    case "rejected":
      return "danger"
    default:
      return "neutral"
  }
}

/** Service, connection and BGP session states. */
export function healthTone(state: string): StatusTone {
  switch (state.toLowerCase()) {
    case "ok":
    case "up":
    case "healthy":
    case "connected":
    case "established":
    case "observed":
      return "success"
    case "degraded":
    case "connecting":
    case "stale":
      return "warning"
    case "error":
    case "failed":
    case "down":
    case "disconnected":
    case "idle": // From here on, BGP FSM states short of established: the session is not carrying routes.
    case "connect":
    case "active":
    case "opensent":
    case "openconfirm":
      return "danger"
    default:
      return "neutral"
  }
}

export function signalGroupTone(status: SignalGroup["status"] | string, corroborated = false): StatusTone {
  if (status !== "open") return "neutral"

  return corroborated ? "success" : "info"
}

/** Audit actions: only rejections and escalations need attention; the rest stay neutral. */
export function auditActionTone(action: string): StatusTone {
  const normalized = action.toLowerCase()

  return normalized === "reject" || normalized === "escalate" ? "danger" : "neutral"
}

const OPERATIONS_CAUSE_LABELS = new Map([
  ["withdrawal_pending", "pending withdrawals"],
  ["speaker_observation", "speaker observation failing"],
  ["reconciliation_failing", "reconciliation failing"],
])

/** Operator text for operations incident causes; an unknown cause shows its code. */
export function operationsCauseText(causes: string[]): string {
  return causes.map(cause => OPERATIONS_CAUSE_LABELS.get(cause) ?? cause).join(", ")
}

export const EVENT_OUTCOME_LABELS: Record<EventOutcome, string> = {
  mitigated: "Mitigation created",
  extended: "Mitigation extended",
  dry_run: "Dry run",
  guardrail_rejected: "Guardrail refused",
  safelisted: "Safelisted",
  no_playbook: "No playbook",
  not_owned: "Not in inventory",
  awaiting_corroboration: "Corroboration not met",
  conflict: "Conflict",
  failed: "Failed",
  withdrawn: "Withdrawn",
  no_active_mitigation: "Nothing to withdraw",
  unban_deferred: "Unban deferred",
  paused: "Automation paused",
  not_recorded: "Outcome not recorded",
}

/**
 * Refusals and failures need attention. A created or extended mitigation is not
 * proof of speaker acceptance or router enforcement, so it is never shown as
 * healthy; the linked mitigation's status is authoritative.
 */
export function eventOutcomeTone(outcome: string): StatusTone {
  switch (outcome) {
    case "guardrail_rejected":
    case "conflict":
    case "failed":
      return "danger"
    case "safelisted":
    case "no_playbook":
    case "paused":
      return "warning"
    case "mitigated":
    case "extended":
    case "dry_run":
    case "awaiting_corroboration":
      return "info"
    default:
      return "neutral"
  }
}

/** An event's outcome; missing or unknown values read as not recorded. */
export function EventOutcomePill({ outcome }: { outcome?: string | null }) {
  const known = EVENT_OUTCOMES.find((value) => value === outcome) ?? "not_recorded"

  return <StatusPill tone={eventOutcomeTone(known)}>{EVENT_OUTCOME_LABELS[known]}</StatusPill>
}

const ATTACK_ENDS = new Map([
  ["unban", "by the detector"],
  ["withdrawal", "by withdrawal"],
  ["safelist", "by the safelist"],
  ["setting", "by a setting change"],
  ["max_age", "at the maximum age"],
  ["mode", "by a mode change"],
])

/** An open attack is never shown as healthy: a live rule is not proof of enforcement. */
export function AttackPill({ attack, className }: { attack: Attack; className?: string }) {
  if (attack.state === "ended") {
    return <StatusPill tone="neutral" className={className}>Attack ended {ATTACK_ENDS.get(attack.ended_by ?? "")}</StatusPill>
  }

  switch (attack.coverage) {
    case "all":
      return <StatusPill tone="info" className={className}>Attack open</StatusPill>
    case "some":
      return <StatusPill tone="warning" className={className}>Attack open, some rules missing</StatusPill>
    case "none":
      return <StatusPill tone="danger" className={className}>Attack open, no rule</StatusPill>
    default:
      return <StatusPill tone="danger" className={className}>Attack open, rule unknown</StatusPill>
  }
}

interface StatusPillProps {
  tone: StatusTone
  children: ReactNode
  /** Replaces the dot, e.g. a lucide icon with aria-hidden. */
  icon?: ReactNode
  className?: string
}

export function StatusPill({ tone, children, icon, className }: StatusPillProps) {
  return (
    <span
      data-tone={tone}
      className={cn(
        "inline-flex w-fit shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-xs font-medium [&>svg]:size-3",
        TONE_CLASSES[tone],
        className,
      )}
    >
      {icon ?? <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />}
      {children}
    </span>
  )
}

/** Neutral metadata label (vector, source, profile, role): never coloured. */
export function Tag({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex w-fit shrink-0 items-center whitespace-nowrap rounded-sm border px-1.5 py-0.5 text-xs text-muted-foreground",
        className,
      )}
    >
      {children}
    </span>
  )
}

/**
 * Admitting mode as neutral metadata, never status colour. Enforced renders
 * nothing; anything else that is not dry-run is unknown and shown only when asked.
 */
export function OriginTag({ origin, showUnknown = false }: { origin?: string | null; showUnknown?: boolean }) {
  if (origin === "enforced") return null

  if (origin === "dry-run") return <Tag>Simulation</Tag>

  return showUnknown ? <Tag>Origin unknown</Tag> : null
}
