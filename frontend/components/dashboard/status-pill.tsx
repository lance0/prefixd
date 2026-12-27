import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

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

const OPERATIONS_CAUSE_LABELS = new Map([
  ["withdrawal_pending", "pending withdrawals"],
  ["speaker_observation", "speaker observation failing"],
  ["reconciliation_failing", "reconciliation failing"],
  ["router_session_down", "router session down"],
  ["detector_silent", "a detector missed its heartbeat"],
  ["detector_traffic_stale", "a detector's traffic counters are not advancing"],
])

const OPERATIONS_KIND_LABELS = new Map([
  ["controller", "Controller"],
  ["detector", "Detector"],
])

/** Operator text for an operations incident class; an unknown kind shows its code. */
export function operationsKindLabel(kind: string): string {
  return OPERATIONS_KIND_LABELS.get(kind) ?? kind
}

/** Operator text for operations incident causes; an unknown cause shows its code. */
export function operationsCauseText(causes: string[]): string {
  return causes.map(cause => OPERATIONS_CAUSE_LABELS.get(cause) ?? cause).join(", ")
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
