import { ArrowUpRight } from "lucide-react"
import { StatusDot } from "@/components/dashboard/rule-parts"
import type { Event } from "@/lib/api"
import { formatConfidence, isConfidence } from "@/lib/confidence"
import { formatBps, formatPps } from "@/lib/format"
import { attackOf, outcomeOf, rateOf, type ReportFacts } from "@/lib/report"
import { cn } from "@/lib/utils"

// What the lists show of a report.

/** Low confidence stands out. It is evidence, not a state. */
export function Confidence({ value }: { value: number | null }) {
  const isKnown = isConfidence(value)

  return <span className={isKnown ? (value < 0.5 ? "text-warning" : "text-foreground") : "text-muted-foreground"}>{formatConfidence(value)}</span>
}

export function ReportResult({ event, className }: { event: Event; className?: string }) {
  const { label, tone } = outcomeOf(event)

  return <span title={event.outcome_reason ?? undefined} className={cn("flex min-w-0 items-center gap-2", className)}><StatusDot tone={tone} /><span className={cn("truncate", tone === "bad" && "font-medium text-destructive")}>{label}</span></span>
}

/** Whether the attack goes on, for a detector that reports the end of each attack. */
export function AttackNow({ event: { attack }, className }: { event: Event; className?: string }) {
  if (!attack) return null
  const { label, tone } = attackOf(attack)

  return <span className={cn("flex min-w-0 items-center gap-2", className)}><StatusDot tone={tone} /><span className={cn("truncate", tone === "bad" && "font-medium text-destructive")}>{label}</span></span>
}

/** For a place with one line: that an attack goes on says more than what came of its report. */
export function ReportState({ event, className }: { event: Event; className?: string }) {
  return event.attack && event.attack.state !== "ended" ? <AttackNow event={event} className={className} /> : <ReportResult event={event} className={className} />
}

export function ReportRate({ event }: { event: ReportFacts }) {
  if (event.action === "unban") return <span className="text-muted-foreground">Attack ended</span>
  const { bps, pps, isOutgoing } = rateOf(event)

  if (bps === null && pps === null) return <span className="text-muted-foreground">No rate</span>

  return (
    <span className="inline-flex items-baseline gap-1 whitespace-nowrap tabular-nums">
      {isOutgoing ? <><ArrowUpRight aria-hidden="true" className="size-3.5 self-center text-muted-foreground" /><span className="sr-only">Sends </span></> : null}
      {bps === null ? formatPps(pps) : formatBps(bps)}
    </span>
  )
}
