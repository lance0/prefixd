"use client"

import type { ReactNode } from "react"
import { Ban, CircleAlert, CircleCheck, CircleDashed, CircleSlash, Gauge, Info, LoaderCircle, Tag, TriangleAlert } from "lucide-react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { TimeLeft } from "@/components/dashboard/time-left"
import { Badge } from "@/components/ui/badge"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useEverySecond } from "@/hooks/use-controller-now"
import { rateNow, type Attack } from "@/lib/attack-rates"
import { formatBps, formatRelative } from "@/lib/format"
import { STOPS_SOON_MS } from "@/lib/rule-ending"
import { actionWords, type RuleActionFields, type RuleRow, type Tone } from "@/lib/rule-row"
import { durationWords } from "@/lib/rule-words"
import { cn } from "@/lib/utils"

// The small parts of a rule that the table, the Live view and the panel share.

export const TONE_TEXT: Record<Tone, string> = {
  ok: "text-success", busy: "text-muted-foreground", warn: "text-warning", bad: "text-destructive", muted: "text-muted-foreground",
}

const TONE_ICON = { ok: CircleCheck, busy: LoaderCircle, warn: CircleAlert, bad: TriangleAlert, muted: CircleDashed }

/** Decoration: a word always stands beside it. */
export function StatusDot({ tone, className }: { tone: Tone; className?: string }) {
  return <span aria-hidden="true" data-tone={tone} className={cn("size-2 shrink-0 rounded-full", TONE_TEXT[tone], tone === "muted" || tone === "busy" ? "border-[1.5px] border-current" : "bg-current", className)} />
}

export function StatusIcon({ tone, className }: { tone: Tone; className?: string }) {
  const Icon = TONE_ICON[tone]

  return <Icon aria-hidden="true" data-tone={tone} className={cn("size-4 shrink-0", TONE_TEXT[tone], className)} />
}

export function StatusWord({ row, className }: { row: Pick<RuleRow, "tone" | "label">; className?: string }) {
  return <span className={cn(row.tone === "bad" && "font-medium text-destructive", row.tone === "warn" && "font-medium text-warning", className)}>{row.label}</span>
}

const ACTION_ICON = { police: Gauge, discard: Ban, mark: Tag, blackhole: CircleSlash }

export function RuleAction({ rule }: { rule: RuleActionFields }) {
  const Icon = ACTION_ICON[rule.action_type]

  return <Badge variant="outline" className="text-foreground"><Icon aria-hidden="true" className="text-muted-foreground" />{actionWords(rule)}</Badge>
}

const RING = 2 * Math.PI * 6

/** How much of its last lifetime a rule has left; a new report starts a new one. */
export function TimeRing({ row }: { row: RuleRow }) {
  const whole = row.end - Date.parse(row.mitigation.updated_at)
  const share = useEverySecond((now) => (whole > 0 ? Math.round(Math.min(1, Math.max(0, (row.end - now) / whole)) * 50) / 50 : 0))

  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className="size-4 shrink-0 -rotate-90">
      <circle cx="8" cy="8" r="6" fill="none" strokeWidth="2" className="stroke-foreground/12" />
      <circle cx="8" cy="8" r="6" fill="none" strokeWidth="2" strokeDasharray={`${share * RING} ${RING}`} className={row.tone === "bad" ? "stroke-destructive" : "stroke-foreground/60"} />
    </svg>
  )
}

/** The end of a rule: a countdown while it is ahead, else when it was. */
export function RuleEnd({ row, ring = false }: { row: RuleRow; ring?: boolean }) {
  const { formatTick } = useTimeFormat()

  if (row.state.group === "ended") return <span className="text-muted-foreground tabular-nums">{formatTick(row.end)}</span>

  return <span className={cn("items-center gap-2 whitespace-nowrap", ring ? "flex" : "inline-flex")}>{ring ? <TimeRing row={row} /> : null}<TimeLeft state={row.state} expiresAt={row.mitigation.expires_at} /></span>
}

/** When the rule of an open attack stops by itself. */
export function StopTime({ at }: { at: string }) {
  const { formatTime } = useTimeFormat()
  const isSoon = useEverySecond((now) => (Date.parse(at) - now < STOPS_SOON_MS ? 1 : 0)) === 1

  return <time dateTime={at} className={cn("tabular-nums", isSoon && "font-medium text-warning")}>{formatTime(at)}</time>
}

/** "2m ago", moving by itself. */
export function Ago({ at }: { at: string | number }) {
  const { formatTime } = useTimeFormat()
  const words = useEverySecond((now) => (now - new Date(at).getTime() < 10_000 ? "just now" : formatRelative(at, now)))

  return <time dateTime={new Date(at).toISOString()} title={formatTime(at)} className="whitespace-nowrap tabular-nums">{words}</time>
}

/** What the detectors say about the attack behind a rule now. For an ended rule: how long it lasted. */
export function RuleRate({ row, attack, reportsAreKnown }: { row: RuleRow; attack: Attack | null; reportsAreKnown: boolean }) {
  if (row.state.group === "ended") return <span className="tabular-nums">{durationWords(row.end - row.start)}</span>
  const bps = rateNow(attack)

  if (bps > 0) return <span className="tabular-nums">{formatBps(bps)}</span>

  return <span className="text-muted-foreground">{attack ? <Ago at={attack.last.ingested_at} /> : reportsAreKnown ? "No reports" : "Unknown"}</span>
}

/** A line without axes, with a gap where no rate is known; the number beside it says what it is. Plain SVG, since there can be many. */
export function Spark({ attack, color, className }: { attack: Attack; color: string; className?: string }) {
  const { times, bps, unrated } = attack
  const top = Math.max(1, ...bps)
  const whole = Math.max(1, (times.at(-1) ?? times[0]) - times[0])
  let line = ""
  let fill = ""

  bps.forEach((rate, index) => {
    if (unrated[index]) return
    const x = (((times[index] - times[0]) / whole) * 100).toFixed(1)
    const point = `${x},${(31 - (rate / top) * 29).toFixed(1)}`
    const begins = index === 0 || unrated[index - 1]
    line += `${begins ? "M" : "L"}${point}`
    fill += `${begins ? `M${x},32` : ""}L${point}${index === bps.length - 1 || unrated[index + 1] ? `L${x},32Z` : ""}`
  })

  return (
    <svg viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true" className={cn("overflow-visible", className)}>
      <path d={fill} fill={color} fillOpacity={0.14} />
      <path d={line} fill="none" stroke={color} className="stroke-[0.09375rem]" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
    </svg>
  )
}

/** Always there, never loud: what an "active" rule does not say. */
export function RouterNote() {
  return (
    <Tooltip>
      <TooltipTrigger aria-label="What active means" className="inline-flex size-6 items-center justify-center rounded-md text-muted-foreground hover:text-foreground">
        <Info className="size-3.5" />
      </TooltipTrigger>
      <TooltipContent className="max-w-64 text-pretty">
        Active means the speaker holds the rule and no export problem is reported. Routers do not report whether they apply a rule.
      </TooltipContent>
    </Tooltip>
  )
}

export function Address({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn("font-mono text-[0.8125rem] font-medium", className)}>{children}</span>
}
