"use client"

import { useState, type ReactNode } from "react"
import dynamic from "next/dynamic"
import { ChevronRight, CircleHelp } from "lucide-react"
import { Address, StatusDot, StatusIcon } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { ENDED_READ, type Need, type OverviewData } from "@/hooks/use-overview"
import type { AttackRatesView } from "@/hooks/use-attack-rates"
import { usePermissions } from "@/hooks/use-permissions"
import { openAddRule } from "@/lib/add-rule"
import type { HealthResponse } from "@/lib/api"
import { formatBps } from "@/lib/format"
import type { Tone } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

// What the Overview and the Live view have in common.

/** Whether there is a time to draw, and a rate in it. */
export const canDraw = ({ span, attacks }: AttackRatesView) => span[0] < span[1] && attacks.some(({ peak }) => peak !== null)

export const ROUTER_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#router-configuration"

/** The speaker answered and reported no BGP peers. */
export const noRouterSetUp = (health: HealthResponse | undefined) =>
  health?.gobgp.status === "connected" && health.router_sessions?.status === "no_peers"

/** How many attacks there are, as the title says it. "3+" when there can be more. */
export function openWords({ counts, countsKnown }: Pick<OverviewData, "counts" | "countsKnown">): string {
  return `${counts.on || counts.from}${countsKnown ? "" : "+"}`
}

/** The highest sum of the hour. A rate of 0 was reported; no rate at all is not known to be 0. */
export function highestWords({ attacks, highest }: Pick<OverviewData, "attacks" | "highest">): string | null {
  return attacks.some(({ peak }) => peak !== null) ? formatBps(highest) : null
}

/** What the ended rules leave out, or null when nothing is missing. */
export function endedNote(endedIs: OverviewData["endedIs"]): string | null {
  if (endedIs === "unknown") return "The ended rules could not be loaded, so some can be missing."

  return endedIs === "newest" ? `Only the ${ENDED_READ} newest of the ended rules were checked.` : null
}

export const RatesChart = dynamic(() => import("@/components/dashboard/rates-chart"), {
  ssr: false,
  loading: () => <Skeleton className="size-full" />,
})

/** What is selected, and how to select something else. Items carry their ID in `data-item`. */
export interface Selection {
  id: string | null
  select: (id: string) => void
}

const UNITS = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"]

/** One decimal, so that the number and its unit keep their width while it changes. */
export function BigRate({ bps, unitClassName }: { bps: number; unitClassName?: string }) {
  const step = bps < 1000 ? 0 : Math.min(UNITS.length - 1, Math.floor(Math.log10(bps) / 3))

  return (
    <span className="inline-flex items-baseline gap-1.5 proportional-nums">
      {(bps / 1000 ** step).toFixed(step > 0 ? 1 : 0)}
      <span className={cn("text-base font-normal tracking-normal text-muted-foreground", unitClassName)}>{UNITS[step]}</span>
    </span>
  )
}

/** The numbers of the Live view and the wall. Null is unknown; undefined is not loaded yet. */
export interface Figures {
  /** Bits per second. */
  traffic: number | null | undefined
  attacks: string | null | undefined
  rules: number | null | undefined
  highest: string | null | undefined
}

export function figuresOf(data: OverviewData): Figures {
  const { attacks, rates, rules, status, total } = data
  const noReports = rates.status === "loading" ? undefined : null
  const hasReports = rates.page !== undefined

  return {
    traffic: hasReports ? total : noReports,
    attacks: hasReports ? openWords(data) : noReports,
    rules: status === "current" || status === "stale" ? rules.length : status === "loading" ? undefined : null,
    highest: hasReports ? highestWords(data) ?? (attacks.length > 0 ? null : "None") : noReports,
  }
}

const MOST_NEEDS = 4

/** Rules in trouble and attacks without a rule. Nothing is there when nothing waits for a person. */
export function Needs({ data: { needs, needsUnknown }, selection }: { data: OverviewData; selection: Selection }) {
  const [showsAll, setShowsAll] = useState(false)
  const { canWithdraw } = usePermissions()
  const shown = showsAll ? needs : needs.slice(0, MOST_NEEDS)

  if (needs.length === 0 && !needsUnknown) return null

  return (
    <Card size="sm" className="gap-0 py-0" role="region" aria-label="Needs you">
      <ul className="divide-y">
        {shown.map((need) => <NeedLine key={need.id} need={need} selection={selection} canAdd={canWithdraw} />)}
        {needsUnknown ? (
          <li className="flex items-center gap-3 px-4 py-2.5 @max-3xs:gap-2 @max-3xs:px-2.5"><CircleHelp aria-hidden="true" className="size-4 shrink-0 text-warning" /><p className="text-pretty"><span className="font-medium">Attacks without a rule could not all be read.</span> <span className="text-muted-foreground">There may be more than this page shows.</span></p></li>
        ) : null}
        {needs.length > shown.length ? (
          <li><button type="button" onClick={() => setShowsAll(true)} className="w-full px-4 py-2.5 text-left text-muted-foreground hover:text-foreground">Show {needs.length - shown.length} more</button></li>
        ) : null}
      </ul>
    </Card>
  )
}

function NeedLine({ need, selection, canAdd }: { need: Need; selection: Selection; canAdd: boolean }) {
  const isSelected = selection.id === need.id

  return (
    <li className={cn("relative flex items-center gap-3 px-4 py-2.5 hover:bg-foreground/3 @max-3xs:flex-wrap @max-3xs:gap-2 @max-3xs:px-2.5", isSelected && "bg-foreground/5")}>
      <StatusIcon tone={need.tone} className="max-sm:mt-0.5 max-sm:self-start" />
      <button type="button" data-item={need.id} aria-current={isSelected || undefined} onClick={() => selection.select(need.id)} className="min-w-0 flex-1 text-left text-pretty outline-none @max-3xs:basis-2/3 after:absolute after:inset-0 focus-visible:after:ring-2 focus-visible:after:ring-ring focus-visible:after:ring-inset">
        <Address className="mr-3 @max-3xs:mr-0 @max-3xs:block">{need.address}</Address>
        <span className={cn("font-medium", need.tone === "bad" ? "text-destructive" : "text-warning")}>{need.problem}</span>{" "}
        <span className="text-muted-foreground max-sm:hidden">{need.detail}</span>
      </button>
      {need.rule || !canAdd
        ? <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-muted-foreground @max-3xs:hidden" />
        : <Button variant="outline" size="sm" className="relative bg-card @max-3xs:ml-auto" onClick={() => openAddRule()}>Add rule</Button>}
    </li>
  )
}

/** "Older reports are not loaded, so this begins at 14:20." Empty when the whole time is there. */
export function useCoverage({ status, shortened, span, attacks }: AttackRatesView): string {
  const { formatTick } = useTimeFormat()

  const missing = attacks.filter(({ peak, reports }) => peak === null && reports > 0).length
  const earlier = attacks.filter(({ reports }) => reports === 0).length
  const partly = attacks.filter(({ peak, unrated }) => peak !== null && unrated.includes(true)).length

  return [
    status === "stale" ? `No new reports since ${formatTick(span[1])}.` : "",
    shortened && status !== "failed" && status !== "loading" ? `Older reports are not loaded, so this begins at ${formatTick(span[0])}.` : "",
    missing > 0 ? `${missing} ${missing === 1 ? "attack is" : "attacks are"} not drawn: the detectors sent no rate.` : "",
    earlier > 0 ? `${earlier} open ${earlier === 1 ? "attack was" : "attacks were"} last reported before this time.` : "",
    partly > 0 ? `${partly} ${partly === 1 ? "attack was" : "attacks were"} reported without a rate for a time, so the chart is too low there.` : "",
  ].filter(Boolean).join(" ")
}

interface Check {
  label: string
  value: string
  tone: Tone
  /** Optional guide link on this row. */
  href?: string
  link?: string
}

/** Whether prefixd would act on the next attack. */
export function readiness(health: HealthResponse): Check[] {
  const { automation, mode, gobgp } = health
  const isOn = automation?.state === "active"
  const isConnected = gobgp.status === "connected"
  const routers = routersOf(health)

  return [
    { label: "Automation", value: isOn ? "On" : automation?.state === "paused" ? "Paused" : "Unknown", tone: isOn ? "ok" : "warn" },
    { label: "Mode", value: mode === "enforced" ? "Enforced" : mode === "dry-run" ? "Dry run" : "Unknown", tone: mode === "enforced" ? "ok" : "warn" },
    { label: "Speaker", value: isConnected ? "Connected" : gobgp.status === "unsupported" ? "Not known" : "Not connected", tone: isConnected ? "ok" : gobgp.status === "unsupported" ? "muted" : "bad" },
    ...(routers === "none"
      ? [{ label: "Routers", value: "No router set up", tone: "muted" as const, href: ROUTER_GUIDE, link: "Router configuration" }]
      : routers
        ? [{ label: "Routers", value: `${routers.up} of ${routers.watched} connected`, tone: routers.up >= routers.watched ? "ok" as const : "bad" as const }]
        : []),
  ]
}

/** The sessions of the routers that should be up, "none" when the speaker reports no peers, or null when not observed. */
export function routersOf(health: HealthResponse | undefined): { up: number; watched: number } | "none" | null {
  if (health && noRouterSetUp(health)) return "none"
  const routers = health?.router_sessions

  if (!health?.speaker?.capabilities.peer_observer || routers?.status !== "observed") return null

  return { up: routers.established ?? 0, watched: (routers.configured ?? 0) - (routers.disabled ?? 0) }
}

/** Beside an empty list. */
export function Ready({ health }: { health: HealthResponse | undefined }) {
  if (!health) return null

  return (
    <Card className="gap-0 py-0" role="region" aria-label="Ready for the next attack">
      <h2 className="flex h-14 items-center border-b px-4 font-medium">Ready for the next attack</h2>
      <dl className="divide-y">
        {readiness(health).map(({ label, value, tone, href, link }) => (
          <div key={label} className="flex min-h-12 items-center justify-between gap-4 px-4">
            <dt className="shrink-0 text-muted-foreground">{label}</dt>
            <dd className="flex min-w-0 flex-wrap items-center justify-end gap-2 text-right">
              <StatusDot tone={tone} />{value}
              {href && link ? <a href={href} target="_blank" rel="noopener noreferrer" className="rounded-sm underline underline-offset-4 hover:text-foreground">{link}<span className="sr-only"> (opens in a new tab)</span></a> : null}
            </dd>
          </div>
        ))}
      </dl>
    </Card>
  )
}

/** Words in the place of a chart that has nothing to draw. */
export function NothingDrawn({ rates }: { rates: AttackRatesView }): ReactNode {
  const { formatTick } = useTimeFormat()

  if (rates.status === "loading") return <Skeleton className="size-full" />

  const [lead, rest] = rates.status === "failed"
    ? ["The reports could not be loaded", "The page keeps trying."]
    : rates.span[0] === rates.span[1]
      ? ["Too many reports to draw", "The loaded ones do not reach back far enough."]
      : rates.attacks.some(({ reports }) => reports > 0)
        ? ["No rates to draw", "The detectors reported attacks, but sent no rate with them."]
        : ["No reports to draw", `Detectors have reported nothing since ${formatTick(rates.span[0])}.`]

  return (
    <div className="flex size-full flex-col items-center justify-center rounded-lg border border-dashed px-6 text-center text-balance">
      <p className="font-medium">{lead}</p>
      <p className="mt-1 text-muted-foreground">{rest}</p>
    </div>
  )
}
