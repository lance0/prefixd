"use client"

import { memo, useMemo, type ReactNode } from "react"
import Link from "next/link"
import { ShieldCheck, ShieldOff } from "lucide-react"
import { Legend } from "@/components/dashboard/overview/legend"
import { BigRate, canDraw, endedNote, figuresOf, NothingDrawn, RatesChart, useCoverage, type Figures, type Selection } from "@/components/dashboard/overview/parts"
import { Match } from "@/components/dashboard/provider-status"
import { Address, Ago, RouterNote, RuleEnd, Spark, StatusDot, StatusIcon, StatusWord } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Skeleton } from "@/components/ui/skeleton"
import { useTick } from "@/hooks/use-attack-rates"
import type { OverviewData } from "@/hooks/use-overview"
import { attackKey, MINUTE, rateNow, slotColor, type Attack } from "@/lib/attack-rates"
import { formatBps } from "@/lib/format"
import { clockTicks, seriesOf } from "@/lib/rates-chart"
import { actionWords, noRuleWords, RULE_UNKNOWN, vectorName, type RuleRow, type Tone } from "@/lib/rule-row"
import { cn } from "@/lib/utils"
import { Setup } from "./setup"

function Figure({ label, children, aside }: { label: string; children: ReactNode; aside?: ReactNode }) {
  return (
    <div>
      <dt className="flex h-5 items-center gap-0.5 whitespace-nowrap text-muted-foreground">{label}{aside}</dt>
      <dd className="h-7 text-xl leading-7 font-medium tracking-tight whitespace-nowrap">{children}</dd>
    </div>
  )
}

function Hero({ data, selection }: { data: OverviewData; selection: Selection }) {
  const { attacks, rates, rules, ended, slotOf } = data
  const both = useMemo(() => [...rules, ...ended], [rules, ended])
  const series = seriesOf(attacks, slotOf)
  const coverage = useCoverage(rates)
  const figures = figuresOf(data)
  const words = (figure: Figures[keyof Figures]) => (figure === undefined ? <Skeleton className="h-7 w-14" /> : figure ?? "Unknown")

  return (
    <section aria-label="Reported traffic">
      <dl className="flex flex-wrap items-end gap-x-8 gap-y-4 md:gap-x-10">
        <div className="mr-auto max-sm:basis-full">
          <dt className="text-muted-foreground">Reported traffic{rates.status === "stale" ? <span className="text-warning">, out of date</span> : null}</dt>
          <dd className="mt-1 h-12 text-5xl leading-12 font-semibold tracking-[-0.03em]">
            {figures.traffic != null ? <BigRate bps={figures.traffic} unitClassName="text-2xl tracking-tight" /> : figures.traffic === undefined ? <Skeleton className="h-12 w-52" /> : <span className="text-3xl tracking-tight text-muted-foreground">Unknown</span>}
          </dd>
        </div>
        <Figure label="Attacks">{words(figures.attacks)}</Figure>
        <Figure label="Active rules" aside={<RouterNote />}>{words(figures.rules)}</Figure>
        <Figure label="Highest this hour">{words(figures.highest)}</Figure>
      </dl>
      <div className={cn("mt-3 h-52", (canDraw(rates) || rates.status === "loading") && "-mx-4 lg:-mx-6")}>
        {canDraw(rates) ? <RatesChart kind="wall" rates={rates} slotOf={slotOf} rules={both} onSelect={selection.select} className="h-52" /> : <NothingDrawn rates={rates} />}
      </div>
      <div className="mt-2 flex min-h-4 flex-wrap justify-between gap-x-8 gap-y-1 text-xs text-muted-foreground"><Legend series={series} className="text-foreground" />{coverage ? <p>{coverage}</p> : null}</div>
    </section>
  )
}

/** Two rows of cards at most; the others stay a link away. */
const MOST_CARDS = 8

/** So that the cards fill their rows. */
const COLUMNS = ["", "", "@xl:grid-cols-2", "@xl:grid-cols-3", "@xl:grid-cols-2 @4xl:grid-cols-4", "@xl:grid-cols-3 @5xl:grid-cols-5", "@xl:grid-cols-3", "@xl:grid-cols-3 @4xl:grid-cols-4", "@xl:grid-cols-2 @4xl:grid-cols-4"]

const AttackCard = memo(function AttackCard({ attack, rule, rulesAreKnown, isRuleDue, place, color, isSelected, onSelect }: { attack: Attack; rule: RuleRow | null; rulesAreKnown: boolean; isRuleDue: boolean; place: string | null; color: string; isSelected: boolean; onSelect: (id: string) => void }) {
  const bps = rateNow(attack)
  const id = rule?.id ?? attack.key

  return (
    <li className={cn("relative flex animate-[appear_200ms_ease-out] flex-col rounded-xl bg-card ring-1 ring-foreground/10 hover:ring-foreground/25 motion-reduce:animate-none", isSelected && "ring-2 ring-foreground/40")}>
      <div className="flex items-center gap-2 px-3.5 pt-3 @max-3xs:flex-wrap">
        <span aria-hidden="true" className="size-2 shrink-0 rounded-[3px]" style={{ background: color }} />
        {/* The whole card opens the details. */}
        <button type="button" data-item={id} aria-current={isSelected || undefined} onClick={() => onSelect(id)} title={attack.address} className="min-w-0 truncate text-left outline-none after:absolute after:inset-0 after:rounded-xl focus-visible:after:ring-2 focus-visible:after:ring-ring"><Address>{attack.address}</Address></button>
        <span className="ml-auto shrink-[99] truncate text-xs text-muted-foreground @max-3xs:ml-4">{vectorName(attack.vector)}</span>
      </div>
      <div className="flex min-h-12 items-center justify-between gap-x-4 px-3.5 @max-3xs:flex-wrap">
        <p className="shrink-0 text-xl font-semibold tracking-tight">
          {bps > 0
            ? <BigRate bps={bps} unitClassName="text-sm" />
            : <span className="text-sm font-normal tracking-normal text-muted-foreground"><Ago at={attack.last.ingested_at} />{attack.last.bps === null ? "" : `, ${formatBps(attack.last.bps)}`}</span>}
        </p>
        {attack.peak === null ? <span className="text-xs text-muted-foreground">{place}</span> : <Spark attack={attack} color={color} className="h-7 w-full max-w-48 min-w-12" />}
      </div>
      <div className="flex min-h-9 items-center gap-2 border-t px-3.5 text-[0.8125rem] @max-3xs:py-2">
        {rule ? (
          <>
            {rule.tone === "ok" ? <ShieldCheck aria-hidden="true" className="size-3.5 shrink-0 text-success" /> : <StatusIcon tone={rule.tone} className="size-3.5" />}
            <span className="truncate">{rule.mitigation.upstreams && (rule.tone === "ok" || rule.tone === "muted") ? <>{actionWords(rule.mitigation)}, <Match row={rule} /></> : rule.tone === "ok" ? actionWords(rule.mitigation) : <StatusWord row={rule} />}</span>
            <span className="ml-auto text-muted-foreground"><RuleEnd row={rule} /></span>
          </>
        ) : !rulesAreKnown ? <><StatusIcon tone="warn" className="size-3.5" /><span className="truncate text-muted-foreground">{RULE_UNKNOWN}</span></> : <><ShieldOff aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground" /><span className="truncate text-muted-foreground">{isRuleDue ? null : <span className="sr-only">No rule. </span>}{noRuleWords(attack, isRuleDue)}</span></>}
      </div>
    </li>
  )
})

function Attacks({ data, selection }: { data: OverviewData; selection: Selection }) {
  const { attacks, ruleOf, due, slotOf, namesOf, status } = data
  const open = attacks.filter((attack) => attack.open)
  const shown = open.slice(0, MOST_CARDS)

  if (data.rates.status === "loading") return <Skeleton className="h-60" />

  if (open.length === 0) return null

  return (
    <section aria-label="Attacks">
      <ul className={cn("grid gap-3", COLUMNS[shown.length])}>
        {shown.map((attack) => {
          const rule = ruleOf(attack)

          return <AttackCard key={attack.key} attack={attack} rule={rule} rulesAreKnown={status === "current"} isRuleDue={due.has(attack.key)} place={namesOf(attack.address)?.service ?? null} color={slotColor(slotOf(attack))} isSelected={selection.id === (rule?.id ?? attack.key)} onSelect={selection.select} />
        })}
      </ul>
      {open.length > shown.length ? <p className="mt-3 text-muted-foreground">And {open.length - shown.length} smaller or later. <Link href="/correlation/groups" className="text-foreground underline underline-offset-4">See all attacks</Link></p> : null}
    </section>
  )
}

/** The timeline looks this far ahead, about as long as a rule lasts after its last report. */
const AHEAD = 15 * MINUTE

/** The time that is left has the color of the rule's state now. */
const LEFT_FILL: Record<Tone, string> = {
  ok: "border-success bg-success/25", busy: "border-foreground/50 bg-foreground/20", warn: "border-warning bg-warning/25",
  bad: "border-destructive bg-destructive/30", muted: "border-foreground/40 bg-foreground/15",
}

export interface Lane {
  key: string
  /** The live rule, or the one that ended last. */
  shown: RuleRow
  rows: RuleRow[]
}

/** One line for each address and attack, so that a rule that came back is beside its earlier one. */
export function lanesOf(rules: RuleRow[], ended: RuleRow[]): Lane[] {
  const lanes = new Map<string, Lane>()

  for (const row of [...rules, ...ended]) {
    const key = attackKey(row.mitigation)
    const lane = lanes.get(key)

    if (lane) lane.rows.push(row)
    else lanes.set(key, { key, shown: row, rows: [row] })
  }

  return [...lanes.values()]
}

/** The rules of one line over the time from `start` to a while after `end`, which is now. */
export function LaneBars({ rows, start, end, className }: { rows: RuleRow[]; start: number; end: number; className?: string }) {
  const { formatTick } = useTimeFormat()
  const whole = end + AHEAD - start
  const at = (t: number) => Math.min(100, Math.max(0, ((t - start) / whole) * 100))

  return (
    <div aria-hidden="true" className={cn("relative h-6", className)}>
      <span className="absolute inset-y-0 w-px bg-foreground/25" style={{ left: `${at(end)}%` }} />
      {rows.map((row) => {
        const isOver = row.state.group === "ended"
        const left = at(row.start)
        const right = at(row.end)
        const now = isOver ? right : at(Math.min(end, row.end))

        return (
          <span key={row.id} title={`${actionWords(row.mitigation)}, ${formatTick(row.start)} to ${formatTick(row.end)}`} className="absolute inset-y-0 flex min-w-1 overflow-hidden rounded-md" style={{ left: `${left}%`, width: `${right - left}%` }}>
            <span className={cn("h-full", isOver ? "bg-foreground/22" : "bg-foreground/9")} style={{ width: `${((now - left) / Math.max(0.01, right - left)) * 100}%` }} />
            {isOver ? null : <span className={cn("h-full flex-1 border-r-2", LEFT_FILL[row.tone])} />}
          </span>
        )
      })}
    </div>
  )
}

const MOST_LANES = 12

const GRID = "@2xl:grid-cols-[14rem_1fr_7rem]"

const LaneLine = memo(function LaneLine({ lane: { shown, rows }, start, end, isSelected, onSelect }: { lane: Lane; start: number; end: number; isSelected: boolean; onSelect: (id: string) => void }) {
  const isLive = shown.state.group !== "ended"

  return (
    <li onClick={() => onSelect(shown.id)} className={cn("grid cursor-pointer grid-cols-[1fr_auto] items-center gap-x-6 gap-y-2 border-t px-2 py-2.5 hover:bg-foreground/3 @max-3xs:grid-cols-1 @2xl:h-13 @2xl:py-0", GRID, isSelected && "bg-foreground/5")}>
      <div className="min-w-0">
        <span className="flex items-center gap-2"><StatusDot tone={shown.tone} /><button type="button" data-item={shown.id} aria-current={isSelected || undefined} title={shown.address} className="min-w-0 truncate rounded-sm text-left"><Address className={isLive ? "" : "font-normal text-muted-foreground"}>{shown.address}</Address></button></span>
        <span className="block truncate pl-4 text-xs text-muted-foreground">{actionWords(shown.mitigation)}{shown.mitigation.upstreams ? "," : ""} <Match row={shown} /></span>
      </div>
      <LaneBars rows={rows} start={start} end={end} className="@max-2xl:order-last @max-2xl:col-span-full @max-2xl:h-4" />
      <div className="text-right whitespace-nowrap @max-3xs:pl-4 @max-3xs:text-left">
        {!isLive ? <span className="text-muted-foreground">Ended <Ago at={shown.end} /></span> : shown.tone === "ok" ? <RuleEnd row={shown} /> : <StatusWord row={shown} />}
      </div>
    </li>
  )
})

/** Every rule of the hour as a bar, from when it was added to when it ends. */
function Timeline({ data: { rules, ended, endedIs, status }, selection }: { data: OverviewData; selection: Selection }) {
  const { formatTick } = useTimeFormat()
  // The chart stops when no reports arrive, but the rules go on.
  const end = useTick()
  const start = end - 60 * MINUTE
  const at = (t: number) => `${((t - start) / (end + AHEAD - start)) * 100}%`
  const lanes = lanesOf(rules, ended)

  if (status === "loading") return <Skeleton className="h-64" />

  const note = endedNote(endedIs)

  if (lanes.length === 0) {
    const problem = status === "failed" ? "The rules could not be loaded. The page keeps trying." : endedIs === "unknown" ? note : null

    return problem ? <p className="text-muted-foreground">{problem}</p> : null
  }

  return (
    <section aria-label="Rules" className="@container">
      <div className={cn("grid grid-cols-[1fr_auto] items-center gap-x-6 px-2 pb-2", GRID)}>
        <h2 className="font-medium">Rules</h2>
        <div aria-hidden="true" className="relative h-5 text-xs leading-5 text-muted-foreground @max-2xl:hidden">
          {clockTicks([start, end - 3 * MINUTE], 15).map((t) => <span key={t} className="absolute -translate-x-1/2 tabular-nums" style={{ left: at(t) }}>{formatTick(t)}</span>)}
          <span className="absolute -translate-x-1/2 font-medium text-foreground" style={{ left: at(end) }}>Now</span>
        </div>
        <Link href="/mitigations" className="rounded-sm text-right text-muted-foreground hover:text-foreground">All rules</Link>
      </div>
      <ul className="border-b">
        {lanes.slice(0, MOST_LANES).map((lane) => <LaneLine key={lane.key} lane={lane} start={start} end={end} isSelected={selection.id === lane.shown.id} onSelect={selection.select} />)}
      </ul>
      {lanes.length > MOST_LANES ? <p className="px-2 pt-3 text-muted-foreground">And {lanes.length - MOST_LANES} more addresses in <Link href="/mitigations" className="text-foreground underline underline-offset-4">all rules</Link>.</p> : null}
      {note ? <p className="px-2 pt-3 text-muted-foreground">{note}</p> : null}
    </section>
  )
}

/** For a screen on a wall: the traffic across the page, the attacks as cards, the rules on a time line. */
export const LiveView = memo(function LiveView({ data, selection }: { data: OverviewData; selection: Selection }) {
  const isQuiet = data.status === "current" && data.rules.length === 0 && data.attacks.every((attack) => !attack.open)

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6">
      <Hero data={data} selection={selection} />
      <Attacks data={data} selection={selection} />
      <Timeline data={data} selection={selection} />
      {isQuiet ? <Setup data={data} /> : null}
    </div>
  )
})
