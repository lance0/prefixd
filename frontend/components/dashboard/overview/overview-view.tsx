"use client"

import { memo, useDeferredValue, useState, type ReactNode } from "react"
import Link from "next/link"
import { ArrowDown, ArrowUp, ShieldCheck, TriangleAlert } from "lucide-react"
import { BigRate, canDraw, endedNote, highestWords, NothingDrawn, openWords, RatesChart, routersOf, useCoverage, type Selection } from "@/components/dashboard/overview/parts"
import { Match } from "@/components/dashboard/provider-status"
import { Address, RouterNote, RuleAction, RuleEnd, RuleRate, Spark, StatusDot, StatusWord } from "@/components/dashboard/rule-parts"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useAttackRates } from "@/hooks/use-attack-rates"
import type { OverviewData } from "@/hooks/use-overview"
import { MINUTE, rateNow, slotColor, type Attack } from "@/lib/attack-rates"
import { seriesOf } from "@/lib/rates-chart"
import { vectorName, type RuleRow } from "@/lib/rule-row"
import { cn } from "@/lib/utils"
import { Legend } from "./legend"
import { Setup } from "./setup"

function Stat({ label, value, note, aside }: { label: string; value: ReactNode; note: ReactNode; aside?: ReactNode }) {
  return (
    <Card className="gap-0 p-4">
      <dt className="flex min-h-5 items-center gap-1 text-muted-foreground [&_button]:-my-1">{label}{aside}</dt>
      <dd className="mt-1.5">
        <span className="block min-h-8 text-2xl leading-8 font-semibold tracking-tight">{value}</span>
        <span className="mt-1 block min-h-4 truncate text-xs leading-4 text-muted-foreground">{note}</span>
      </dd>
    </Card>
  )
}

function Stats({ data }: { data: OverviewData }) {
  const { attacks, rates, rules, ended, endedIs, counts: { on, covered, late, without, from }, countsKnown, health, status, total } = data
  const open = attacks.filter((attack) => attack.open)
  const silent = open.filter(({ isUnrated }) => isUnrated).length
  const troubled = rules.filter(({ tone }) => tone === "bad" || tone === "warn").length
  const routers = routersOf(health)
  const unknown = (isLoading: boolean) => (isLoading ? <Skeleton className="h-7 w-20" /> : <span className="text-muted-foreground">Unknown</span>)
  const hasReports = rates.page !== undefined
  const hasRules = status === "current" || status === "stale"
  const isOld = rates.status === "stale"
  const highest = highestWords(data)
  const openCount = openWords(data)

  const covering = on === 0
    ? from === 0 ? "None reported now" : "Outgoing only"
    : covered === on ? "All have a rule" : [`${covered} with a rule`, without > 0 && `${without} without`, late > 0 && `${late} not known yet`].filter(Boolean).join(", ")

  return (
    <dl className="grid grid-cols-2 gap-3 md:gap-4 @max-3xs:grid-cols-1 @2xl:grid-cols-4">
      <Stat label="Reported traffic" value={hasReports && total !== null ? <BigRate bps={total} /> : unknown(rates.status === "loading")} note={!hasReports ? null : isOld ? "Out of date" : silent > 0 ? `${silent} ${silent === 1 ? "attack has" : "attacks have"} no rate` : highest ? `Highest ${highest}` : attacks.length > 0 ? "No rate this hour" : "Nothing this hour"} />
      <Stat label="Attacks" value={hasReports ? openCount : unknown(rates.status === "loading")} note={!hasReports || !hasRules ? null : isOld || status === "stale" ? "Out of date" : !countsKnown ? "There may be more" : covering} />
      <Stat label="Active rules" aside={<RouterNote />} value={hasRules ? rules.length : unknown(status === "loading")} note={!hasRules ? null : status === "stale" ? "Out of date" : troubled > 0 ? `${troubled} not confirmed or in trouble` : endedWords(ended.length, endedIs)} />
      <Stat label="Routers connected" value={health ? (routers ? <>{routers.up}<span className="text-base font-normal tracking-normal text-muted-foreground"> of {routers.watched}</span></> : <span className="text-muted-foreground">Not observed</span>) : unknown(status === "loading")} note={health ? (health.automation?.state === "active" ? "Automation is on" : health.automation?.state === "paused" ? "Automation is paused" : "Automation state is unknown") : null} />
    </dl>
  )
}

const RANGES = [[15, "15m"], [30, "30m"], [60, "1h"]] as const

const Traffic = memo(function Traffic({ slotOf }: Pick<OverviewData, "slotOf">) {
  const [minutes, setMinutes] = useState<number>(60)
  const rates = useDeferredValue(useAttackRates(minutes * MINUTE))
  const series = seriesOf(rates.attacks, slotOf)
  const coverage = useCoverage(rates)

  return (
    <Card className="gap-2">
      <CardHeader>
        <CardTitle className="text-sm"><h2>Reported traffic by attack</h2></CardTitle>
        <CardDescription className="col-start-1 text-pretty">Highest rate that detectors reported in 2 minutes. {coverage}</CardDescription>
        <CardAction className="@max-3xs/card-header:col-start-1 @max-3xs/card-header:row-start-3 @max-3xs/card-header:justify-self-start">
          <div role="group" aria-label="Time shown" className="flex rounded-lg bg-muted p-[3px]">
            {RANGES.map(([value, label]) => (
              <button key={value} type="button" aria-pressed={minutes === value} onClick={() => setMinutes(value)} className="h-6 rounded-md px-2.5 text-xs text-muted-foreground hover:text-foreground aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-xs max-md:h-8 dark:aria-pressed:bg-foreground/12">{label}</button>
            ))}
          </div>
        </CardAction>
      </CardHeader>
      <CardContent>
        <div className="h-60">{canDraw(rates) ? <RatesChart rates={rates} slotOf={slotOf} className="h-60" /> : <NothingDrawn rates={rates} />}</div>
        <Legend series={series} className="mt-3 min-h-4 pl-1" />
      </CardContent>
    </Card>
  )
})

/** Drawn at once. More of them would make every second expensive, and nobody reads that far here. */
const MOST_ROWS = 50

type SortKey = "status" | "address" | "rule" | "attack" | "rate" | "end"

interface Line {
  row: RuleRow
  attack: Attack | null
}

const COMPARE: Record<SortKey, (a: Line, b: Line) => number> = {
  status: (a, b) => a.row.label.localeCompare(b.row.label),
  address: (a, b) => a.row.address.localeCompare(b.row.address, "en", { numeric: true }),
  rule: (a, b) => a.row.mitigation.action_type.localeCompare(b.row.mitigation.action_type),
  attack: (a, b) => vectorName(a.row.mitigation.vector).localeCompare(vectorName(b.row.mitigation.vector)),
  rate: (a, b) => (a.row.state.group === "ended" ? a.row.end - a.row.start - (b.row.end - b.row.start) : rateNow(a.attack) - rateNow(b.attack)),
  end: (a, b) => a.row.end - b.row.end,
}

/** Which columns a narrow table leaves out. The panel has all of it. */
const CELL: Record<SortKey, string> = {
  status: "w-36 @max-2xl:hidden", address: "", rule: "@max-xl:hidden", attack: "@max-4xl:hidden", rate: "text-right @max-3xs:hidden", end: "w-28 pl-6 @max-xl:w-24 @max-xl:pl-3 @max-3xs:w-auto",
}

const RuleLine = memo(function RuleLine({ row, attack, reportsAreKnown, color, isSelected, onSelect }: Line & { reportsAreKnown: boolean; color: string; isSelected: boolean; onSelect: (id: string) => void }) {
  const { mitigation } = row

  return (
    <tr onClick={() => onSelect(row.id)} className={cn("h-12 cursor-pointer border-t hover:bg-foreground/3 @max-2xl:h-15 @max-3xs:h-auto @max-3xs:py-2", isSelected && "bg-foreground/5 hover:bg-foreground/5")}>
      <td className={cn("pl-4", CELL.status)}><span className="flex items-center gap-2 whitespace-nowrap"><StatusDot tone={row.tone} /><StatusWord row={row} /></span></td>
      <td className="max-w-0 min-w-0 pr-3 pl-4 @max-3xs:block @max-3xs:max-w-none @2xl:pl-2">
        <span className="flex items-center gap-2">
          <StatusDot tone={row.tone} className="@2xl:hidden" />
          <button type="button" data-item={row.id} aria-current={isSelected || undefined} className="rounded-sm py-0.5"><Address>{row.address}</Address></button>
          <span className="truncate text-muted-foreground @max-2xl:hidden">{row.service}</span>
        </span>
        <span className="block truncate pl-4 text-xs text-muted-foreground @2xl:hidden">{row.tone !== "ok" && row.tone !== "muted" ? <StatusWord row={row} /> : mitigation.upstreams ? <Match row={row} /> : vectorName(mitigation.vector)}</span>
      </td>
      <td className={cn("pr-3", CELL.rule)}><span className="flex items-center gap-2.5 whitespace-nowrap"><RuleAction rule={mitigation} /><span className="text-muted-foreground @max-3xl:hidden"><Match row={row} /></span></span></td>
      <td className={cn("pr-3 whitespace-nowrap", CELL.attack)}>{vectorName(mitigation.vector)}</td>
      <td className={CELL.rate}>
        <span className="flex items-center justify-end gap-3 whitespace-nowrap">
          {attack && attack.peak !== null && row.state.group !== "ended" ? <Spark attack={attack} color={color} className="h-6 w-20 @max-5xl:hidden" /> : null}
          <span className="min-w-18"><RuleRate row={row} attack={attack} reportsAreKnown={reportsAreKnown} /></span>
        </span>
      </td>
      <td className={cn("pr-4", CELL.end, "@max-3xs:block @max-3xs:pl-8")}><RuleEnd row={row} ring /></td>
    </tr>
  )
})

function endedWords(count: number, endedIs: OverviewData["endedIs"]): string | null {
  if (endedIs === "loading") return null

  if (endedIs === "unknown") return "Ended rules are unknown"

  if (endedIs === "newest") return count === 0 ? "None known to have ended" : `${count}+ ended this hour`

  return `${count === 0 ? "None" : count} ended this hour`
}

function RulesTable({ data, selection }: { data: OverviewData; selection: Selection }) {
  const { rules, ended, endedIs, status, attackOf, slotOf, rates } = data
  const [tab, setTab] = useState<"active" | "ended">("active")
  const [sort, setSort] = useState<{ key: SortKey; isDown: boolean } | null>(null)
  const isEnded = tab === "ended"
  const all = isEnded ? ended : rules
  const isFailed = isEnded ? endedIs === "unknown" : status === "failed"
  const note = isEnded && !(isFailed && all.length === 0) ? endedNote(endedIs) : null
  const lines = all.map((row): Line => ({ row, attack: attackOf(row.mitigation) }))
  const sorted = sort ? lines.toSorted((a, b) => (sort.isDown ? -1 : 1) * COMPARE[sort.key](a, b)) : lines
  const shown = sorted.slice(0, MOST_ROWS)

  // First up, then down, then back to what needs a person first.
  const toggle = (key: SortKey) => setSort(sort?.key !== key ? { key, isDown: false } : sort.isDown ? null : { key, isDown: true })

  const columns: [SortKey, string][] = [["status", "Status"], ["address", "Address"], ["rule", "Rule"], ["attack", "Attack"], ["rate", isEnded ? "Lasted" : "Reported rate"], ["end", isEnded ? "Ended" : "Time left"]]

  return (
    <Card className="@container gap-0 py-0" role="region" aria-label="Rules">
      <div className="flex min-h-14 flex-wrap items-center justify-between gap-x-2 px-4 @max-[21rem]:py-2">
        <Tabs value={tab} onValueChange={(value) => { setTab(value === "ended" ? "ended" : "active"); setSort(null) }}>
          <TabsList aria-label="Rules shown" className="@max-3xs:h-auto @max-3xs:flex-wrap @max-3xs:justify-start">
            <TabsTrigger value="active" className="px-2.5">Active <span className="text-muted-foreground tabular-nums in-data-active:text-foreground/80">{status === "current" || status === "stale" ? rules.length : null}</span></TabsTrigger>
            <TabsTrigger value="ended" className="px-2.5">Ended this hour <span className="text-muted-foreground tabular-nums in-data-active:text-foreground/80">{endedIs === "known" ? ended.length : endedIs === "newest" ? `${ended.length}+` : null}</span></TabsTrigger>
          </TabsList>
        </Tabs>
        <Button variant="ghost" size="sm" render={<Link href="/mitigations" />} nativeButton={false} role="link" className="text-muted-foreground">All rules</Button>
      </div>
      {status === "loading" || (isEnded && endedIs === "loading") ? (
        <div className="border-t">{[0, 1, 2, 3, 4].map((line) => <div key={line} className="flex h-12 items-center px-4 not-first:border-t"><Skeleton className="h-4 w-full" /></div>)}</div>
      ) : shown.length === 0 ? (
        <div className="flex min-h-60 flex-1 flex-col items-center justify-center border-t px-6 py-10 text-center text-balance">
          {isFailed ? <TriangleAlert aria-hidden="true" className="size-5 text-destructive" /> : <ShieldCheck aria-hidden="true" className="size-5 text-muted-foreground" />}
          <p className="mt-3 font-medium">{isFailed ? `The ${isEnded ? "ended " : ""}rules could not be loaded` : isEnded ? note ? "None is known to have ended in the last hour" : "No rule ended in the last hour" : status === "stale" ? "No active rules when they were last read" : "No active rules"}</p>
          <p className="mt-1 text-muted-foreground">{isFailed ? "The page keeps trying." : isEnded ? note ?? "Older rules are in the full list." : status === "stale" ? "There can be new ones. The page keeps trying." : "Playbooks add a rule when a detector reports an attack."}</p>
        </div>
      ) : (
        <table className="w-full @max-3xs:block @max-3xs:[&_:is(thead,tbody,tr)]:block">
          <thead>
            <tr className="h-9 border-t bg-muted/40 text-xs text-muted-foreground">
              {columns.map(([key, label]) => (
                <th key={key} scope="col" aria-sort={sort?.key === key ? (sort.isDown ? "descending" : "ascending") : undefined} className={cn("text-left font-normal", CELL[key], key === "status" && "pl-4", key === "address" && "w-1/3 pl-4 @max-3xs:w-auto @2xl:pl-2", key === "end" && "pr-4")}>
                  <button type="button" onClick={() => toggle(key)} className={cn("inline-flex h-9 items-center gap-1 rounded-sm whitespace-nowrap hover:text-foreground", sort?.key === key && "text-foreground")}>
                    {label}{sort?.key === key ? (sort.isDown ? <ArrowDown aria-hidden="true" className="size-3" /> : <ArrowUp aria-hidden="true" className="size-3" />) : null}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {shown.map(({ row, attack }) => <RuleLine key={row.id} row={row} attack={attack} reportsAreKnown={rates.status === "current" && !rates.shortened} color={slotColor(attack ? slotOf(attack) : null)} isSelected={selection.id === row.id} onSelect={selection.select} />)}
          </tbody>
        </table>
      )}
      {sorted.length > shown.length ? <p className="border-t px-4 py-3 text-muted-foreground">The first {MOST_ROWS} of {sorted.length}. <Link href="/mitigations" className="text-foreground underline underline-offset-4">See all rules</Link></p> : null}
      {note && shown.length > 0 ? <p className="border-t px-4 py-3 text-muted-foreground">{note}</p> : null}
    </Card>
  )
}

/** Numbers, the traffic of the last hour, and the rules. */
export const OverviewView = memo(function OverviewView({ data, selection }: { data: OverviewData; selection: Selection }) {
  const isQuiet = data.status === "current" && data.rules.length === 0

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <Stats data={data} />
      <Traffic slotOf={data.slotOf} />
      <div className={cn("grid grid-cols-[minmax(0,1fr)] gap-4", isQuiet && "@4xl:grid-cols-[2fr_1fr]")}>
        <RulesTable data={data} selection={selection} />
        {isQuiet ? <Setup data={data} /> : null}
      </div>
    </div>
  )
})
