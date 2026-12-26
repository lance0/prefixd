"use client"

import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react"
import { CircleAlert, ShieldCheck, ShieldOff, TriangleAlert } from "lucide-react"
import { useSWRConfig } from "swr"
import { isAlwaysShown, useWarnings, WarningText, type Warning } from "@/components/dashboard/controller-strip"
import { useNowView } from "@/components/dashboard/now-provider"
import { LaneBars, lanesOf, type Lane } from "@/components/dashboard/overview/live-view"
import { BigRate, canDraw, figuresOf, NothingDrawn, RatesChart, readiness, useCoverage } from "@/components/dashboard/overview/parts"
import { Address, Ago, RuleEnd, StatusDot, StatusIcon, StatusWord } from "@/components/dashboard/rule-parts"
import { LastGood, Message } from "@/components/dashboard/wall/message"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useHealthDetail } from "@/hooks/use-api"
import { useEverySecond } from "@/hooks/use-controller-now"
import { useTick } from "@/hooks/use-attack-rates"
import { useMedia } from "@/hooks/use-media"
import { useRulesReadAt } from "@/hooks/use-now"
import { useOverview, type OverviewData } from "@/hooks/use-overview"
import { MINUTE, rateNow, slotColor } from "@/lib/attack-rates"
import { controllerNow } from "@/lib/controller-clock"
import { formatRelative } from "@/lib/format"
import { actionWords, noRuleWords, vectorName } from "@/lib/rule-row"
import { cn } from "@/lib/utils"
import { howManyFit, lostOf, needReason, wallAttacks, type Lost, type WallAttack } from "@/lib/wall"

/** What is old can still be read behind the message, all in the same gray, so that nobody takes it for the state now. */
const OLD = "opacity-[0.56] grayscale [&_*]:text-foreground!"

/**
 * What only a click or the focus reads again elsewhere, such as the playbooks and
 * the customers, and what was refused once. Here nobody does either.
 */
const READ_ALL_MS = 60_000

function useReadAll() {
  const { mutate } = useSWRConfig()

  useEffect(() => {
    const timer = setInterval(() => { void mutate(() => true) }, READ_ALL_MS)

    return () => clearInterval(timer)
  }, [mutate])
}

/** The height of an element in `rem`, whatever is in it. */
function useHeight() {
  const ref = useRef<HTMLDivElement>(null)
  const [height, setHeight] = useState(20)

  useLayoutEffect(() => {
    const element = ref.current

    if (!element) return

    const measure = () => {
      const rem = Number.parseFloat(getComputedStyle(document.documentElement).fontSize)

      if (element.offsetHeight > 0 && rem > 0) setHeight(Math.round((element.offsetHeight / rem) * 10) / 10)
    }

    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(element)

    return () => observer.disconnect()
  }, [])

  return [ref, height] as const
}

function Clock() {
  const { formatClock } = useTimeFormat()

  return <time className="text-[1.75rem] leading-9 font-medium whitespace-nowrap tabular-nums">{useEverySecond(formatClock)}</time>
}

/** "Updated 2s ago", which moves as long as the screen lives. */
function Updated({ at }: { at: number | null }) {
  const words = useEverySecond((now) => (at === null ? "Connecting" : `Updated ${formatRelative(at, Math.max(now, at))}`))

  return <span className="flex items-center gap-2 whitespace-nowrap tabular-nums"><StatusDot tone={at === null ? "busy" : "ok"} className="size-2.5" />{words}</span>
}

/** What is wrong with the controller itself: the first warning, and what the others are about. Here nobody can open them. */
function Warnings({ warnings }: { warnings: Warning[] }) {
  const [first, ...others] = warnings
  const rest = others.filter((warning) => !isAlwaysShown(warning))

  if (!first) return null
  const Icon = first.serious ? TriangleAlert : CircleAlert

  return (
    <div role="region" aria-label="Warnings" className={cn("flex shrink-0 items-start gap-3 rounded-lg px-3.5 py-1.5 text-lg leading-snug [&_a]:no-underline", first.serious ? "bg-destructive/15" : "bg-warning/15")}>
      <Icon aria-hidden="true" className={cn("mt-1 size-5 shrink-0", first.serious ? "text-destructive" : "text-warning")} />
      <div className="min-w-0">
        <p className="line-clamp-1 portrait:line-clamp-2"><WarningText {...first} /></p>
        {others.filter(isAlwaysShown).map(({ id, serious, lead }) => <p key={id}><WarningText id={id} serious={serious} lead={lead} /></p>)}
        {rest.length > 0 ? <p className="line-clamp-1 portrait:line-clamp-2">{rest.map(({ id, serious, lead }) => <span key={id}><WarningText id={id} serious={serious} lead={lead} /> </span>)}</p> : null}
      </div>
    </div>
  )
}

const LOADING = "…"

const PORTRAIT = "(orientation: portrait)"

function Figure({ label, children }: { label: string; children: ReactNode }) {
  return <div><dt className="whitespace-nowrap text-muted-foreground">{label}</dt><dd className="text-[2rem] leading-8 font-medium tracking-tight whitespace-nowrap">{children}</dd></div>
}

function Numbers({ data, isCompact }: { data: OverviewData; isCompact: boolean }) {
  const { traffic, attacks, rules, highest } = figuresOf(data)
  const isPortrait = useMedia(PORTRAIT)
  const words = (figure: string | number | null | undefined) => (figure === undefined ? LOADING : figure ?? "Unknown")

  return (
    <dl aria-label="Reported traffic" className="flex shrink-0 flex-wrap content-start gap-x-8 gap-y-3 text-base landscape:w-[17rem]">
      <div className="basis-full">
        <dt className="text-muted-foreground">Reported traffic</dt>
        <dd className="text-[4.25rem] leading-[4.25rem] font-semibold tracking-[-0.03em]">{traffic == null ? <span className="text-5xl text-muted-foreground">{words(traffic)}</span> : <BigRate bps={traffic} unitClassName="text-4xl tracking-tight" />}</dd>
      </div>
      {isCompact ? null : (
        <>
          <Figure label="Attacks">{words(attacks)}</Figure>
          <Figure label="Active rules">{words(rules)}</Figure>
          {isPortrait ? <Figure label="Highest this hour">{words(highest)}</Figure> : null}
        </>
      )}
    </dl>
  )
}

/** In `rem`, as the classes below say it. */
const CARD = { size: 5.75, gap: 0.75 }
const LANE = { size: 2.375 }
const LANES_TITLE = 1.75

/** Two lines of cards and "and 12 more". */
const TWO_LINES = 14

/** The numbers and the space below them, with the counts and without. A warning takes the room of the counts. */
const NUMBERS = 11
const NUMBERS_COMPACT = 6.75

/** The same on a tall screen, where the chart is below them. */
const NUMBERS_AND_CHART = 21

/** The sentence below a chart that does not show everything. */
const COVERAGE = 1.5

/** A long IPv6 address takes two lines instead of losing its end. */
const addressSize = (address: string, room: number, long: string) => (address.length <= room ? "text-lg leading-tight" : address.length <= room * 1.3 ? "text-sm" : long)

function Card({ item: { address, vector, rule, attack, need }, rulesAreKnown, isRuleDue, color }: { item: WallAttack; rulesAreKnown: boolean; isRuleDue: boolean; color: string }) {
  const bps = rateNow(attack)
  const isUrgent = need !== null || rule?.tone === "bad"
  const reason = need && !isRuleDue ? needReason(need) : attack ? noRuleWords(attack, isRuleDue) : needReason(need)

  return (
    <li className={cn("flex h-23 flex-col justify-between rounded-xl bg-card px-3.5 py-2.5 leading-tight ring-1 ring-foreground/10", isUrgent && "ring-[0.1875rem] ring-inset", isUrgent && (need?.tone === "warn" ? "ring-warning" : "ring-destructive"))}>
      <div className="flex min-w-0 items-center gap-2.5"><span aria-hidden="true" className="size-3 shrink-0 rounded-sm" style={{ background: color }} /><Address className={cn("font-semibold wrap-anywhere", addressSize(address, 22, "text-sm leading-none"))}>{address}</Address></div>
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-xl font-semibold tracking-tight whitespace-nowrap">{bps > 0 ? <BigRate bps={bps} unitClassName="text-base" /> : <span className="text-base font-normal tracking-normal text-muted-foreground">{attack ? <Ago at={attack.last.ingested_at} /> : "No rate"}</span>}</span>
        <span className="truncate text-muted-foreground">{vectorName(vector)}</span>
      </div>
      <div className="flex items-center gap-1.5 text-base leading-tight">
        {rule ? (
          <>
            {rule.tone === "ok" ? <ShieldCheck aria-hidden="true" className="size-4.5 shrink-0 text-success" /> : <StatusIcon tone={rule.tone} className="size-4.5" />}
            <span className="truncate">{rule.tone === "ok" ? actionWords(rule.mitigation) : <StatusWord row={rule} />}</span>
            {rule.tone === "bad" ? null : <span className="ml-auto whitespace-nowrap"><RuleEnd row={rule} /></span>}
          </>
        ) : (
          <>
            <ShieldOff aria-hidden="true" className={cn("size-4 shrink-0", need?.tone === "bad" ? "text-destructive" : need ? "text-warning" : "text-muted-foreground")} />
            <span className={cn("truncate text-sm tracking-tight", need ? cn("font-medium", need.tone === "bad" ? "text-destructive" : "text-warning") : "text-muted-foreground")}>{!rulesAreKnown ? "Rule not known" : <>{isRuleDue ? null : <span className="sr-only">No rule. </span>}{reason}</>}</span>
          </>
        )}
      </div>
    </li>
  )
}

function LaneLine({ lane: { shown, rows }, start, end }: { lane: Lane; start: number; end: number }) {
  const isLive = shown.state.group !== "ended"

  return (
    <li className="grid h-9.5 grid-cols-[minmax(0,10.5rem)_minmax(0,1fr)_7rem] items-center gap-4 border-t">
      <span className="flex min-w-0 items-center gap-2.5"><StatusDot tone={shown.tone} className="size-2.5" /><Address className={cn("wrap-anywhere", addressSize(shown.address, 15, "text-xs leading-tight"), !isLive && "font-normal text-muted-foreground")}>{shown.address}</Address></span>
      <LaneBars rows={rows} start={start} end={end} />
      <span className="text-right text-base whitespace-nowrap">{!isLive ? <span className="text-muted-foreground">Ended <Ago at={shown.end} /></span> : shown.tone === "ok" ? <RuleEnd row={shown} /> : <StatusWord row={shown} />}</span>
    </li>
  )
}

/** The numbers beside the chart, and below it the attacks and the rules, as many as there is room for. */
function Board({ data }: { data: OverviewData }) {
  const [ref, height] = useHeight()
  const isPortrait = useMedia(PORTRAIT)
  const coverage = useCoverage(data.rates)
  const { rates, rules, ended, slotOf, due, status } = data
  // The chart stops when no reports arrive, but the rules go on.
  const end = useTick()
  const attacks = wallAttacks(data)
  // The rules come first, those with a problem before the others, and then what has ended.
  const lanes = lanesOf(rules, ended)
  const live = lanes.filter(({ shown }) => shown.state.group !== "ended").length
  const isCompact = !isPortrait && height < TWO_LINES + NUMBERS
  const isStacked = isPortrait && attacks.length > 0 && lanes.length > 0
  const above = (isPortrait ? NUMBERS_AND_CHART : isCompact ? NUMBERS_COMPACT : NUMBERS) + (coverage ? COVERAGE : 0)
  const below = Math.min(height - above, Math.max(isStacked ? 2 * TWO_LINES + 1 : TWO_LINES, height * 0.56))
  const half = isStacked ? (below - 1) / 2 : below
  const columns = Math.min(attacks.length, isPortrait || lanes.length > 0 ? 2 : 4)
  const cards = howManyFit(attacks.length, half, { ...CARD, columns: Math.max(1, columns) })
  const lines = Math.min(lanes.length, howManyFit(live, half - LANES_TITLE, LANE))
  // What has ended fills the room that is left, and is not missed.
  const linesAndEnded = live > lines ? lines : Math.min(lanes.length, Math.max(1, Math.floor((half - LANES_TITLE) / LANE.size)))

  return (
    <div ref={ref} className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex min-h-0 flex-1 gap-4 portrait:flex-col">
        <Numbers data={data} isCompact={isCompact} />
        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          <div role="img" aria-label="The reported traffic of the last hour" className={cn("min-h-0 flex-1", canDraw(rates) && "-mr-5 portrait:-ml-5")}>
            {canDraw(rates)
              ? <RatesChart kind="wall" rates={rates} slotOf={slotOf} rules={[...rules, ...ended]} onSelect={null} every={isPortrait ? 20 : 10} isFlat={isCompact} className="h-full text-sm" />
              : <NothingDrawn rates={rates} />}
          </div>
          {coverage ? <p className="mt-1 text-sm text-muted-foreground">{coverage}</p> : null}
        </div>
      </div>
      {attacks.length + lanes.length > 0 ? (
        <div className={cn("grid shrink-0 content-start gap-x-8 gap-y-4", attacks.length > 0 && lanes.length > 0 && "landscape:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]")}>
          {attacks.length > 0 ? (
            <section aria-label="Attacks">
              <ul className={cn("grid gap-3", ["", "", "grid-cols-2", "grid-cols-3", "grid-cols-4"][columns])}>
                {attacks.slice(0, cards).map((item) => <Card key={item.key} item={item} rulesAreKnown={status === "current"} isRuleDue={due.has(item.key)} color={slotColor(slotOf(item))} />)}
              </ul>
              {attacks.length > cards ? <p className="pt-1 text-base leading-6 text-muted-foreground">And {attacks.length - cards} more</p> : null}
            </section>
          ) : null}
          {lanes.length > 0 ? (
            <section aria-label="Rules">
              <h2 className="h-7 text-base font-medium">Rules</h2>
              <ul>{lanes.slice(0, linesAndEnded).map((lane) => <LaneLine key={lane.key} lane={lane} start={end - 60 * MINUTE} end={end} />)}</ul>
              {live > lines ? <p className="pt-1 text-base leading-6 text-muted-foreground">And {live - lines} more</p> : null}
            </section>
          ) : null}
        </div>
      ) : null}
    </div>
  )
}

/** Nothing happens, and the screen knows it. */
function Quiet({ data: { health, rates, slotOf, ended } }: { data: OverviewData }) {
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-6">
      <div className="flex min-h-0 flex-1 flex-col items-center justify-center gap-4 text-center">
        <ShieldCheck aria-hidden="true" className="size-20 text-success" strokeWidth={1.5} />
        <p className="text-7xl leading-none font-semibold tracking-tight">All quiet</p>
        <p className="text-xl text-muted-foreground">No attack is reported and no rule is active.</p>
      </div>
      {canDraw(rates) ? <div role="img" aria-label="The reported traffic of the last hour" className="-mx-5 h-32 shrink-0 portrait:h-64"><RatesChart kind="wall" rates={rates} slotOf={slotOf} rules={ended} onSelect={null} className="h-full text-sm" /></div> : null}
      {health ? (
        <dl aria-label="Ready for the next attack" className="grid shrink-0 auto-cols-fr grid-flow-col gap-3 portrait:grid-flow-row portrait:grid-cols-2">
          {readiness(health).map(({ label, value, tone }) => (
            <div key={label} className="rounded-xl bg-card px-4 py-3 ring-1 ring-foreground/10"><dt className="text-base text-muted-foreground">{label}</dt><dd className="flex items-center gap-2.5 text-xl font-medium"><StatusDot tone={tone} className="size-3" />{value}</dd></div>
          ))}
        </dl>
      ) : null}
    </div>
  )
}

function useLost(data: OverviewData, rulesAt: number | null): Lost | null {
  const { context: { freshness: { page } }, status } = useNowView()

  return lostOf({ page, rules: status, rulesAt, rates: data.rates })
}

const UNREAD: Warning = { id: "unread", serious: false, lead: "Attacks without a rule could not all be read.", rest: "There may be more than this screen shows." }

/** Everything that the Live view shows, in letters for a whole room. Nothing on it can be pressed. */
export function WallScreen() {
  const data = useOverview()
  const readAt = useRulesReadAt()
  const rulesAt = readAt === null ? null : controllerNow() - performance.now() + readAt
  const lost = useLost(data, rulesAt)
  const pop = useHealthDetail().data?.pop
  // What says that the page is old, or not loaded yet, has its own place here.
  const warnings = useWarnings().filter(({ id }) => id !== "checking" && id !== "silent")

  useReadAll()

  return (
    <main className="flex size-full flex-col gap-4 p-5">
      <header className="flex shrink-0 items-start justify-between gap-x-8 gap-y-3 portrait:flex-col-reverse">
        <div className={cn(lost && OLD)}>
          <h1 className="text-[1.75rem] leading-9 font-semibold tracking-tight text-pretty portrait:text-balance">{data.title}</h1>
          {data.titleNote ? <p className="text-xl text-pretty text-muted-foreground">{data.titleNote}</p> : null}
        </div>
        <div className="text-right text-base text-muted-foreground portrait:flex portrait:w-full portrait:flex-row-reverse portrait:items-center portrait:justify-between">
          <div className="flex items-baseline justify-end gap-4 text-foreground">{pop ? <span className="text-[1.75rem] leading-9 font-semibold">{pop}</span> : null}<Clock /></div>
          <div className="flex justify-end">{lost ? null : <Updated at={rulesAt} />}</div>
        </div>
      </header>
      <div inert={lost !== null} className={cn("flex min-h-0 flex-1 flex-col gap-4", lost && OLD)}>
        <Warnings warnings={lost ? [] : [...warnings, ...(data.needsUnknown ? [UNREAD] : [])]} />
        {!data.isSettled || (lost && rulesAt === null) ? null : data.isQuiet && !lost ? <Quiet data={data} /> : <Board data={data} />}
      </div>
      {lost ? <Message title={lost.title} isBand><LastGood at={lost.at} /><p className="text-xl">{lost.why} {lost.at === null ? "This screen keeps trying." : "What is behind this message is from then."}</p></Message> : null}
    </main>
  )
}
