"use client"

import { memo, useId, useMemo, useState, type KeyboardEvent, type PointerEvent, type ReactNode } from "react"
import { area, curveMonotoneX } from "d3-shape"
import { ShieldCheck } from "lucide-react"
import { Swatch } from "@/components/dashboard/overview/legend"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useMedia } from "@/hooks/use-media"
import { MINUTE, type Attack, type AttackRates } from "@/lib/attack-rates"
import { formatBps } from "@/lib/format"
import { clockTicks, layersOf, markersOf, rateTicks, seriesOf, stack, type Layer, type Point, type Series, type SlotOf } from "@/lib/rates-chart"
import { actionWords, type RuleRow } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

// An open page draws this again every few seconds for days, so it is plain SVG that
// stretches, with words in HTML above it. Nothing is measured, so nothing jumps.

const MOST_NAMED = 6

const MARKER = "flex size-[2em] shrink-0 items-center justify-center rounded-full bg-background font-medium text-foreground tabular-nums ring-1 ring-foreground/25"

const MarkerFace = ({ rows }: { rows: RuleRow[] }) => (rows.length === 1 ? <ShieldCheck className="size-[1.167em]" /> : <span className="text-[0.917em]">{rows.length > 99 ? "99+" : rows.length}</span>)

/** Above the chart and not part of it, since the chart library works through each line of its own for every change. */
const MarkerLine = memo(function MarkerLine({ left, rows, onSelect }: { left: string; rows: RuleRow[]; onSelect: ((id: string) => void) | null }) {
  const { formatClock } = useTimeFormat()
  const [first] = rows

  return (
    <div className="pointer-events-none absolute top-[0.5em] bottom-[2.333em] flex w-[2em] -translate-x-1/2 flex-col items-center gap-0.5" style={{ left }}>
      {onSelect === null ? <span className={cn(MARKER, "[&>span]:text-[1em]")}><MarkerFace rows={rows} /></span> : <Tooltip>
        <TooltipTrigger
          aria-label={rows.length === 1 ? `Rule added for ${first.address}` : `${rows.length} rules added about ${formatClock(first.start)}`}
          onClick={() => onSelect(first.id)}
          className={cn(MARKER, "pointer-events-auto text-xs hover:ring-foreground/60")}
        >
          <MarkerFace rows={rows} />
        </TooltipTrigger>
        <TooltipContent className="text-left">
          {rows.slice(0, MOST_NAMED).map((row) => (
            <span key={row.id} className="block whitespace-nowrap"><span className="font-mono">{row.address}</span> {actionWords(row.mitigation)}, {formatClock(row.start)}</span>
          ))}
          {rows.length > MOST_NAMED ? <span className="block">and {rows.length - MOST_NAMED} more</span> : null}
        </TooltipContent>
      </Tooltip>}
      <span aria-hidden="true" className="flex-1 border-l border-dashed border-foreground/22" />
    </div>
  )
}, (a, b) => a.left === b.left && a.onSelect === b.onSelect && a.rows.length === b.rows.length && a.rows.every((row, index) => row.id === b.rows[index].id))

/** A reported rate of 0 is not the same as no report. */
function rateWords(bps: number, reported: boolean, unrated: boolean): string {
  if (bps > 0) return formatBps(bps)

  return unrated ? "No rate" : reported ? formatBps(0) : "No reports"
}

const totalWords = ({ total, reported, unrated }: Point) => rateWords(total, reported, unrated)

function RateTooltip({ point, series }: { point: Point | undefined; series: Series[] }) {
  const { formatClock } = useTimeFormat()

  if (!point) return null
  const shown = series.filter(({ key }) => point[key] > 0).toSorted((a, b) => point[b.key] - point[a.key])

  return (
    <div className="grid min-w-52 gap-2 rounded-lg bg-popover px-3 py-2.5 text-xs text-popover-foreground shadow-lg ring-1 ring-foreground/10">
      <div className="flex justify-between gap-6 tabular-nums"><span className="text-muted-foreground">{formatClock(point.t)}</span><span className="font-medium">{totalWords(point)}</span></div>
      {shown.length > 0 ? (
        <ul className="grid gap-1.5 border-t pt-2">
          {shown.map(({ key, label, color }) => (
            <li key={key} className="flex items-center gap-2">
              <Swatch color={color} /><span className={cn("text-muted-foreground", key !== "other" && "font-mono")}>{label}</span>
              <span className="ml-auto pl-4 tabular-nums">{formatBps(point[key])}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}

const percent = (share: number) => `${(share * 100).toFixed(2)}%`

/** What is under the pointer, or at the place that was chosen with the arrow keys. */
function Reader({ times, words, children }: { times: number[]; words: (index: number) => string; children: (index: number) => ReactNode }) {
  const [held, setHeld] = useState<number | null>(null)
  const { formatClock } = useTimeFormat()
  const last = times.length - 1
  const index = held === null ? null : Math.min(held, last)
  const start = times[0]
  const whole = Math.max(1, times[last] - start)

  function onPointerMove({ clientX, currentTarget }: PointerEvent) {
    const { left, width } = currentTarget.getBoundingClientRect()
    const at = start + ((clientX - left) / Math.max(1, width)) * whole
    const next = times.findIndex((t) => t >= at)
    const after = next === -1 ? last : next
    setHeld(after > 0 && at - times[after - 1] < times[after] - at ? after - 1 : after)
  }

  function onKeyDown(event: KeyboardEvent) {
    const from = index ?? last
    const to = { ArrowLeft: from - 1, ArrowRight: from + 1, Home: 0, End: last }[event.key]

    if (to === undefined) return
    event.preventDefault()
    setHeld(Math.min(last, Math.max(0, to)))
  }

  const share = index === null ? 0 : (times[index] - start) / whole

  return (
    <div
      role="slider"
      tabIndex={0}
      aria-label="Time on the chart"
      aria-valuemin={0}
      aria-valuemax={last}
      aria-valuenow={index ?? last}
      aria-valuetext={`${formatClock(times[index ?? last])}, ${words(index ?? last)}`}
      onPointerMove={onPointerMove}
      onPointerLeave={() => setHeld(null)}
      onKeyDown={onKeyDown}
      onBlur={() => setHeld(null)}
      className="absolute inset-0 touch-pan-y rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      {index === null ? null : (
        <>
          <span className="absolute inset-y-0 w-px bg-foreground/30" style={{ left: percent(share) }} />
          <div className="pointer-events-none absolute top-1 z-10" style={share > 0.5 ? { right: `calc(${percent(1 - share)} + 12px)` } : { left: `calc(${percent(share)} + 12px)` }}>{children(index)}</div>
        </>
      )}
    </div>
  )
}

/**
 * Which words of the time scale a narrow chart leaves out, so that none lies on another: every second
 * one, and then all but every fourth. In `em` of the chart, so that large text counts as a narrow chart.
 */
function tickClass(index: number, isDense: boolean): string | undefined {
  if (index % 2 === 1) return isDense ? "@max-[26em]:hidden" : "@max-[16em]:hidden"

  return isDense && index % 4 === 2 ? "@max-[16em]:hidden" : undefined
}

interface PlotProps {
  times: number[]
  layers: Layer[]
  /** Which of the `times` have no known rate. The areas leave them out. */
  gaps?: boolean[]
  /** Minutes between the words of the time scale. */
  every?: number
  isWall?: boolean
  /** Only to look at: nothing in it takes a pointer or a key. */
  isStill?: boolean
  /** With little height, so that only the top of the scale has its word. */
  isFlat?: boolean
  words: (index: number) => string
  tip: (index: number) => ReactNode
  /** Drawn over the areas of the wall chart. */
  children?: ReactNode
  className?: string
}

/** Room for the scale of the wall chart, so that no word lies on a line. In `em`, like all of the chart, so that it follows the size of its text. */
const WALL_RIGHT = "right-[6em]"

/** Areas over time with their scales. */
function Plot({ times, layers, gaps, every, isWall = false, isStill = false, isFlat = false, words, tip, children, className }: PlotProps) {
  const { formatTick } = useTimeFormat()
  const id = useId().replaceAll(":", "")
  const start = times[0]
  const whole = Math.max(1, (times.at(-1) ?? start) - start)
  const scale = rateTicks(Math.max(0, ...layers.flatMap(({ high }) => high)))
  const top = scale.at(-1) ?? 1
  const ticks = clockTicks([start, start + whole], every)

  const paths = useMemo(() => layers.map(({ key, color, low, high }) => {
    const band = area<number>().curve(curveMonotoneX).digits(1)
      .defined((_, index) => !gaps?.[index])
      .x((t) => ((t - start) / whole) * 1000)
      .y0((_, index) => 1000 - (low[index] / top) * 1000)
      .y1((_, index) => 1000 - (high[index] / top) * 1000)

    return { key, color, fill: band(times) ?? "", line: band.lineY1()(times) ?? "" }
  }), [layers, gaps, times, start, whole, top])

  return (
    <div data-slot="chart" className={cn("@container relative isolate w-full min-w-0 text-xs text-muted-foreground tabular-nums contain-[layout]", className)}>
      <div className={cn("absolute bottom-[2.333em]", isWall ? `top-[2.667em] left-0 ${WALL_RIGHT}` : "top-2 right-0 left-16")}>
        {scale.map((value) => <span key={value} aria-hidden="true" className="absolute inset-x-0 border-t" style={{ bottom: percent(value / top) }} />)}
        <svg viewBox="0 0 1000 1000" preserveAspectRatio="none" aria-hidden="true" className="absolute inset-0 size-full">
          <defs>
            {layers.map(({ key, color }) => (
              <linearGradient key={key} id={`${id}-${key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={color} stopOpacity={0.5} />
                <stop offset="100%" stopColor={color} stopOpacity={0.08} />
              </linearGradient>
            ))}
          </defs>
          {paths.map(({ key, color, fill, line }) => (
            <g key={key}>
              <path d={fill} fill={`url(#${id}-${key})`} />
              <path d={line} fill="none" stroke={color} className={isWall ? "stroke-[0.125rem]" : "stroke-[0.09375rem]"} vectorEffect="non-scaling-stroke" />
            </g>
          ))}
        </svg>
        {scale.map((value) => (isWall
          ? value > 0 && (!isFlat || value === top) ? <span key={value} aria-hidden="true" className="absolute left-full ml-[0.667em] translate-y-1/2 whitespace-nowrap" style={{ bottom: percent(value / top) }}>{formatBps(value)}</span> : null
          : <span key={value} aria-hidden="true" className="absolute right-full mr-2 translate-y-1/2 whitespace-nowrap" style={{ bottom: percent(value / top) }}>{value === 0 ? "0" : formatBps(value)}</span>))}
        {ticks.map((t, index) => <span key={t} aria-hidden="true" className={cn("absolute top-full mt-[0.667em] -translate-x-1/2", tickClass(index, ticks.length > 3))} style={{ left: percent((t - start) / whole) }}>{isStill ? formatTick(t).split(" ")[0] : formatTick(t)}</span>)}
        {isStill ? null : <Reader times={times} words={words}>{tip}</Reader>}
      </div>
      {children ? <div className={cn("pointer-events-none absolute inset-y-0 left-0", WALL_RIGHT)}>{children}</div> : null}
    </div>
  )
}

interface RatesChartProps {
  rates: AttackRates
  slotOf: SlotOf
  /** `wall` begins at the edge of the page, with its scale at the right and a marker for each added rule. */
  kind?: "card" | "wall"
  rules?: RuleRow[]
  /** Null for a chart that is only looked at. */
  onSelect?: ((id: string) => void) | null
  /** Minutes between the words of the time scale. */
  every?: number
  /** With little height, so that only the top of the scale has its word. */
  isFlat?: boolean
  className?: string
}

const NONE: RuleRow[] = []

const ignore = () => {}

/** The reported traffic of all attacks, stacked. */
export default memo(function RatesChart({ rates: { attacks, span }, slotOf, kind = "card", rules = NONE, onSelect = ignore, every, isFlat, className }: RatesChartProps) {
  const isNarrow = useMedia(onSelect === null ? "(orientation: portrait)" : "(max-width: 767px)")
  const isWall = kind === "wall"
  // The letters of a still chart are larger, and so are its markers.
  const markers = isWall ? markersOf(rules, span, (isNarrow ? 8 : onSelect === null ? 5 : 3) * MINUTE) : []

  const { points, series, times, layers } = useMemo(() => {
    const stacked = stack(attacks, slotOf)
    const shown = seriesOf(attacks, slotOf)

    return { points: stacked, series: shown, times: stacked.map(({ t }) => t), layers: layersOf(stacked, shown) }
  }, [attacks, slotOf])

  return (
    <Plot
      times={times}
      layers={layers}
      isWall={isWall}
      isStill={onSelect === null}
      every={every}
      isFlat={isFlat}
      words={(index) => totalWords(points[index])}
      tip={(index) => <RateTooltip point={points[index]} series={series} />}
      className={className}
    >
      {markers.map(({ t, rows }) => <MarkerLine key={rows[0].id} left={percent((t - span[0]) / (span[1] - span[0]))} rows={rows} onSelect={onSelect} />)}
    </Plot>
  )
})

/** One attack alone, for the panel and the page of a rule. */
export function AttackChart({ attack: { times, bps, reported, unrated }, color, className }: { attack: Attack; color: string; className?: string }) {
  const { formatClock } = useTimeFormat()

  const layers = useMemo(() => [{ key: "rate", color, low: bps.map(() => 0), high: bps }], [bps, color])
  const words = (index: number) => rateWords(bps[index], reported[index], unrated[index])

  return (
    <Plot
      times={times}
      layers={layers}
      gaps={unrated}
      every={20}
      words={words}
      tip={(index) => (
        <div className="flex gap-4 rounded-lg bg-popover px-3 py-2 whitespace-nowrap shadow-lg ring-1 ring-foreground/10">
          <span>{formatClock(times[index])}</span><span className="font-medium text-popover-foreground">{words(index)}</span>
        </div>
      )}
      className={className}
    />
  )
}
