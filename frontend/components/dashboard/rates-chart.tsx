"use client"

import { useId, useMemo } from "react"
import { Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip as ChartTooltip, XAxis, YAxis } from "recharts"
import { ShieldCheck } from "lucide-react"
import { Swatch } from "@/components/dashboard/overview/legend"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useMedia } from "@/hooks/use-media"
import { MINUTE, type Attack, type AttackRates } from "@/lib/attack-rates"
import { formatBps } from "@/lib/format"
import { clockTicks, markersOf, seriesOf, stack, type Point, type Series, type SlotOf } from "@/lib/rates-chart"
import { actionWords, type RuleRow } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

const TICK = { fill: "var(--muted-foreground)", fontSize: 12 }

const MOST_NAMED = 6

function MarkerButton({ viewBox, rows, onSelect }: { viewBox?: { x?: number; y?: number }; rows: RuleRow[]; onSelect: (id: string) => void }) {
  const { formatClock } = useTimeFormat()
  const [first] = rows

  return (
    <foreignObject x={(viewBox?.x ?? 0) - 12} y={(viewBox?.y ?? 0) - 26} width={24} height={24} className="overflow-visible">
      <Tooltip>
        <TooltipTrigger
          aria-label={rows.length === 1 ? `Rule added for ${first.address}` : `${rows.length} rules added about ${formatClock(first.start)}`}
          onClick={() => onSelect(first.id)}
          className="flex size-6 items-center justify-center rounded-full bg-background text-[11px] font-medium text-foreground tabular-nums ring-1 ring-foreground/25 hover:ring-foreground/60"
        >
          {rows.length === 1 ? <ShieldCheck className="size-3.5" /> : rows.length > 99 ? "99+" : rows.length}
        </TooltipTrigger>
        <TooltipContent className="text-left">
          {rows.slice(0, MOST_NAMED).map((row) => (
            <span key={row.id} className="block whitespace-nowrap"><span className="font-mono">{row.address}</span> {actionWords(row.mitigation)}, {formatClock(row.start)}</span>
          ))}
          {rows.length > MOST_NAMED ? <span className="block">and {rows.length - MOST_NAMED} more</span> : null}
        </TooltipContent>
      </Tooltip>
    </foreignObject>
  )
}

function RateTooltip({ point, series }: { point: Point | undefined; series: Series[] }) {
  const { formatClock } = useTimeFormat()

  if (!point) return null
  const shown = series.filter(({ key }) => point[key] > 0).toSorted((a, b) => point[b.key] - point[a.key])

  return (
    <div className="grid min-w-52 gap-2 rounded-lg bg-popover px-3 py-2.5 text-xs text-popover-foreground shadow-lg ring-1 ring-foreground/10">
      <div className="flex justify-between gap-6 tabular-nums"><span className="text-muted-foreground">{formatClock(point.t)}</span><span className="font-medium">{shown.length > 0 ? formatBps(point.total) : "No reports"}</span></div>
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

/** The rate at its line, with a rim in the page's color so that it reads on top of the areas. */
function InsideTick({ y = 0, payload }: { y?: number | string; payload?: { value: number } }) {
  return payload?.value
    ? <text x="100%" dx={-16} y={Number(y) + 15} textAnchor="end" fontSize={12} fill="var(--foreground)" fillOpacity={0.8} stroke="var(--background)" strokeOpacity={0.7} strokeWidth={3} paintOrder="stroke">{formatBps(payload.value)}</text>
    : <g />
}

interface RatesChartProps {
  rates: AttackRates
  slotOf: SlotOf
  /** `wall` reaches from edge to edge, with its scale inside and a marker for each added rule. */
  kind?: "card" | "wall"
  rules?: RuleRow[]
  onSelect?: (id: string) => void
  className?: string
}

/** The reported traffic of all attacks, stacked. */
export default function RatesChart({ rates: { attacks, span }, slotOf, kind = "card", rules = [], onSelect = () => {}, className }: RatesChartProps) {
  const { formatTick } = useTimeFormat()
  const id = useId().replaceAll(":", "")
  const isPhone = useMedia("(max-width: 767px)")
  const isWall = kind === "wall"
  const points = useMemo(() => stack(attacks, slotOf), [attacks, slotOf])
  const series = seriesOf(attacks, slotOf)
  const markers = isWall ? markersOf(rules, span, (isPhone ? 8 : 3) * MINUTE) : []

  return (
    <div data-slot="chart" className={cn("w-full min-w-0 overflow-hidden text-xs [&_.recharts-cartesian-grid_line]:stroke-border [&_.recharts-surface]:outline-hidden", className)}>
      <ResponsiveContainer initialDimension={{ width: 800, height: 240 }}>
        <AreaChart data={points} margin={{ top: isWall ? 32 : 8, right: 0, bottom: 0, left: 0 }}>
          <defs>
            {series.map(({ key, color }) => (
              <linearGradient key={key} id={`${id}-${key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={color} stopOpacity={0.5} />
                <stop offset="100%" stopColor={color} stopOpacity={0.08} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid vertical={false} />
          {isWall
            ? <YAxis orientation="right" mirror tickCount={4} tickLine={false} axisLine={false} tick={InsideTick} />
            : <YAxis width={62} tickCount={4} tick={TICK} tickLine={false} axisLine={false} tickFormatter={(value: number) => (value === 0 ? "0" : formatBps(value))} />}
          <XAxis dataKey="t" type="number" domain={[span[0], span[1]]} ticks={clockTicks(span)} tick={TICK} tickLine={false} axisLine={false} tickMargin={8} interval="equidistantPreserveStart" minTickGap={24} tickFormatter={(value: number) => formatTick(value)} />
          <ChartTooltip isAnimationActive={false} cursor={{ stroke: "var(--foreground)", strokeOpacity: 0.3 }} content={({ active, payload }) => <RateTooltip point={active ? payload?.[0]?.payload : undefined} series={series} />} />
          {series.toReversed().map(({ key, color }) => (
            <Area key={key} dataKey={key} stackId="attacks" type="monotone" stroke={color} strokeWidth={isWall ? 2 : 1.5} fill={`url(#${id}-${key})`} isAnimationActive={false} />
          ))}
          {markers.map(({ t, rows }) => (
            <ReferenceLine key={rows[0].id} x={t} stroke="var(--foreground)" strokeOpacity={0.22} strokeDasharray="2 4" label={<MarkerButton rows={rows} onSelect={onSelect} />} />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

/** One attack alone, for the panel and the page of a rule. */
export function AttackChart({ attack, color, className }: { attack: Attack; color: string; className?: string }) {
  const { formatTick } = useTimeFormat()
  const id = useId().replaceAll(":", "")
  const span = [attack.points[0].t, attack.points.at(-1)?.t ?? 0] as const

  return (
    <div data-slot="chart" className={cn("w-full min-w-0 overflow-hidden text-xs [&_.recharts-cartesian-grid_line]:stroke-border [&_.recharts-surface]:outline-hidden", className)}>
      <ResponsiveContainer initialDimension={{ width: 340, height: 130 }}>
        <AreaChart data={attack.points} margin={{ top: 6, right: 4, bottom: 0, left: 0 }}>
          <defs>
            <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity={0.3} />
              <stop offset="100%" stopColor={color} stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} />
          <YAxis width={66} tickCount={3} tick={TICK} tickLine={false} axisLine={false} tickFormatter={(value: number) => (value === 0 ? "0" : formatBps(value))} />
          <XAxis dataKey="t" type="number" domain={[span[0], span[1]]} tick={TICK} tickLine={false} axisLine={false} tickMargin={8} ticks={clockTicks(span, 20)} tickFormatter={(value: number) => formatTick(value)} />
          <ChartTooltip
            isAnimationActive={false}
            cursor={{ stroke: "var(--foreground)", strokeOpacity: 0.3 }}
            content={({ active, payload }) => {
              const point: Attack["points"][number] | undefined = active ? payload?.[0]?.payload : undefined

              return point ? (
                <div className="flex gap-4 rounded-lg bg-popover px-3 py-2 text-xs tabular-nums shadow-lg ring-1 ring-foreground/10">
                  <span className="text-muted-foreground">{formatTick(point.t)}</span><span className="font-medium">{point.bps > 0 ? formatBps(point.bps) : "No reports"}</span>
                </div>
              ) : null
            }}
          />
          <Area dataKey="bps" type="monotone" stroke={color} strokeWidth={1.75} fill={`url(#${id})`} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}
