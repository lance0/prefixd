"use client"

import { ItemRow, Name } from "@/components/dashboard/list"
import { Ago, StatusDot } from "@/components/dashboard/rule-parts"
import { EmptyState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useTimeFormat } from "@/components/time-zone-provider"
import type { CorrelationConfig } from "@/lib/api"
import { MISSING } from "@/lib/format"
import { countWords, heartbeatShortWords, isConfirming, isSetUp, kindWords, trafficShortWords, weightWords } from "@/lib/detectors"
import { cn } from "@/lib/utils"
import type { DetectorRow, Detectors } from "./use-detectors"

/** What stands out in the list, because it is no simple yes. */
export function markOf({ settings, webhook }: DetectorRow): string | null {
  return settings === null && webhook === null ? "Not set up" : webhook && !webhook.enabled ? "Webhook off" : null
}

/** "Counts" for one detector: its weight, as long as weights count at all. */
export function trustWords(row: DetectorRow, config: CorrelationConfig): string {
  if (isConfirming(row)) return "Only confirms"

  return config.enabled ? weightWords(row.settings?.weight ?? config.default_weight) : "In full"
}

const OUTGOING = { outgoing: "Yes", given: "Yes", missing: "No", unknown: "Not known" }
const DETECTOR_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/README.md#start-by-task"

export const outgoingWords = (row: DetectorRow) => (isConfirming(row) ? MISSING : OUTGOING[row.activity.direction])

function LastReport({ row, isLoading }: { row: DetectorRow; isLoading: boolean }) {
  const { last } = row.activity

  if (last.kind === "at") return <span className="flex min-w-0 items-center gap-2"><StatusDot tone={row.activity.isRecent ? "ok" : "muted"} /><Ago at={last.at} /></span>

  if (last.kind === "unknown") return isLoading ? <Skeleton className="h-4 w-16" /> : <span className="text-muted-foreground">Not known</span>

  return <span className="flex min-w-0 items-center gap-2"><StatusDot tone="muted" /><span className="truncate">{last.kind === "none" ? "No report stored" : "No signal kept"}</span></span>
}

const REPORT_COLUMNS = "@2xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,.8fr)_minmax(0,.8fr)] @4xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,.8fr)_minmax(0,.8fr)_minmax(0,.8fr)]"
const WATCH_COLUMNS = "@2xl:grid-cols-[minmax(0,1.4fr)_minmax(0,.9fr)_minmax(0,1.1fr)_minmax(0,.7fr)_minmax(0,.7fr)] @4xl:grid-cols-[minmax(0,1.4fr)_minmax(0,.9fr)_minmax(0,1.1fr)_minmax(0,.7fr)_minmax(0,.7fr)_minmax(0,.7fr)]"

/** What the list says about the heartbeat of one detector. */
function LastHeartbeat({ heartbeat }: { heartbeat: NonNullable<DetectorRow["heartbeat"]> }) {
  if (heartbeat.isLoading) return <Skeleton className="h-4 w-20" />

  const tone = heartbeat.state === "silent" ? "warn" : heartbeat.state === "current" ? "ok" : "muted"
  const traffic = trafficShortWords(heartbeat)
  const stale = heartbeat.watch?.traffic === "stale"

  return (
    <span className="col-span-full min-w-0 text-[0.8125rem] @2xl:col-span-1 @2xl:flex @2xl:flex-col @2xl:gap-0.5 @2xl:text-sm">
      <span className="min-w-0 @2xl:flex @2xl:items-center @2xl:gap-2">
        <span className="hidden @2xl:flex"><StatusDot tone={tone} /></span>
        <span className="text-muted-foreground @2xl:sr-only">Last heartbeat: </span>
        <span className={cn(tone === "warn" && "font-medium text-warning")}>{heartbeatShortWords(heartbeat)}</span>
      </span>
      {traffic ? <span className={cn("block @2xl:text-xs", stale ? "font-medium text-warning" : "text-muted-foreground")}>{traffic}</span> : null}
    </span>
  )
}

interface DetectorListProps {
  config: CorrelationConfig
  detectors: Detectors
  selected: string | null
  onSelect: (name: string) => void
  canEdit: boolean
}

/** One line for each detector: whether it reports, and how much it counts. */
export function DetectorList({ config, detectors: { rows, isLoading, isCut, reports, isOld, retry }, selected, onSelect, canEdit }: DetectorListProps) {
  const { formatMoment } = useTimeFormat()
  const showHeartbeats = rows.some((row) => row.heartbeat !== null)
  const columns = showHeartbeats ? WATCH_COLUMNS : REPORT_COLUMNS
  const reporting = rows.filter(({ activity }) => activity.isRecent).length
  const isSilenceKnown = rows.length > 0 && rows.every(({ activity }) => activity.count === 0)
  const others = rows.filter((row) => !isSetUp(row)).length
  const oldest = reports?.at(-1)?.ingested_at

  return (
    <Card className="gap-0 py-0">
      <div className="flex min-h-12 flex-wrap items-center gap-x-1.5 border-b px-4 py-2">
        <p>
          {rows.length} {rows.length === 1 ? "detector" : "detectors"}
          {reports && !isLoading && !isOld && (reporting > 0 || isSilenceKnown) ? <span className="text-muted-foreground">, {reporting === rows.length ? "all reported" : reporting === 0 ? "none reported" : `${reporting} reported`} in the last 24 hours</span> : null}
          {others > 0 ? <span className="text-muted-foreground">, {others} not set up</span> : null}
        </p>
      </div>
      {isOld ? (
        <div role="status" className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-b px-4 py-3">
          <p className="text-pretty"><strong className="font-medium text-warning">Not everything that the detectors reported could be read.</strong> So a detector that is not set up can be missing here.</p>
          <Button variant="outline" size="sm" onClick={retry}>Retry</Button>
        </div>
      ) : null}
      {rows.length === 0 ? (
        <EmptyState title="No detectors" description={`None is set up${isOld ? "" : ", and none reported in the last 24 hours"}. A report of a new one counts with the default weight.${canEdit ? "" : " An admin can add detectors here."}`} action={<a href={DETECTOR_GUIDE} target="_blank" rel="noopener noreferrer" className="rounded-sm underline underline-offset-4">Detector guides<span className="sr-only"> (opens in a new tab)</span></a>} />
      ) : (
        <div className="@container">
          <div aria-hidden="true" className={cn("hidden gap-x-4 px-4 pt-2.5 pb-1 text-xs text-muted-foreground @2xl:grid", columns)}>
            <span>Detector</span><span>Last report</span>{showHeartbeats ? <span>Last heartbeat</span> : null}<span>In 24 hours</span><span>Counts</span><span className="@max-4xl:hidden">Outgoing attacks</span>
          </div>
          <ul aria-label="Detectors">
            {rows.map((row) => {
              const mark = markOf(row)
              const count = row.activity.count === null && isLoading ? "…" : countWords(row.activity)
              const trust = trustWords(row, config)

              return (
                <ItemRow
                  key={row.name} id={row.name} columns={columns} isSelected={selected === row.name} onSelect={onSelect} name={<Name>{row.name}</Name>}
                  below={<>{mark === "Not set up" ? null : <span className="truncate">{kindWords(row)}</span>}{mark ? <span className="shrink-0 font-medium text-warning">{mark}</span> : null}</>}
                >
                  <LastReport row={row} isLoading={isLoading} />
                  {row.heartbeat ? <LastHeartbeat heartbeat={row.heartbeat} /> : null}
                  <span className="col-span-full text-[0.8125rem] text-muted-foreground @2xl:hidden">{count === "Not known" ? "Reports in 24 h not known" : `${count === "None" ? "No reports" : count} in 24 h`}, {trust === "Only confirms" ? "only confirms others" : `counts ${trust.toLowerCase()}`}</span>
                  <span className="truncate tabular-nums @max-2xl:hidden"><span className="sr-only">In 24 hours: </span>{count}</span>
                  <span className="truncate @max-2xl:hidden"><span className="sr-only">Counts: </span>{trust}</span>
                  <span className="truncate text-muted-foreground @max-4xl:hidden"><span className="sr-only">Outgoing attacks: </span>{outgoingWords(row)}</span>
                </ItemRow>
              )
            })}
          </ul>
        </div>
      )}
      <p className="border-t px-4 py-3 text-pretty text-muted-foreground">
        {showHeartbeats
          ? "No attack reports can mean a quiet link. A missed heartbeat means the detector has not checked in on time."
          : "A detector is silent while there is no attack, so silence alone is no fault."}
        {isCut ? <> Counted from the newest {reports?.length.toLocaleString("en-US")} reports{oldest ? <>, since <time dateTime={oldest}>{formatMoment(oldest)}</time></> : null}. A detector that is not set up can be missing here.</> : null}
      </p>
    </Card>
  )
}
