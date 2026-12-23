"use client"

import type { ReactNode } from "react"
import { ChevronRight } from "lucide-react"
import { DISPOSITION } from "@/components/dashboard/export-evidence"
import { Ago, StatusDot } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { useNames } from "@/hooks/use-overview"
import type { DiversionExportObservation, ScrubberDiversion } from "@/lib/api"
import { byNeed, describeNlri, describeRow, describeTarget, diversionWords, type Words } from "@/lib/diversion"
import { formatTimeRemaining } from "@/lib/format"
import { protocolName } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

export function StateWord({ words: { label, tone } }: { words: Words }) {
  return <span data-tone={tone} className={cn("inline-flex items-center gap-2 font-medium whitespace-nowrap", tone === "bad" && "text-destructive", tone === "warn" && "text-warning")}><StatusDot tone={tone} />{label}</span>
}

/** What the speaker sent to the routers, in one line. An old answer is not one about now. */
function exportWords(observation: DiversionExportObservation | null | undefined, isOld: boolean): { text: string; isKnown: boolean } {
  if (!observation) return { text: "not known yet", isKnown: false }

  if (isOld || observation.error) return { text: "not known now", isKnown: false }
  const established = observation.peers.filter(({ disposition }) => disposition !== "not_established")
  const sent = established.filter(({ disposition }) => disposition === "committed").length

  return established.length === 0 ? { text: "no router", isKnown: false } : { text: `${sent} of ${established.length} ${established.length === 1 ? "router" : "routers"}`, isKnown: sent > 0 }
}

/** Each leg keeps its own evidence. After a failed read it is about the past, never empty or current. */
function ExportEvidence({ label, observation, now, isOld }: { label: string; observation?: DiversionExportObservation | null; now: number; isOld: boolean }) {
  const { formatTime } = useTimeFormat()

  if (!observation) return <div><p className="font-medium">{label}</p><p className="text-muted-foreground">Not observed yet.</p></div>
  const isPast = Boolean(observation.error) || isOld
  const observed = <time dateTime={observation.observed_at}>{formatTime(observation.observed_at, now)}</time>

  return (
    <div>
      <p className="flex flex-wrap items-center gap-2 font-medium">{label}{isPast ? <span className="text-warning">Not known now</span> : null}</p>
      {isPast
        ? <p role="status" className="text-pretty text-muted-foreground">This is what was seen at {observed}. Now it is not known: {observation.error || "the diversions could not be read again"}</p>
        : <p className="text-muted-foreground">The same since {observed}</p>}
      {observation.peers.length === 0
        ? <p className="text-muted-foreground">{observation.error ? "No router from an earlier, complete read is kept." : isPast ? "At that time no router was listed." : "The last complete read listed no router."}</p>
        : (
          <ul aria-label={isPast ? `${label}, when last read` : label} className="mt-1 divide-y rounded-lg border">
            {observation.peers.map((peer) => {
              const disposition = DISPOSITION[peer.disposition] ?? { label: peer.disposition, tone: "muted" as const }

              return (
                <li key={peer.peer_address} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-3 py-2">
                  <span className="font-mono text-[13px] whitespace-nowrap">{peer.peer_address}</span>
                  <span className="flex flex-wrap items-center gap-2">{peer.disposition !== "not_established" && peer.reason ? <span className="font-mono text-xs text-muted-foreground wrap-anywhere">{peer.reason}</span> : null}<StatusDot tone={isPast ? "muted" : disposition.tone} />{disposition.label}</span>
                </li>
              )
            })}
          </ul>
        )}
    </div>
  )
}

/** "TCP 443", with what else the diversion is limited to. */
function trafficWords({ rule: { nlri } }: ScrubberDiversion): string {
  const ports = nlri.dst_ports.length > 3 ? `${nlri.dst_ports.length} ports` : nlri.dst_ports.join(", ")

  return `${nlri.protocol === null ? "All traffic" : protocolName(nlri.protocol)}${ports ? ` ${ports}` : ""}${nlri.src_prefix ? ` from ${nlri.src_prefix}` : ""}${nlri.src_ports?.length ? `, source port ${nlri.src_ports.join(", ")}` : ""}`
}

interface DiversionRowsProps {
  rows: ScrubberDiversion[]
  /** They could not be read again. */
  isOld: boolean
  now: number
  busy: boolean
  /** Asks before it ends one; null for those who may not. */
  onWithdraw: ((row: ScrubberDiversion, from: HTMLButtonElement) => void) | null
}

/** The diversions that are not over: whose traffic goes to a scrubber now, and what happens next. */
export function DiversionRows({ rows, isOld, now, busy, onWithdraw }: DiversionRowsProps) {
  const { byId } = useNames()
  const { formatTime } = useTimeFormat()

  return (
    <ul aria-label="Diversions">
      {byNeed(rows, now).map((row) => {
        const words = diversionWords(row, { now, isOld })
        const isOver = Date.parse(row.expires_at) <= now
        const customer = row.customer_id === undefined ? null : byId.get(row.customer_id) ?? row.customer_id
        const legs = row.return_rule ? [["Sent to, for the way in", row.export_observation], ["For the way back", row.return_export_observation]] as const : [["Sent to", row.export_observation]] as const
        const end = <time dateTime={row.expires_at}>{formatTime(row.expires_at, now)}</time>
        const why: [string, ReactNode][] = []

        if (row.withdrawal_reason) why.push(["Why it ends", row.withdrawal_reason])
        if (row.last_error) why.push(["Problem", row.last_error])

        return (
          <li key={row.id} id={`diversion-${row.id}`} className="scroll-mt-20 border-t px-4 py-4 first:border-t-0 target:bg-foreground/3">
            <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
              <div className="min-w-0">
                <p className="flex flex-wrap items-baseline gap-x-3"><span className="font-mono font-medium whitespace-nowrap max-sm:whitespace-normal">{row.rule.nlri.dst_prefix}</span>{customer ? <span>{customer}</span> : null}</p>
                <p className="text-muted-foreground">{trafficWords(row)} to <span className="whitespace-nowrap">{row.profile.id}</span>{row.created_at ? <>, started <Ago at={row.created_at} /></> : null}{row.actor ? ` by ${row.actor}` : ""}{row.reason ? <span className="wrap-anywhere">: {row.reason}</span> : null}</p>
              </div>
              <div className="flex items-center gap-4"><StateWord words={words} />{onWithdraw ? <Button variant="outline" size="sm" aria-label={`Withdraw ${row.rule.nlri.dst_prefix}`} disabled={busy || row.status === "withdrawing"} onClick={(event) => onWithdraw(row, event.currentTarget)}>Withdraw</Button> : null}</div>
            </div>
            <p className="mt-1.5 max-w-[80ch] text-pretty">
              {isOld ? "At the last read: " : ""}{words.sentence}{" "}
              {row.status === "withdrawing" ? null : isOver ? <>Its time was over at {end}.</> : <>It ends by itself in <span className="font-medium tabular-nums">{formatTimeRemaining(row.expires_at, now)}</span>, at {end}.{row.status === "active" ? " Traffic then takes its normal way again." : ""}</>}
            </p>
            {why.length > 0 ? <dl className="mt-1.5 text-muted-foreground">{why.map(([label, text]) => <div key={label} className="flex gap-1.5"><dt className="shrink-0">{label}:</dt><dd className="min-w-0 wrap-anywhere">{text}</dd></div>)}</dl> : null}
            <details className="group mt-2">
              <summary className="flex w-fit max-w-full cursor-pointer list-none items-start gap-1.5 rounded-sm py-0.5 text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
                <ChevronRight aria-hidden="true" className="mt-0.75 size-3.5 shrink-0 transition-transform group-open:rotate-90 motion-reduce:transition-none" />
                <span className="text-pretty">{legs.map(([label, observation], index) => {
                  const { text, isKnown } = exportWords(observation, isOld)

                  return <span key={label}>{index > 0 ? "; " : ""}{index > 0 ? label.toLowerCase() : label}: <span className={isKnown ? undefined : "text-warning"}>{text}</span></span>
                })}</span>
              </summary>
              <div className="space-y-3 pt-2 pl-5">
                <p className="font-mono text-[13px] wrap-anywhere">{describeRow(row)}</p>
                {row.return_rule ? <p className="wrap-anywhere">Return leg: {describeNlri(row.return_rule.nlri)} → {describeTarget(row.return_rule)} · community {row.return_rule.export_community}</p> : null}
                <ExportEvidence label={row.return_rule ? "Way in, to the scrubber" : "What was sent to the routers"} observation={row.export_observation} now={now} isOld={isOld} />
                {row.return_rule ? <ExportEvidence label="Way back, the answers of the address" observation={row.return_export_observation} now={now} isOld={isOld} /> : null}
              </div>
            </details>
          </li>
        )
      })}
    </ul>
  )
}
