"use client"

import { useRef, type ReactNode } from "react"
import Link from "next/link"
import { ArrowUpRight, BookOpen, CircleDashed, FileText, Flag, Gauge, KeyRound, ListFilter, Radar, Send, Timer, Users, Waypoints } from "lucide-react"
import { Fact, Heading, MoreLink, PanelFrame, Path, Statement, type PanelProps } from "@/components/dashboard/details"
import { ReportRate, ReportState } from "@/components/dashboard/report-parts"
import { Ago, StatusIcon } from "@/components/dashboard/rule-parts"
import { ErrorState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Skeleton } from "@/components/ui/skeleton"
import { useCachedCorroborators, useConfigPlaybooks, useEvents } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import type { CachedCorroboratorSignal, CorrelationConfig, WebhookAuth } from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { aloneWords, connectionOf, countWords, DIMENSIONS, heartbeatWords, isConfirming, isSetUp, kindWords, shownNumber, trafficWords, weightWords, type Activity } from "@/lib/detectors"
import { formatControllerUptime } from "@/lib/format"
import { playbookHref, secondsWords } from "@/lib/playbook-words"
import { vectorName } from "@/lib/rule-row"
import type { DetectorEditor } from "./use-detector-editor"
import type { DetectorRow } from "./use-detectors"

const LINK = "rounded-sm underline underline-offset-4 hover:text-foreground"

const AUTH: Record<WebhookAuth["type"], string> = { hmac: "Signs each message", bearer: "API token bound to its name", none: "No proof of who sends" }

function hintOf(kind: Activity["last"]["kind"]): string {
  return kind === "none" ? "It may never have reported, or its reports were too old and are gone. If it should report, check how it is connected."
    : "A quiet link can have no attack reports."
}

/** What the last read proves about its reports, and no more. */
function Reporting({ row, isLoading }: { row: DetectorRow; isLoading: boolean }) {
  const { last, isRecent, count } = row.activity
  const icon = <CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />

  if (isLoading && last.kind === "unknown") return <div role="status" aria-label="Loading its reports"><Skeleton className="h-10" /></div>

  if (last.kind === "unknown") return <Statement icon={icon} lead="Not known when it last reported" rest="What it reported could not be read." />

  if (last.kind === "none") return <Statement icon={icon} lead="No report of it is stored" rest={hintOf(last.kind)} />

  if (last.kind === "not kept") return <Statement icon={icon} lead="No signal of it is kept" rest="A signal that confirms no attack is deleted when its time is over. So it may have reported, and the controller does not tell." />

  return isRecent ? <Statement icon={<StatusIcon tone="ok" className="mt-0.5" />} lead={<>{isConfirming(row) ? "Last known signal" : "Last report"} <Ago at={last.at} /></>} rest={count === null ? "Signals that confirm no attack are deleted, so their number is not known." : `${countWords(row.activity)} in the last 24 hours.`} />
    : <Statement icon={icon} lead={<>Last report <Ago at={last.at} /></>} rest={`${count === 0 ? "None in the last 24 hours. " : ""}${hintOf(last.kind)}`} />
}

/** What stops it from counting, or would surprise. */
function Warnings({ row, config }: { row: DetectorRow; config: CorrelationConfig }) {
  const { webhook } = row
  const confirms = isConfirming(row)

  const warnings = [
    ...(isSetUp(row) ? [] : [{ lead: "Not set up", rest: "It reports, and prefixd takes its reports with the default weight." }]),
    ...(webhook && !webhook.enabled ? [{ lead: "Its webhook is off", rest: "The controller refuses what is sent there." }] : []),
    ...(webhook && confirms ? [{ lead: "Its webhook refuses it", rest: "A detector that only confirms others can't report through a webhook." }] : []),
    ...(confirms && !config.enabled ? [{ lead: "Correlation is off", rest: "So its confirming signals are refused." }] : []),
  ]

  return warnings.map(({ lead, rest }) => <Statement key={lead} icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={lead} rest={rest} />)
}

const quiet = (text: ReactNode) => <span className="block text-muted-foreground">{text}</span>

/** When it last called in and whether its traffic counters still advance. */
function Heartbeat({ heartbeat }: { heartbeat: NonNullable<DetectorRow["heartbeat"]> }) {
  const words = heartbeatWords(heartbeat)
  const traffic = trafficWords(heartbeat)
  const watchTime = heartbeat.watch?.watch_elapsed_seconds ?? null
  const startsOver = heartbeat.reason === "standby" || heartbeat.reason === "credential_store_unavailable" || heartbeat.reason === "reset"
  const hasDetails = !heartbeat.isLoading && heartbeat.state !== "off" && heartbeat.state !== "unavailable"

  return (
    <section aria-label="Heartbeat">
      <Heading>Heartbeat</Heading>
      {heartbeat.isLoading ? <div role="status" aria-label="Loading its heartbeat"><Skeleton className="h-10" /></div>
        : <Statement icon={<StatusIcon tone={words.tone} className="mt-0.5" />} lead={words.lead} rest={words.rest} />}
      {hasDetails ? (
        <dl className="-mt-1">
          <Fact icon={Gauge} label="Limit">{heartbeat.interval !== null ? <>A beat at least every {secondsWords(heartbeat.interval)}{quiet("At the limit a missing beat is overdue.")}</> : "Not known"}</Fact>
          {traffic ? <Fact icon={Waypoints} label="Traffic"><span className={traffic.tone === "warn" ? "font-medium text-warning" : undefined}>{traffic.lead}</span>{quiet(traffic.rest)}</Fact> : null}
          {watchTime !== null
            ? <Fact icon={Timer} label="Watch time">{secondsWords(watchTime)}{quiet("Since the watch started or last reset.")}</Fact>
            : startsOver ? <Fact icon={Timer} label="Watch time">Starts over after reset{quiet("No beat before the reset counts.")}</Fact> : null}
          {heartbeat.uptimeSeconds !== null ? <Fact icon={Timer} label="Controller uptime">{formatControllerUptime(heartbeat.uptimeSeconds)}</Fact> : null}
        </dl>
      ) : null}
    </section>
  )
}

function Trust({ row, config }: { row: DetectorRow; config: CorrelationConfig }) {
  const { settings, activity: { direction } } = row
  const weight = settings?.weight ?? config.default_weight
  const mapping = Object.entries(settings?.confidence_mapping ?? {})

  return (
    <section aria-label="How much it counts">
      <Heading>How much it counts</Heading>
      <dl>
        <Fact icon={Users} label="On its own">{aloneWords(row, config)}</Fact>
        <Fact icon={Gauge} label="Confidence">
          {config.enabled ? <>Counts {weightWords(weight) === "Nothing" ? "for nothing" : weightWords(weight).toLowerCase()}{quiet(`Weight ${shownNumber(weight)}${settings ? "" : ", the default"}`)}</> : <>As reported{quiet("Weights do nothing while correlation is off")}</>}
          {mapping.length > 0 ? quiet(<>In its own messages, {mapping.map(([action, confidence], index) => <span key={action}>{index > 0 ? ", " : ""}<span className="font-mono text-[0.8125rem]">{action}</span>&nbsp;is&nbsp;{formatConfidence(confidence)}</span>)}</>) : null}
        </Fact>
        {isConfirming(row) ? <Fact icon={ListFilter} label="Matches by">The same {(settings?.match_dimensions ?? []).map((dimension) => DIMENSIONS[dimension]).join(" or ")}</Fact> : (
          <Fact icon={ArrowUpRight} label="Outgoing">
            {direction === "outgoing" ? "It reports outgoing attacks" : direction === "given" ? "Its reports say the direction"
              : direction === "missing" ? <>Not recognized{quiet(row.webhook || row.name === "alertmanager" ? "This way in has no field for the direction" : "Its last reports don't say the direction")}</> : <span className="text-muted-foreground">Not known</span>}
          </Fact>
        )}
        {isConfirming(row) ? null : (
          <Fact icon={Flag} label="End">{settings?.reports_end ? <>Tells when an attack ends{quiet("Each attack is shown as open until then")}</> : <>Not told{quiet("So no attack of it is shown as open")}</>}</Fact>
        )}
      </dl>
    </section>
  )
}

function Connection({ row }: { row: DetectorRow }) {
  const { webhook } = row
  const { route, note, guide } = connectionOf(row)

  return (
    <section aria-label="How it is connected">
      <Heading>How it is connected</Heading>
      <dl>
        <Fact icon={Send} label="Posts to"><Path label="Copy the path">{route}</Path>{note ? quiet(note) : null}</Fact>
        {webhook ? <Fact icon={KeyRound} label="Proof">{AUTH[webhook.auth.type]}{webhook.auth.type === "hmac" && webhook.auth.secret_env ? quiet(<>Secret in <span className="font-mono text-xs wrap-anywhere">{webhook.auth.secret_env}</span></>) : null}</Fact> : null}
        {webhook?.root_path ? <Fact icon={Waypoints} label="Message">Can hold several reports</Fact> : null}
        {webhook?.description ? <Fact icon={FileText} label="Description">{webhook.description}</Fact> : null}
      </dl>
      <a href={guide.href} target="_blank" rel="noopener noreferrer" className="mt-1.5 flex w-fit items-center gap-2 rounded-sm py-0.5 text-muted-foreground hover:text-foreground">
        <BookOpen aria-hidden="true" className="size-3.5" />{guide.label}<span className="sr-only"> (opens in a new tab)</span>
      </a>
    </section>
  )
}

function LastReports({ name }: { name: string }) {
  const { data, isOld, mutate } = useEvents({ source: name, limit: 5 })
  const reports = isOld ? undefined : data?.events

  if (reports?.length === 0) return null

  return (
    <section aria-label="What it reported last">
      <Heading>What it reported last</Heading>
      {isOld ? <div className="-my-4"><ErrorState title="Its reports could not be read" onRetry={() => { void mutate() }} /></div> : reports ? (
        <ul className="-mt-1">
          {reports.map((report) => (
            <li key={report.event_id} className="flex items-baseline justify-between gap-x-3 py-1 @max-3xs:flex-wrap">
              <div className="min-w-0">
                <Link href={`/events?id=${encodeURIComponent(report.event_id)}`} className="rounded-sm underline-offset-4 hover:underline">
                  <span className="font-mono text-[0.8125rem] wrap-anywhere">{report.victim_ip}</span> <span className="text-muted-foreground">{vectorName(report.vector)}, <ReportRate event={report} /></span>
                </Link>
                <ReportState event={report} className="text-muted-foreground" />
              </div>
              <span className="shrink-0 text-muted-foreground"><Ago at={report.ingested_at} /></span>
            </li>
          ))}
        </ul>
      ) : <div role="status" aria-label="Loading its last reports"><Skeleton className="h-24" /></div>}
    </section>
  )
}

function whereWords({ customer_id: customer, pop, service_id: service, interface: port }: CachedCorroboratorSignal) {
  return [customer && `customer ${customer}`, pop && `POP ${pop}`, service && `service ${service}`, port && `interface ${port}`].filter(Boolean).join(", ")
}

/** Its signals that wait for an attack to confirm. Only an admin can read them. */
function Waiting({ name }: { name: string }) {
  const { formatTime } = useTimeFormat()
  const { data, isOld, mutate } = useCachedCorroborators({ source: name, limit: 5 })

  return (
    <section aria-label="Waiting signals">
      <Heading aside={data && !isOld && data.total > data.signals.length ? `${data.signals.length} of ${data.total}` : null}>Waiting for an attack to confirm</Heading>
      {isOld ? <div className="-my-4"><ErrorState title="Its waiting signals could not be read" onRetry={() => { void mutate() }} /></div>
        : !data ? <div role="status" aria-label="Loading its waiting signals"><Skeleton className="h-10" /></div>
          : data.signals.length === 0 ? <p className="text-muted-foreground">None right now.</p> : (
            <ul className="-mt-1">
              {data.signals.map((signal) => (
                <li key={signal.signal_id} className="py-1">
                  <p className="flex items-baseline justify-between gap-x-3 @max-3xs:flex-wrap"><span className="min-w-0 wrap-anywhere">{signal.vector ? vectorName(signal.vector) : "Any attack"} at {whereWords(signal)}</span><span className="shrink-0 text-muted-foreground"><Ago at={signal.ingested_at} /></span></p>
                  <p className="text-muted-foreground">{signal.confidence === null ? "No confidence" : `${formatConfidence(signal.confidence)} confidence`}, waits until <time dateTime={signal.expires_at}>{formatTime(signal.expires_at)}</time></p>
                </li>
              ))}
            </ul>
          )}
    </section>
  )
}

/** Which playbooks answer only this detector. */
function AskedBy({ name }: { name: string }) {
  const { data, error } = useConfigPlaybooks()
  const asking = data?.playbooks.filter(({ match }) => match.source === name) ?? []

  if (error || !data) return error ? <p className="text-muted-foreground">Which playbooks ask for it could not be read.</p> : null

  if (asking.length === 0) return null

  return (
    <section aria-label="Playbooks that ask for it">
      <Heading>Playbooks only for its reports</Heading>
      <ul>{asking.map((playbook) => <li key={playbook.name} className="py-0.5"><Link href={playbookHref(playbook.name)} className={`font-mono text-[0.8125rem] wrap-anywhere ${LINK}`}>{playbook.name}</Link></li>)}</ul>
    </section>
  )
}

function Actions({ row: { name, settings, webhook }, editor: { edit, remove } }: { row: DetectorRow; editor: DetectorEditor }) {
  const menu = useRef<HTMLButtonElement>(null)

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => edit({ kind: "source", name })}>{settings ? "Edit" : "Set up"}</Button>
      {webhook ? <Button size="sm" variant="outline" onClick={() => edit({ kind: "webhook", name })}>Edit webhook</Button> : null}
      {settings && webhook ? (
        <DropdownMenu>
          <DropdownMenuTrigger ref={menu} render={<Button size="sm" variant="ghost" className="text-destructive" />}>Remove…</DropdownMenuTrigger>
          <DropdownMenuContent>
            <DropdownMenuItem onClick={() => remove("source", name, menu.current)}>Remove its settings</DropdownMenuItem>
            <DropdownMenuItem onClick={() => remove("webhook", name, menu.current)}>Remove its webhook</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ) : settings || webhook ? <Button size="sm" variant="ghost" className="text-destructive" onClick={() => remove(settings ? "source" : "webhook", name)}>Remove</Button> : null}
    </>
  )
}

interface DetectorPanelProps extends PanelProps {
  row: DetectorRow
  config: CorrelationConfig
  isLoading: boolean
  /** For those who can change it. */
  editor: DetectorEditor | null
}

export function DetectorPanel({ row, config, isLoading, editor, ...props }: DetectorPanelProps) {
  const { isAdmin } = usePermissions()
  const { name } = row

  return (
    <PanelFrame {...props} title={<bdi>{name}</bdi>} isAddress={false} note={kindWords(row)} actions={editor ? <Actions row={row} editor={editor} /> : null}>
      <Reporting row={row} isLoading={isLoading} />
      {row.heartbeat ? <Heartbeat heartbeat={row.heartbeat} /> : null}
      <Warnings row={row} config={config} />
      <Trust row={row} config={config} />
      {isConfirming(row) ? (isAdmin ? <Waiting name={name} /> : null) : <LastReports key={name} name={name} />}
      <AskedBy name={name} />
      <Connection row={row} />
      <nav aria-label="More about this detector" className="space-y-1.5">
        {isConfirming(row) ? null : <MoreLink icon={Radar} href={`/events?source=${encodeURIComponent(name)}`}>All its reports</MoreLink>}
      </nav>
    </PanelFrame>
  )
}

/** For a name from a link that no detector has. */
export function NoDetectorPanel({ name, isLoading, ...props }: PanelProps & { name: string; isLoading: boolean }) {
  return (
    <PanelFrame {...props} title={name} isAddress={false} note="Detector">
      {isLoading ? <div role="status" aria-label="Loading the detector"><Skeleton className="h-10" /></div>
        : <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead="No detector with this name is set up" rest="It has not reported in the last 24 hours either, as far as is known." />}
      <nav aria-label="More about this name"><MoreLink icon={Radar} href={`/events?source=${encodeURIComponent(name)}`}>Reports with this name</MoreLink></nav>
    </PanelFrame>
  )
}
