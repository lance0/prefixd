"use client"

import { ArrowDownLeft, ArrowUpRight, CalendarClock, CalendarPlus, Crosshair, Eye, Fingerprint, Gauge, History, ListTree, Network, Radar, ScrollText, Shield, Zap } from "lucide-react"
import Link from "next/link"
import { ConfidenceBar } from "@/components/dashboard/confidence-bar"
import { Fact, Heading, Id, MoreLink, PanelFrame, Statement, UnloadedPanel, type PanelProps } from "@/components/dashboard/details"
import { StatusIcon } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useEvents, useObservedRules } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { eventDirection, type Event, type ObservedRule } from "@/lib/api"
import { isConfidence } from "@/lib/confidence"
import { formatBps, formatPps } from "@/lib/format"
import { outcomeOf } from "@/lib/report"
import { protocolName, vectorName } from "@/lib/rule-row"

function parsePorts(portsJson: string): number[] {
  try {
    // SAFETY: the controller writes a list of port numbers, or null.
    return (JSON.parse(portsJson) as number[] | null) || []
  } catch {
    return []
  }
}

/** A rate as people say it, and exactly. */
function Rate({ value, unit, text }: { value: number | null; unit: string; text: string }) {
  if (value === null) return <span className="text-muted-foreground">Not reported</span>

  return (
    <span className="whitespace-nowrap tabular-nums">
      {text}
      {value >= 1000 ? <span className="block text-xs text-muted-foreground">{value.toLocaleString("en-US")}&nbsp;{unit}</span> : null}
    </span>
  )
}

function Rates({ event }: { event: Event }) {
  const direction = eventDirection(event)

  const lines = [
    { label: "Receives", icon: ArrowDownLeft, bps: event.bps, pps: event.pps },
    ...(direction ? [{ label: "Sends", icon: ArrowUpRight, bps: direction.bps, pps: direction.pps }] : []),
  ]

  return (
    <section aria-label="Reported rate">
      <Heading aside={direction ? `Reported as ${direction.direction}` : null}>Reported rate</Heading>
      <dl>
        {lines.map(({ label, icon: Icon, bps, pps }) => (
          <div key={label} className="grid grid-cols-[7.5rem_1fr_1fr] gap-3 py-1.5">
            <dt className="flex h-5 items-center gap-2 text-muted-foreground"><Icon aria-hidden="true" className="size-3.5 shrink-0" />{label}</dt>
            <dd><Rate value={bps} unit="bps" text={formatBps(bps)} /></dd>
            <dd><Rate value={pps} unit="pps" text={formatPps(pps)} /></dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

/** The destination ports that got no rule. */
function PortGaps({ event }: { event: Event }) {
  const { omitted, refused, unknown } = event.port_coverage ?? { omitted: [], refused: [], unknown: [] }

  const gaps = [["Left out by the playbook", omitted], ["Refused", refused], ["Unknown, after a server error", unknown]] as const

  if (gaps.every(([, ports]) => ports.length === 0)) return null

  return (
    <Fact icon={ListTree} label="Without a rule">
      {gaps.map(([label, ports]) => (ports.length > 0 ? <span key={label} className="block font-medium text-warning tabular-nums">{label}: {ports.join(", ")}</span> : null))}
    </Fact>
  )
}

function observedWords({ result, action_type: action, rate_bps: rate }: ObservedRule): string {
  switch (result) {
    case "would_apply":
      return action === "police" && rate !== null ? `Would have limited it to ${formatBps(rate)}`
        : action === "discard" ? "Would have dropped it" : action === "blackhole" ? "Would have blackholed the address" : "Would have made a rule"
    case "refused":
      return "Its rule would have been refused"
    case "awaiting_corroboration":
      return "Would have waited for another detector"
    case "not_evaluated":
      return "Was not evaluated"
  }
}

/** What the playbooks that only observe would have done. Nothing is there when there was none. */
function Observed({ id }: { id: string }) {
  const { data, error } = useObservedRules(id)

  if (error && !data) return <p className="text-muted-foreground">Whether a playbook observed this report could not be read.</p>

  if (!data || data.length === 0) return null

  return (
    <section aria-label="Observed only">
      <Heading>Observed only, nothing was done</Heading>
      <ul className="space-y-3">
        {data.map((rule) => (
          <li key={`${rule.observation_id} ${rule.sequence}`} className="flex gap-2">
            <Eye aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
            <p className="min-w-0 text-pretty wrap-anywhere">{observedWords(rule)}<span className="block text-muted-foreground"><span className="font-mono text-[13px]">{rule.playbook}</span>{rule.reason ? `. ${rule.reason}` : ""}</span></p>
          </li>
        ))}
      </ul>
    </section>
  )
}

/** The page about one address. A network has none, but its changes have everything about it. */
export function addressHref(address: string): string | null {
  return address.includes("/") ? null : `/ip-history?ip=${encodeURIComponent(address)}`
}

export function AddressLinks({ address, own }: { address: string; own?: "history" | "changes" }) {
  const { isOperator } = usePermissions()
  const history = addressHref(address)
  const query = encodeURIComponent(address)

  return (
    <nav aria-label="More about this address" className="space-y-2.5">
      {history && own !== "history" ? <MoreLink icon={History} href={history}>History of this address</MoreLink> : null}
      <MoreLink icon={Shield} href={`/mitigations?ip=${query}`}>Rules for this address</MoreLink>
      {isOperator && own !== "changes" ? <MoreLink icon={ScrollText} href={`/audit-log?q=${query}`}>Changes about this address</MoreLink> : null}
    </nav>
  )
}

/** One report, with everything that it says and what came of it. */
export function EventDetailPanel({ event, Title, onClose }: PanelProps & { event: Event }) {
  const { formatTime } = useTimeFormat()
  const { tone, sentence } = outcomeOf(event)
  const ports = parsePorts(event.top_dst_ports_json)
  // null: the detector sent no source ports; "[]": it sent an empty list.
  const sourcePorts = event.top_src_ports_json == null ? null : parsePorts(event.top_src_ports_json)
  const rules = event.outcome_mitigation_ids ?? []

  return (
    <PanelFrame Title={Title} onClose={onClose} title={event.victim_ip} note={`${event.action === "unban" ? "End of" : "Report of"} ${/^[A-Z]{2}/.test(vectorName(event.vector)) ? vectorName(event.vector) : vectorName(event.vector).toLowerCase()} by ${event.source}`}>
      <Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={sentence} rest={event.outcome_reason} />
      <dl>
        {rules.length > 0 ? (
          <Fact icon={Zap} label={rules.length === 1 ? "Rule" : "Rules"}>
            {rules.map((id) => <Link key={id} href={`/mitigations/${id}`} className="block rounded-sm font-mono text-xs leading-5 underline underline-offset-4">{id}</Link>)}
          </Fact>
        ) : null}
        <PortGaps event={event} />
        <Fact icon={Crosshair} label="Attack">{vectorName(event.vector)}</Fact>
        <Fact icon={Radar} label="Detector">{event.source}</Fact>
        <Fact icon={Network} label="Protocol">{event.protocol === null ? <span className="text-muted-foreground">Not reported</span> : protocolName(event.protocol)}</Fact>
        <Fact icon={ListTree} label="To ports">{ports.length > 0 ? <span className="tabular-nums">{ports.join(", ")}</span> : <span className="text-muted-foreground">Not reported</span>}</Fact>
        {sourcePorts === null ? null : (
          <Fact icon={ListTree} label="From ports">
            <span className="tabular-nums">{sourcePorts.length > 0 ? sourcePorts.join(", ") : "None reported"}</span>
            <span className="block text-xs text-muted-foreground">In the order of the detector. Rules that take them from the report keep only known reflector ports.</span>
          </Fact>
        )}
        <Fact icon={Gauge} label="Confidence">
          <ConfidenceBar value={event.confidence} />
          <span className="block text-xs text-muted-foreground">
            {isConfidence(event.confidence) ? `${event.confidence >= 0.8 ? "High" : event.confidence >= 0.5 ? "Medium" : "Low"}. How sure the detector is, not whether a rule works.` : "The detector sent no valid confidence."}
          </span>
        </Fact>
        <Fact icon={CalendarPlus} label="Reported"><time dateTime={event.event_timestamp} className="tabular-nums">{formatTime(event.event_timestamp)}</time></Fact>
        <Fact icon={CalendarClock} label="Received"><time dateTime={event.ingested_at} className="tabular-nums">{formatTime(event.ingested_at)}</time></Fact>
        <Fact icon={Fingerprint} label="Report ID"><Id name="the report ID">{event.event_id}</Id></Fact>
        {event.external_event_id ? <Fact icon={Fingerprint} label="Detector's ID"><Id name="the ID of the detector">{event.external_event_id}</Id></Fact> : null}
      </dl>
      <Rates event={event} />
      {event.action === "ban" ? <Observed id={event.event_id} /> : null}
      <AddressLinks address={event.victim_ip} />
    </PanelFrame>
  )
}

/** A report that is in no loaded list, such as from a link. */
export function EventPanelById({ id, Title, onClose }: PanelProps & { id: string }) {
  const { data, error, mutate } = useEvents({ q: id, limit: 1 })
  const event = data?.events.find(({ event_id }) => event_id === id.toLowerCase())

  if (event) return <EventDetailPanel event={event} Title={Title} onClose={onClose} />

  return (
    <UnloadedPanel
      Title={Title} onClose={onClose} name="report" id={id} error={error} onRetry={() => { void mutate() }}
      isMissing={data !== undefined} missing="It may be older than what is kept, or was refused before it was stored."
    />
  )
}
