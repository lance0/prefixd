"use client"

import { Activity, ArrowDownLeft, ArrowUpRight, CalendarClock, CalendarPlus, Crosshair, Eye, Fingerprint, Gauge, History, ListTree, Network, Radar, ScrollText, Shield, Zap } from "lucide-react"
import Link from "next/link"
import { ConfidenceBar } from "@/components/dashboard/confidence-bar"
import { Fact, Heading, Id, MoreLink, PanelFrame, Statement, UnloadedPanel, type PanelProps } from "@/components/dashboard/details"
import { StatusIcon, StopTime } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useEvent, useEvents, useObservedRules } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { apiErrorStatus, eventDirection, type Attack, type Event } from "@/lib/api"
import { isConfidence } from "@/lib/confidence"
import { formatBps, formatPps } from "@/lib/format"
import { observedWords, playbookHref } from "@/lib/playbook-words"
import { attackOf, outcomeOf } from "@/lib/report"
import { byStop, endingOf } from "@/lib/rule-ending"
import { actionWords, protocolName, vectorName } from "@/lib/rule-row"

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
          <div key={label} className="flex flex-wrap gap-x-3 py-1.5">
            <dt className="flex h-5 w-30 items-center gap-2 text-muted-foreground"><Icon aria-hidden="true" className="size-3.5 shrink-0" />{label}</dt>
            <dd className="grow basis-24"><Rate value={bps} unit="bps" text={formatBps(bps)} /></dd>
            <dd className="grow basis-24"><Rate value={pps} unit="pps" text={formatPps(pps)} /></dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

/** The destination ports that this report got no rule for, and those where nobody knows. */
function PortGaps({ event }: { event: Event }) {
  const { omitted, refused, unknown } = event.port_coverage ?? { omitted: [], refused: [], unknown: [] }
  const line = (label: string, ports: number[]) => (ports.length > 0 ? <span className="block font-medium text-warning tabular-nums">{label}: {ports.join(", ")}</span> : null)

  return (
    <>
      {omitted.length + refused.length > 0 ? <Fact icon={ListTree} label="Without a rule">{line("Left out by the playbook", omitted)}{line("Refused", refused)}</Fact> : null}
      {unknown.length > 0 ? <Fact icon={ListTree} label="Rule not known">{line("After a server error", unknown)}<span className="block text-muted-foreground">These ports can have a rule.</span></Fact> : null}
      {event.port_coverage?.port_zero_reported ? <Fact icon={ListTree} label="Port 0">Port 0 was reported (fragments or unknown ports).<span className="block text-muted-foreground">Rules with destination ports don&apos;t cover later fragments.</span></Fact> : null}
    </>
  )
}

/** The live rules of an attack, and when each one stops by itself. */
function AttackRules({ attack: { state, rules = [], rules_live: live }, ends, dryRun }: { attack: Attack; dryRun: boolean; ends: "known" | "loading" | "failed" }) {
  const { formatTime } = useTimeFormat()

  return (
    <>
      {rules.toSorted(byStop).map((rule) => {
        const { at, isExtended, note } = endingOf(rule, dryRun)

        return (
          <div key={rule.mitigation_id} className="mt-2">
            <Link href={`/mitigations/${rule.mitigation_id}`} className="block w-fit rounded-sm underline underline-offset-4">
              {actionWords({ action_type: rule.action_type, rate_bps: null })}
              {ends === "known" ? <>, {isExtended ? "extended automatically until" : "ends"} {state === "open" ? <StopTime at={at} /> : <time dateTime={at} className="tabular-nums">{formatTime(at)}</time>}</> : null}
            </Link>
            {ends === "known" && note ? <span className="block text-pretty text-muted-foreground">{note}</span> : null}
          </div>
        )
      })}
      {ends === "failed" ? <span className="mt-2 block text-muted-foreground">When {rules.length === 1 ? "it ends" : "they end"} could not be read.</span> : null}
      {live > rules.length ? <span className="mt-2 block text-muted-foreground">Showing {rules.length} of {live} live rules</span> : null}
    </>
  )
}

function AttackFact({ id, attack: listed, isOld: isListOld }: { id: string; attack: Attack; isOld: boolean }) {
  const { formatTime } = useTimeFormat()
  // Only this read has when the rules stop. The deadline in the list is only the next one.
  const own = useEvent(listed.rules?.length ? id : null)
  const isCurrent = own.data !== undefined && !own.isOld
  // The own report can be without an attack, for example from a standby controller.
  const attack = isCurrent ? own.data?.attack : listed
  const isOld = isListOld && !isCurrent
  // An older controller does not have this read.
  const ends = isCurrent || (own.error && apiErrorStatus(own.error) === 404) ? "known" : own.error || own.isOld ? "failed" : "loading"

  if (!attack) return null
  // That it has ended does not change any more.
  if (isOld && attack.state !== "ended") return <Fact icon={Activity} label="Attack now">Not known<span className="block text-muted-foreground">It was open when this report was last read.</span></Fact>

  return (
    <Fact icon={Activity} label="Attack now">
      <span className="flex gap-2"><StatusIcon tone={attackOf(attack).tone} className="mt-0.5" />{attackOf(attack).sentence}</span>
      {attack.rules_refused > 0 ? <span className="block text-muted-foreground tabular-nums">Rules refused: {attack.rules_refused}</span> : null}
      <span className="block text-muted-foreground">
        {attack.ended_at ? <>Ended <time dateTime={attack.ended_at} className="tabular-nums">{formatTime(attack.ended_at)}</time></>
          : attack.rules?.length ? null : attack.rule_expires_at ? <>Its next rule ends <time dateTime={attack.rule_expires_at} className="tabular-nums">{formatTime(attack.rule_expires_at)}</time></>
            : "Add a rule by hand if it still needs one."}
      </span>
      {!isOld && attack.rules ? <AttackRules attack={attack} ends={ends} dryRun={own.data?.outcome === "dry_run"} /> : null}
    </Fact>
  )
}

/** What the playbooks that only observe would have done. Nothing is there when there was none. */
function Observed({ id }: { id: string }) {
  const { data, error } = useObservedRules(id)

  if (error && !data) return <p className="text-muted-foreground">Whether a playbook observed this report could not be read.</p>

  if (!data || data.length === 0) return null

  return (
    <section aria-label="Observed only">
      <Heading>What observing playbooks would have done</Heading>
      <p className="mb-3 text-muted-foreground">These playbooks only observe, so they did nothing. Another one can still have acted.</p>
      <ul className="space-y-3">
        {data.map((rule) => (
          <li key={`${rule.observation_id} ${rule.sequence}`} className="flex gap-2">
            <Eye aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
            <p className="min-w-0 text-pretty wrap-anywhere">{observedWords(rule)}<span className="block text-muted-foreground"><Link href={playbookHref(rule.playbook)} className="rounded-sm font-mono text-[0.8125rem] underline underline-offset-4">{rule.playbook}</Link>{rule.reason ? `. ${rule.reason}` : ""}</span></p>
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
    <nav aria-label={own ? `More about ${address}` : "More about this address"} className="space-y-1.5">
      {history && own !== "history" ? <MoreLink icon={History} href={history}>History of this address</MoreLink> : null}
      <MoreLink icon={Shield} href={`/mitigations?status=all&q=${query}`}>Rules for this address</MoreLink>
      {isOperator && own !== "changes" ? <MoreLink icon={ScrollText} href={`/audit-log?q=${query}`}>Changes about this address</MoreLink> : null}
    </nav>
  )
}

/** One report, with everything that it says and what came of it. `isOld` when it could not be read again. */
export function EventDetailPanel({ event, isOld = false, Title, onClose }: PanelProps & { event: Event; isOld?: boolean }) {
  const { formatTime } = useTimeFormat()
  const { tone, sentence } = outcomeOf(event)
  const ports = parsePorts(event.top_dst_ports_json)
  // null: the detector sent no source ports; "[]": it sent an empty list.
  const sourcePorts = event.top_src_ports_json == null ? null : parsePorts(event.top_src_ports_json)
  const linked = [
    { name: "Rule", ids: event.outcome_mitigation_ids ?? [] },
    { name: "Kept rule", ids: event.kept_mitigation_ids ?? [] },
  ].filter(({ ids }) => ids.length > 0)

  return (
    <PanelFrame Title={Title} onClose={onClose} title={event.victim_ip} note={<>{event.action === "unban" ? "End of" : "Report of"} {/^[A-Z]{2}/.test(vectorName(event.vector)) ? vectorName(event.vector) : vectorName(event.vector).toLowerCase()} by <bdi>{event.source}</bdi></>}>
      <Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={sentence} rest={event.outcome_reason} />
      <dl>
        {linked.map(({ name, ids }) => (
          <Fact key={name} icon={Zap} label={ids.length === 1 ? name : `${name}s`}>
            {ids.map((id) => <Link key={id} href={`/mitigations/${id}`} className="block rounded-sm font-mono text-xs leading-5 underline underline-offset-4">{id}</Link>)}
          </Fact>
        ))}
        {event.attack ? <AttackFact id={event.event_id} attack={event.attack} isOld={isOld} /> : null}
        <PortGaps event={event} />
        <Fact icon={Crosshair} label="Attack">{vectorName(event.vector)}</Fact>
        <Fact icon={Radar} label="Detector"><bdi>{event.source}</bdi></Fact>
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

/** An address as a rule or a report has it, which can be a network with one address. */
export const isSameAddress = (victim: string, address: string) => victim === address || victim === `${address}/${address.includes(":") ? 128 : 32}`

/** For a link on the page of one address to something about another one. */
export function OtherAddressPanel({ id, name, address, ...props }: PanelProps & { id: string; name: "rule" | "report"; address: string }) {
  const history = address === "any" ? null : addressHref(address)
  const href = history ? `${history}&id=${encodeURIComponent(id)}` : name === "rule" ? `/mitigations/${encodeURIComponent(id)}` : `/events?id=${encodeURIComponent(id)}`

  return (
    <PanelFrame {...props} title="Another address" isAddress={false} note={<span className="font-mono text-xs">{id}</span>}>
      <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={`This link is to a ${name} that is not about this address.`} rest={address === "any" ? "The rule is for any address." : <>The {name} is about <span className="font-mono text-[0.8125rem] wrap-anywhere">{address}</span>.</>} />
      <MoreLink icon={name === "rule" ? Zap : Radar} href={href}>Open the {name}{history ? " there" : ""}</MoreLink>
    </PanelFrame>
  )
}

interface EventPanelByIdProps extends PanelProps {
  id: string
  /** The address of the page, if it is about one. */
  address?: string
}

/** A report that is in no loaded list, such as from a link. */
export function EventPanelById({ id, address, Title, onClose }: EventPanelByIdProps) {
  const { data, error, isOld, mutate } = useEvents({ q: id, limit: 1 })
  const event = data?.events.find(({ event_id }) => event_id === id.toLowerCase())

  if (event && address !== undefined && !isSameAddress(event.victim_ip, address)) return <OtherAddressPanel id={id} name="report" address={event.victim_ip} Title={Title} onClose={onClose} />

  if (event) return <EventDetailPanel event={event} isOld={isOld} Title={Title} onClose={onClose} />

  return (
    <UnloadedPanel
      Title={Title} onClose={onClose} name={address === undefined ? "report" : "entry"} id={id} error={error} onRetry={() => { void mutate() }}
      isMissing={data !== undefined} missing="It may be older than what is kept, or was refused before it was stored."
    />
  )
}
