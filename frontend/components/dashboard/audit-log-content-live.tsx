"use client"

import { CalendarClock, Crosshair, Fingerprint, ListTree, Radar, ScrollText, Undo2, UserRound, Zap } from "lucide-react"
import Link from "next/link"
import { ActorBadge } from "@/components/dashboard/actor-badge"
import { CopyButton, Fact, Id, MoreLink, PanelFrame, Statement, UnloadedPanel, WithDetails, type PanelProps } from "@/components/dashboard/details"
import { AddressLinks } from "@/components/dashboard/event-detail-panel"
import { ExportButton, FilterChip, Filters, List, Name, SelectFilter, SINCE_OPTIONS, SinceFilter, sinceTime, TextFilter, type Column, type Option } from "@/components/dashboard/list"
import { PageHeader } from "@/components/dashboard/page-header"
import { Address, StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useAuditActions, useAuditLog } from "@/hooks/use-api"
import { useList, type ListPage, type ListSource } from "@/hooks/use-list"
import { usePermissions } from "@/hooks/use-permissions"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { apiErrorMessage, getAllAuditEntries, getAuditLog, type AuditEntry, type AuditQuery } from "@/lib/api"
import { actionName, CHANGE_CSV, changeCsvRow, changeName, cleanupNote, isRefusal, reasonOf, subjectOf } from "@/lib/change"
import { cn } from "@/lib/utils"

/** The ones that only a link or the details set. */
const LINKED = [["actor_id", "By"], ["victim_ip", "Address"], ["operation_id", "Operation"], ["target_type", "Kind of target"], ["target_id", "Target"]] as const

const FILTERS = ["q", "action", "actor_type", "since", "actor_id", "victim_ip", "operation_id", "target_type", "target_id"] as const
const CHOICES = { since: SINCE_OPTIONS }

type Values = Record<(typeof FILTERS)[number], string>

const ACTOR_OPTIONS: Option[] = [
  { value: "", label: "Everyone" }, { value: "operator", label: "People" }, { value: "detector", label: "Detectors" }, { value: "system", label: "prefixd itself" },
]

const idOf = (entry: AuditEntry) => entry.audit_id
const timeOf = (entry: AuditEntry) => entry.timestamp

function queryOf({ since, ...values }: Values): AuditQuery {
  return { ...Object.fromEntries(Object.entries(values).filter(([, value]) => value !== "")), start: sinceTime(since) }
}

async function readPage(query: AuditQuery): Promise<ListPage<AuditEntry>> {
  const { entries, has_more, next_cursor } = await getAuditLog(query)

  return { rows: entries, has_more, next: next_cursor ? () => readPage({ ...query, cursor: next_cursor }) : null }
}

const sourceOf = (values: Values): ListSource<AuditEntry> => ({
  name: "audit", idOf,
  // A search reads a large part of the log, and few of them can run at the same time.
  interval: 15_000,
  // Resolve relative times once for the entire cursor chain.
  read: (limit) => readPage({ ...queryOf(values), limit }),
})

const actorOf = (entry: AuditEntry) => entry.actor_id ?? "prefixd"

function Subject({ entry }: { entry: AuditEntry }) {
  const subject = subjectOf(entry)

  if (!subject) return <span className="text-muted-foreground">Everything</span>

  return subject.isAddress ? <Address className="block truncate font-normal">{subject.text}</Address> : <Name>{subject.text}</Name>
}

const COLUMNS: Column<AuditEntry>[] = [
  {
    label: "Change", isMain: true, className: "@2xl:w-56",
    cell: (entry) => <span className={cn("font-medium", isRefusal(entry) && "text-warning")}>{changeName(entry)}</span>,
    says: (entry) => `${subjectOf(entry)?.text ?? "everything"}, by ${actorOf(entry)}`,
    after: (entry) => <span className="min-w-0 truncate text-muted-foreground @2xl:hidden"><Subject entry={entry} /></span>,
    below: (entry) => <span className="truncate">{actorOf(entry)}</span>,
  },
  { label: "About", className: "w-48 max-w-48", cell: (entry) => <Subject entry={entry} /> },
  { label: "By", className: "w-52 max-w-52 @max-3xl:hidden", cell: (entry) => <Name>{actorOf(entry)}</Name> },
  { label: "Reason", className: "max-w-0 @max-4xl:hidden", cell: (entry) => <Name className="text-muted-foreground">{reasonOf(entry) ?? ""}</Name> },
]

/** One change, with everything that was recorded about it. */
function ChangePanel({ entry, Title, onClose }: PanelProps & { entry: AuditEntry }) {
  const { formatTime } = useTimeFormat()
  const { details, target_id: target, target_type: type, actor_id: actor } = entry
  const subject = subjectOf(entry)
  const reason = cleanupNote(entry) ?? reasonOf(entry)
  const next = details.expires_at ?? details.ended_at
  const time = (value: string) => <time dateTime={value} className="block tabular-nums">{formatTime(value)}</time>
  const json = JSON.stringify(details, null, 2)

  return (
    <PanelFrame Title={Title} onClose={onClose} title={changeName(entry)} isAddress={false} note={subject?.text ?? "Everything"}>
      <Statement icon={isRefusal(entry) ? <StatusIcon tone="warn" className="mt-0.5" /> : <ScrollText aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead={reason ?? "No reason was recorded."} rest={null} />
      <dl>
        <Fact icon={UserRound} label="By">
          <ActorBadge type={entry.actor_type} name={actorOf(entry)} />
          <span className="block text-muted-foreground">{entry.actor_type === "operator" ? "A person or a script" : entry.actor_type === "detector" ? "A detector" : "prefixd itself"}</span>
        </Fact>
        <Fact icon={CalendarClock} label="Time">{time(entry.timestamp)}</Fact>
        {details.previous_expires_at || next ? (
          <Fact icon={CalendarClock} label="End of the rule">
            {details.previous_expires_at ? <span className="block text-muted-foreground">Before {time(details.previous_expires_at)}</span> : null}
            {next ? time(next) : null}
          </Fact>
        ) : null}
        {type === "mitigation" && target ? <Fact icon={Zap} label="Rule"><Link href={`/mitigations/${target}`} className="rounded-sm font-mono text-xs leading-5 underline underline-offset-4">{target}</Link></Fact>
          : type === "event" && target && details.stored !== false ? <Fact icon={Radar} label="Report"><Link href={`/events?id=${encodeURIComponent(target)}`} className="rounded-sm font-mono text-xs leading-5 underline underline-offset-4">{target}</Link></Fact>
            : target ? <Fact icon={Crosshair} label="Target">{type ? <span className="block text-muted-foreground first-letter:uppercase">{type.replaceAll("_", " ")}</span> : null}<Id name="the target">{target}</Id></Fact> : null}
        {details.operation_id ? <Fact icon={Undo2} label="Operation"><Id name="the operation ID">{details.operation_id}</Id></Fact> : null}
        <Fact icon={ListTree} label="Action"><span className="font-mono text-xs">{entry.action}</span></Fact>
        <Fact icon={Fingerprint} label="Change ID"><Id name="the change ID">{entry.audit_id}</Id></Fact>
      </dl>
      <section aria-label="Recorded details">
        <div className="mb-2 flex items-center justify-between"><h3 className="font-medium">Recorded details</h3><CopyButton text={json} label="Copy the recorded details" /></div>
        <pre className="rounded-lg bg-muted/50 p-3 font-mono text-xs leading-5 whitespace-pre-wrap wrap-anywhere">{json}</pre>
      </section>
      <nav aria-label="Other changes" className="space-y-1.5">
        {actor ? <MoreLink icon={UserRound} href={`/audit-log?actor_id=${encodeURIComponent(actor)}`}>All changes by {actor}</MoreLink> : null}
        {details.operation_id ? <MoreLink icon={Undo2} href={`/audit-log?operation_id=${encodeURIComponent(details.operation_id)}`}>All changes of this operation</MoreLink> : null}
        {entry.victim_ip ? <MoreLink icon={ScrollText} href={`/audit-log?victim_ip=${encodeURIComponent(entry.victim_ip)}`}>All changes about this address</MoreLink> : null}
      </nav>
      {subject?.isAddress ? <AddressLinks address={subject.text} own="changes" /> : null}
    </PanelFrame>
  )
}

function ChangePanelById({ id, ...props }: PanelProps & { id: string }) {
  const { data, error, mutate } = useAuditLog({ q: id, limit: 1 })
  const entry = data?.entries.find(({ audit_id }) => audit_id === id.toLowerCase())

  return entry ? <ChangePanel entry={entry} {...props} />
    : <UnloadedPanel {...props} name="change" id={id} error={error} onRetry={() => { void mutate() }} isMissing={data !== undefined} missing="It may be older than what is kept." />
}

/** Who changed what, and why. It needs the operator role, so nobody else sends a request. */
export function AuditLogContentLive() {
  const { isOperator } = usePermissions()
  const { values, refusal, isFiltered, change, clear, cleared, selected, select } = useUrlFilters(FILTERS, undefined, CHOICES)
  const { data: actions, error: actionsError, mutate: readActions } = useAuditActions(isOperator)
  const list = useList(sourceOf(values), isOperator && refusal === null ? values : null)
  const shown = list.rows?.find((entry) => entry.audit_id === selected)
  const note = "What people, detectors and prefixd itself changed, and why."

  if (!isOperator) {
    return (
      <>
        <PageHeader title="Changes" note={note} />
        <Card className="mt-4 py-0"><EmptyState title="This page needs the operator role" description="Ask an administrator for operator access to see who changed rules and settings." /></Card>
      </>
    )
  }

  const known = (actions ?? [...new Set((list.rows ?? []).map(({ action }) => action))]).map((value) => ({ value, label: actionName(value) })).toSorted((a, b) => a.label.localeCompare(b.label))
  const options = [{ value: "", label: "All changes" }, ...known, ...(values.action && !known.some(({ value }) => value === values.action) ? [{ value: values.action, label: actionName(values.action) }] : [])]

  return (
    <WithDetails id={selected} onSelect={select} panel={selected === null ? null : (props) => (shown ? <ChangePanel entry={shown} {...props} /> : <ChangePanelById id={selected} {...props} />)}>
      <PageHeader
        title="Changes"
        note={note}
        actions={<>
          {list.showLatest ? <Button variant="outline" size="sm" onClick={list.showLatest}>Show latest changes</Button> : null}
          <ExportButton name="audit-log" headers={CHANGE_CSV} read={async () => (await getAllAuditEntries(queryOf(values))).map(changeCsvRow)} isEmpty={!list.rows?.length || list.isOld || list.error !== undefined} />
        </>}
      />
      <Filters onClear={isFiltered ? clear : null}>
        <TextFilter key={cleared} label="Search changes" placeholder="Address, name or ID" value={values.q} onChange={(q, isStep) => change({ q }, isStep)} />
        <SelectFilter label="Change" value={values.action} options={options} rest={actions ? undefined : actionsError ? "The others could not be read" : "Loading the others…"} onChange={(action) => change({ action })} />
        <SelectFilter label="By" value={values.actor_type} options={ACTOR_OPTIONS} onChange={(actor_type) => change({ actor_type })} />
        <SinceFilter value={values.since} onChange={(since) => change({ since })} />
        {actionsError && !actions ? (
          <p role="status" className="col-span-full flex flex-wrap items-center gap-x-3 text-muted-foreground">The kinds of change could not be read, so the filter has only those in the list.<Button variant="outline" size="sm" onClick={() => { void readActions() }}>Retry</Button></p>
        ) : null}
        {LINKED.map(([name, label]) => (values[name] ? <FilterChip key={name} label={label} value={values[name]} onRemove={() => change({ [name]: "" })} /> : null))}
      </Filters>
      <List
        name="changes" list={list} columns={COLUMNS} idOf={idOf} timeOf={timeOf} selected={selected} onSelect={select} refusal={refusal} onClear={isFiltered ? clear : null}
        empty={{ title: "No changes are recorded", detail: "Rules that are added or withdrawn, protected addresses and changed settings appear here." }}
        failure={(error) => apiErrorMessage(error, "No recorded change is lost.")}
      />
    </WithDetails>
  )
}
