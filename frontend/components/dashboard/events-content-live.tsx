"use client"

import { useMemo } from "react"
import Link from "next/link"
import { WithDetails } from "@/components/dashboard/details"
import { EventDetailPanel, EventPanelById } from "@/components/dashboard/event-detail-panel"
import { ExportButton, Filters, List, Name, SelectFilter, SINCE_OPTIONS, SinceFilter, sinceTime, TextFilter, type Column, type Option } from "@/components/dashboard/list"
import { PageHeader } from "@/components/dashboard/page-header"
import { AttackNow, Confidence, ReportRate, ReportResult } from "@/components/dashboard/report-parts"
import { Address } from "@/components/dashboard/rule-parts"
import { useCorrelationConfig } from "@/hooks/use-api"
import { useList, type ListSource } from "@/hooks/use-list"
import { useNames } from "@/hooks/use-overview"
import { usePermissions } from "@/hooks/use-permissions"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { apiErrorMessage, EVENT_OUTCOMES, getAllEvents, getEvents, type Event, type EventQuery } from "@/lib/api"
import { detectorSources } from "@/lib/detector-sources"
import { OUTCOMES, REFUSED_OUTCOMES, REPORT_CSV, reportCsvRow } from "@/lib/report"
import { VECTOR_OPTIONS, vectorName, type Names } from "@/lib/rule-row"

const FILTERS = ["q", "outcome", "attack", "vector", "source", "since"] as const
const CHOICES = { since: SINCE_OPTIONS }

const OPEN_ATTACK_OPTIONS: Option[] = [
  { value: "", label: "All reports" }, { value: "all,some,none,unknown", label: "Open attacks" }, { value: "none,unknown", label: "Open without a rule" },
]

const OUTCOME_OPTIONS: Option[] = [
  { value: "", label: "All results" }, { value: REFUSED_OUTCOMES, label: "Any refusal or failure" },
  ...EVENT_OUTCOMES.map((value) => ({ value, label: OUTCOMES[value].label })),
]

const idOf = (event: Event) => event.event_id
const timeOf = (event: Event) => event.ingested_at

function sourceOf({ since, ...query }: Record<(typeof FILTERS)[number], string>): ListSource<Event> {
  return {
    name: "events", idOf,
    read: async (limit) => {
      const { events, has_more } = await getEvents({ ...queryOf(query), start: sinceTime(since), limit })

      return { rows: events, has_more }
    },
  }
}

const queryOf = (query: Pick<EventQuery, "q" | "outcome" | "attack" | "vector" | "source">): EventQuery => ({
  q: query.q || undefined, outcome: query.outcome || undefined, attack: query.attack || undefined, vector: query.vector || undefined, source: query.source || undefined,
})

const columnsOf = (names: Names): Column<Event>[] => [
  { label: "Result", className: "w-60", cell: (event) => <><ReportResult event={event} /><AttackNow event={event} /></> },
  {
    label: "Address", isMain: true, cell: (event) => <Address>{event.victim_ip}</Address>, says: (event) => `${vectorName(event.vector)}, ${event.source}`,
    after: (event) => <span className="truncate text-muted-foreground @max-2xl:hidden">{names.byAddress.get(event.victim_ip)?.service}</span>,
    below: (event) => <>{event.attack && event.attack.state !== "ended" ? <AttackNow event={event} /> : <ReportResult event={event} />}<span className="shrink-0"><ReportRate event={event} /></span></>,
  },
  { label: "Attack", className: "w-40 max-w-40 @max-3xl:hidden", cell: (event) => <Name>{vectorName(event.vector)}</Name> },
  { label: "Detector", className: "w-36 max-w-36 @max-4xl:hidden", cell: (event) => <Name>{event.source}</Name> },
  { label: "Confidence", className: "w-28 text-right tabular-nums @max-5xl:hidden", cell: (event) => <Confidence value={event.confidence} /> },
  { label: "Reported rate", className: "w-36 text-right", cell: (event) => <ReportRate event={event} /> },
]

/** Every report that was stored, and what came of it. */
export function EventsContentLive() {
  const { values, refusal, isFiltered, change, clear, cleared, selected, select } = useUrlFilters(FILTERS, undefined, CHOICES)
  const { isOperator } = usePermissions()
  const { data: correlation } = useCorrelationConfig()
  const names = useNames()
  const columns = useMemo(() => columnsOf(names), [names])
  const list = useList(sourceOf(values), refusal === null ? values : null)
  const shown = list.rows?.find((event) => event.event_id === selected)

  const detectors = [...new Set([...detectorSources(correlation?.config).matchSources, ...(list.rows ?? []).map(({ source }) => source)])].toSorted()

  return (
    <WithDetails id={selected} onSelect={select} panel={selected === null ? null : (props) => (shown ? <EventDetailPanel event={shown} {...props} /> : <EventPanelById id={selected} {...props} />)}>
      <PageHeader
        title="Reports"
        note="What the detectors sent, and what came of it."
        actions={<ExportButton name="events" headers={REPORT_CSV} read={async () => (await getAllEvents({ ...queryOf(values), start: sinceTime(values.since) })).map(reportCsvRow)} isEmpty={!list.rows?.length || list.isOld || list.error !== undefined} />}
      />
      <Filters onClear={isFiltered ? clear : null}>
        <TextFilter key={cleared} label="Search reports" placeholder="Address or ID" value={values.q} onChange={(q, isStep) => change({ q }, isStep)} />
        <SelectFilter label="Result" value={values.outcome} options={OUTCOME_OPTIONS} onChange={(outcome) => change({ outcome })} />
        <SelectFilter label="Open attacks" value={values.attack} options={OPEN_ATTACK_OPTIONS} onChange={(attack) => change({ attack })} />
        <SelectFilter label="Attack" value={values.vector} options={VECTOR_OPTIONS} onChange={(vector) => change({ vector })} />
        <SelectFilter label="Detector" value={values.source} options={[{ value: "", label: "All detectors" }, ...detectors.map((value) => ({ value, label: value }))]} onChange={(source) => change({ source })} />
        <SinceFilter value={values.since} onChange={(since) => change({ since })} />
      </Filters>
      <List
        name="reports" list={list} columns={columns} idOf={idOf} timeOf={timeOf} selected={selected} onSelect={select} refusal={refusal} onClear={isFiltered ? clear : null}
        empty={{ title: "No reports are stored", detail: "They appear here as soon as a detector sends one." }}
        failure={(error) => apiErrorMessage(error, "Detectors can still send reports.")}
        elsewhere="A filter can find them, and the export has them all."
        note={<>Reports that were refused before they were stored are only in {isOperator ? <Link href="/audit-log?action=reject" className="text-foreground underline underline-offset-4">Changes</Link> : "Changes, which needs the operator role"}.</>}
      />
    </WithDetails>
  )
}
