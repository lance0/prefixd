"use client"

import { useEffect, useEffectEvent, useRef, useState, type FormEvent } from "react"
import { useRouter } from "next/navigation"
import { FileText, Radar, Search, Zap } from "lucide-react"
import { elementOf, UnloadedPanel, WithDetails } from "@/components/dashboard/details"
import { DivertedIndicator } from "@/components/dashboard/diverted-indicator"
import { AddressLinks, EventPanelById, isSameAddress, OtherAddressPanel } from "@/components/dashboard/event-detail-panel"
import { IncidentReportDialog } from "@/components/dashboard/incident-report-dialog"
import { Filters, List, Name, SelectFilter, type Column, type Option } from "@/components/dashboard/list"
import { useNowView } from "@/components/dashboard/now-provider"
import { PageHeader } from "@/components/dashboard/page-header"
import { AttackNow, Confidence, ReportRate, ReportResult, ReportState } from "@/components/dashboard/report-parts"
import { RulePanel, useRuleKeys } from "@/components/dashboard/rule-details"
import { StatusDot, StatusWord } from "@/components/dashboard/rule-parts"
import { EmptyState } from "@/components/dashboard/states"
import { WithdrawProvider } from "@/components/dashboard/withdraw-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { useEvents, useIpHistory, useMitigation } from "@/hooks/use-api"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import { MOST_ROWS, PAGE_ROWS, type ListState } from "@/hooks/use-list"
import { useNames } from "@/hooks/use-overview"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { steadyState } from "@/hooks/use-now"
import { apiErrorCode, apiErrorMessage, apiErrorStatus, getIncidentReport, isNotFound, liveMitigationStatus, type Event, type IpHistoryEvent, type IpHistoryResponse, type Mitigation } from "@/lib/api"
import { attackKey } from "@/lib/attack-rates"
import { controllerNow } from "@/lib/controller-clock"
import { actionWords, ENDED, ruleRow, vectorName, type RuleRow } from "@/lib/rule-row"
import { forRecord } from "@/lib/rule-state"
import { cn } from "@/lib/utils"

const FILTERS = ["ip", "show"] as const

const SHOW_OPTIONS: Option[] = [{ value: "", label: "Reports and rules" }, { value: "reports", label: "Only reports" }, { value: "rules", label: "Only rules" }]
const CHOICES = { show: SHOW_OPTIONS }

/** A rule, or a report. The history has a report without its result until the list of reports is read too. */
type Entry = RuleRow | Event | IpHistoryEvent

const isRule = (entry: Entry): entry is RuleRow => "mitigation" in entry
const idOf = (entry: Entry) => (isRule(entry) ? entry.id : entry.event_id)
const timeOf = (entry: Entry) => (isRule(entry) ? entry.mitigation.created_at : entry.ingested_at)

/** Since when an answer has no gap. Where one kind was cut off, older rows of the other would stand alone. */
function wholeSince({ events, mitigations }: Pick<IpHistoryResponse, "events" | "mitigations">, limit: number): number {
  const oldest = (times: string[]) => (times.length < limit ? -Infinity : Date.parse(times.at(-1) ?? ""))

  return Math.max(oldest(events.map(({ ingested_at }) => ingested_at)), oldest(mitigations.map(({ created_at }) => created_at)))
}

/** The reports and the rules of one address as one list, newest first. */
function useHistory(address: string, show: string, selected: string | null) {
  /** The address whose longer history was asked for. */
  const [longFor, setLongFor] = useState<string | null>(null)
  const isLong = longFor === address
  const long = useIpHistory(isLong && address ? address : null, MOST_ROWS)
  // The short answer stays until the long one is there, and then nobody needs it.
  const short = useIpHistory(address && !long.data ? address : null, PAGE_ROWS)
  const { data, error, isOld, mutate } = long.data ? long : short
  const limit = long.data ? MOST_ROWS : PAGE_ROWS
  const [read, setRead] = useState<{ data: typeof data; at: string } | null>(null)
  const longReports = useEvents(long.data ? { q: address, limit: MOST_ROWS } : null)
  const shortReports = useEvents(address && !longReports.data ? { q: address, limit: PAGE_ROWS } : null)
  const reports = longReports.data ? longReports : shortReports
  const { rules, status, context } = useNowView()
  const names = useNames()

  if (data && read?.data !== data) setRead({ data, at: new Date(controllerNow()).toISOString() })

  // A kind that is not shown leaves no gap.
  const asked = data && { events: show === "rules" ? [] : data.events, mitigations: show === "reports" ? [] : data.mitigations }
  const since = asked ? wholeSince(asked, limit) : -Infinity
  let rows: Entry[] | undefined
  const live = new Map(rules.map((rule) => [rule.mitigation.mitigation_id, rule]))

  const rowOf = (listed: Mitigation, isFromOld: boolean) => {
    const known = live.get(listed.mitigation_id)

    // Either read can be the older one. For the same time the live list knows more: also that a rule is being removed.
    if (known && Date.parse(known.mitigation.updated_at) >= Date.parse(listed.updated_at)) return ruleRow(known.mitigation, known.state, names)

    // The history does not say whether the removal of an ended rule is still pending.
    const isOver = (listed.status === "withdrawn" || listed.status === "expired") && listed.withdrawal_pending === undefined

    return ruleRow(listed, isOver ? ENDED : steadyState(listed, forRecord(context, isFromOld)), names)
  }

  if (asked) {
    const results = new Map((reports.data?.events ?? []).map((event) => [event.event_id, event]))

    rows = [
      ...asked.events.map((event) => results.get(event.event_id) ?? event),
      ...asked.mitigations.map((rule) => rowOf(rule, isOld)),
    ].filter((entry) => Date.parse(timeOf(entry)) >= since).toSorted((a, b) => Date.parse(timeOf(b)) - Date.parse(timeOf(a)))
  }

  const isCut = Number.isFinite(since)
  /** The last row when older ones were asked for. */
  const goOnAfter = useRef<string | null>(null)

  // Goes on where the button was, which can be gone.
  const goOn = useEffectEvent(() => {
    const at = goOnAfter.current === null ? -1 : (rows ?? []).findIndex((entry) => idOf(entry) === goOnAfter.current)
    const next = at < 0 ? undefined : rows?.[at + 1]
    goOnAfter.current = null

    if (next) elementOf(idOf(next))?.focus({ preventScroll: true })
  })

  useEffect(() => { if (long.data) goOn() }, [long.data])

  const list: ListState<Entry> = {
    rows, isOld: false, hasMore: isCut && "maybe", isFull: limit === MOST_ROWS, error, isStale: isOld, readAt: read?.at ?? null, retry: () => { void mutate() },
    more: !isLong || long.data ? "idle" : long.error ? "failed" : "loading",
    loadMore: async () => {
      const last = rows?.at(-1)
      goOnAfter.current = last ? idOf(last) : null

      if (isLong) await long.mutate()
      else setLongFor(address)

      return null
    },
  }

  // A link can be to a rule that the list leaves out, that is older than the answer, or that is about another address.
  const listed = data?.mitigations.find(({ mitigation_id }) => mitigation_id === selected)
  const isUnknown = data !== undefined && selected !== null && !listed && !data.events.some(({ event_id }) => event_id === selected)
  const linked = useMitigation(isUnknown ? selected : null)
  const linkedRow = isUnknown && linked.data ? rowOf(linked.data, linked.isOld) : undefined
  // The controller answers so when the ID is not that of a rule. Then it can be that of a report.
  const isNoRule = linked.error !== undefined && (isNotFound(linked.error) || apiErrorStatus(linked.error) === 400)

  return {
    data, list, rule: listed ? rowOf(listed, isOld) : linkedRow, resultsFailed: reports.isOld,
    active: status === "current" && data ? rules.filter(({ mitigation }) => liveMitigationStatus(mitigation.status) && isSameAddress(mitigation.victim_ip, data.ip)).length : status === "loading" || !data ? undefined : null,
    /** What to show of the selected item before it is known what it is. */
    looking: data === undefined ? { error, retry: () => { void mutate() } } : isUnknown && !linked.data && !isNoRule ? { error: linked.error, retry: () => { void linked.mutate() } } : null,
  }
}

function What({ entry }: { entry: Entry }) {
  const Icon = isRule(entry) ? Zap : Radar

  return (
    <span className="flex items-center gap-2.5">
      <Icon aria-hidden="true" className={cn("size-4 shrink-0", !isRule(entry) && "text-muted-foreground")} />
      <span className="truncate"><span className="font-medium">{isRule(entry) ? "Rule" : "Report"}</span> <span className="text-muted-foreground">{vectorName(isRule(entry) ? entry.mitigation.vector : entry.vector)}</span></span>
    </span>
  )
}

function Result({ entry }: { entry: Entry }) {
  if (isRule(entry)) return <span className="flex min-w-0 items-center gap-2"><StatusDot tone={entry.tone} /><StatusWord row={entry} /></span>

  return "action" in entry ? <><ReportResult event={entry} /><AttackNow event={entry} /></> : <span className="text-muted-foreground">Open it for the result</span>
}

/** The rate that was reported, or what the rule does. */
function Amount({ entry }: { entry: Entry }) {
  return isRule(entry) ? <span className="whitespace-nowrap">{actionWords(entry.mitigation)}</span> : <ReportRate event={entry} />
}

const COLUMNS: Column<Entry>[] = [
  { label: "What", isMain: true, cell: (entry) => <What entry={entry} />, says: (entry) => (isRule(entry) ? entry.label : entry.source), below: (entry) => <>{"action" in entry ? <ReportState event={entry} /> : <Result entry={entry} />}<span className="shrink-0"><Amount entry={entry} /></span></> },
  { label: "Result", className: "w-60", cell: (entry) => <Result entry={entry} /> },
  { label: "Detector", className: "w-36 max-w-36 @max-4xl:hidden", cell: (entry) => (isRule(entry) ? null : <Name>{entry.source}</Name>) },
  { label: "Confidence", className: "w-28 text-right tabular-nums @max-5xl:hidden", cell: (entry) => (isRule(entry) ? null : <Confidence value={entry.confidence} />) },
  { label: "Rate or action", className: "w-40 text-right", cell: (entry) => <Amount entry={entry} /> },
]

/** A rule has no detector and no confidence of its own. */
const RULE_COLUMNS = COLUMNS.filter(({ label }) => label !== "Detector" && label !== "Confidence")

function AddressForm({ address, onLookUp }: { address: string; onLookUp: (address: string) => void }) {
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const asked = String(new FormData(event.currentTarget).get("ip") ?? "").trim()

    if (asked !== "" && asked !== address) onLookUp(asked)
  }

  return (
    // The key puts the address back after Back.
    <form key={address} onSubmit={submit} className="col-span-full flex gap-2 @max-3xs:flex-wrap sm:w-88">
      <div className="relative min-w-0 flex-1 @max-3xs:basis-full">
        <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input name="ip" aria-label="IP address" placeholder="203.0.113.10" defaultValue={address} maxLength={64} spellCheck={false} autoComplete="off" autoCapitalize="none" className="pl-9 font-mono" />
      </div>
      <Button type="submit" variant="outline">Look up</Button>
    </form>
  )
}

function IncidentReport({ address }: { address: string }) {
  const [report, setReport] = useState<{ markdown: string | null; loading: boolean } | null>(null)

  const make = async () => {
    setReport({ markdown: null, loading: true })
    const markdown = await getIncidentReport({ ip: address }).catch(() => null)
    setReport((current) => current && { markdown, loading: false })
  }

  return (
    <>
      <Button variant="outline" size="sm" onClick={() => { void make() }}><FileText aria-hidden="true" />Incident report</Button>
      <IncidentReportDialog markdown={report?.markdown ?? null} filename={`incident-${address}.md`} open={report !== null} onOpenChange={(open) => { if (!open) setReport(null) }} loading={report?.loading ?? false} />
    </>
  )
}

function History() {
  const { values: { ip: address, show }, refusal, change, selected, select } = useUrlFilters(FILTERS, undefined, CHOICES)
  const router = useRouter()
  const { data, list, rule, active, looking, resultsFailed } = useHistory(address, show, selected)
  const onRuleKey = useRuleKeys(rule)
  const { attacks } = useAttackRates(HOUR)
  const about = [data?.service?.name, data?.customer?.name].filter(Boolean).join(" · ")
  const isOther = rule !== undefined && data !== undefined && !isSameAddress(rule.mitigation.victim_ip, data.ip)
  const showAll = show === "" ? null : () => change({ show: "" })

  return (
    <WithDetails
      id={selected}
      onSelect={select}
      onOpenPage={rule && !isOther ? () => router.push(`/mitigations/${rule.id}`) : undefined}
      onOtherKey={isOther ? undefined : onRuleKey}
      panel={selected === null ? null : (props) => (rule && isOther ? <OtherAddressPanel id={selected} name="rule" address={rule.mitigation.victim_ip} {...props} /> : rule ? <RulePanel key={selected} row={rule} attack={attacks.find(({ key }) => key === attackKey(rule.mitigation)) ?? null} {...props} />
        : looking ? <UnloadedPanel name="entry" id={selected} isMissing={false} missing="" error={looking.error} onRetry={looking.retry} {...props} />
          : <EventPanelById key={selected} id={selected} address={data?.ip} {...props} />)}
    >
      <PageHeader
        title={address ? <span className="font-mono">{address}</span> : "One address"}
        note={address ? about || (data ? "No customer prefix or service asset lists this address." : null) : "Every report and rule of one address."}
        meta={address ? (
          <>
            {/* Many reports can stand between the top of the list and a rule that is still there. */}
            {active === null && show !== "rules" ? <span>How many rules are active is not known.</span> : null}
            {active && show !== "rules" ? <button type="button" onClick={() => change({ show: "rules" })} className="rounded-sm py-0.5 underline underline-offset-4">{active === 1 ? "1 rule is active" : `${active} rules are active`}</button> : null}
            <DivertedIndicator host={address} showUnknown />
          </>
        ) : null}
        actions={address ? <IncidentReport key={address} address={address} /> : null}
      />
      <Filters onClear={showAll}>
        <AddressForm address={address} onLookUp={(ip) => change({ ip })} />
        {address ? <SelectFilter label="Show" value={show} options={SHOW_OPTIONS} onChange={(value) => change({ show: value })} /> : null}
      </Filters>
      {address ? (
        <>
          <List
            key={address} name="entries" list={list} columns={show === "rules" ? RULE_COLUMNS : COLUMNS} idOf={idOf} timeOf={timeOf} selected={selected} onSelect={select} refusal={refusal} onClear={showAll}
            empty={{ title: "Nothing is recorded for this address", detail: "There is no report and no rule for it. Older ones can have been removed." }}
            failure={(error) => (apiErrorCode(error) === "validation_failed" && apiErrorStatus(error) === 400 ? "Enter one valid IP address, without a prefix length." : apiErrorMessage(error, "Its rules stay as they are."))}
            elsewhere="Reports and Rules can find them."
            note={resultsFailed ? "What came of the reports could not be read, so it can be missing or out of date." : null}
          />
          <AddressLinks address={address} own="history" />
        </>
      ) : (
        <Card className="py-0"><EmptyState title="Which address?" description="Enter an IP address, or open one from a rule or a report." /></Card>
      )}
    </WithDetails>
  )
}

/** Everything that happened to one address. */
export function AddressHistory() {
  return <WithdrawProvider><History /></WithdrawProvider>
}
