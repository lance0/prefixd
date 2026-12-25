"use client"

import { useMemo } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { GroupPanel, groupState } from "@/components/dashboard/correlation/group-details"
import { WithDetails } from "@/components/dashboard/details"
import { Filters, List, Name, SelectFilter, SINCE_OPTIONS, SinceFilter, sinceTime, type Column, type Option } from "@/components/dashboard/list"
import { PageHeader } from "@/components/dashboard/page-header"
import { Confidence } from "@/components/dashboard/report-parts"
import { Address, StatusDot } from "@/components/dashboard/rule-parts"
import { Button } from "@/components/ui/button"
import { OPEN_GROUPS, useSignalGroups } from "@/hooks/use-api"
import { useHeldAttacks } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { useList, type ListSource } from "@/hooks/use-list"
import { useNames } from "@/hooks/use-overview"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { apiErrorMessage, getSignalGroups, type SignalGroup } from "@/lib/api"
import { VECTOR_OPTIONS, vectorName, type Names } from "@/lib/rule-row"
import { timeLeftWords } from "@/lib/rule-words"

const FILTERS = ["status", "vector", "since"] as const
// Not only those that wait for reports: an attack that has its rule does not, and is what an operator looks for.
const DEFAULTS = { status: "all" }
const CHOICES = { since: SINCE_OPTIONS }

const STATUS_OPTIONS: Option[] = [{ value: "all", label: "Any status" }, { value: "open", label: "Waits for reports" }, { value: "resolved", label: "Rule added" }, { value: "expired", label: "No new rule" }]

const idOf = (group: SignalGroup) => group.group_id
const timeOf = (group: SignalGroup) => group.created_at

// Links from before can have "all" for the attack too.
const sourceOf = ({ status, vector, since }: Record<(typeof FILTERS)[number], string>): ListSource<SignalGroup> => ({
  name: "signal-groups", idOf,
  read: async (limit) => {
    const { groups, has_more } = await getSignalGroups({ status: status === "all" ? undefined : status, vector: vector === "all" ? undefined : vector || undefined, start: sinceTime(since), limit })

    return { rows: groups, has_more }
  },
})

function State({ group }: { group: SignalGroup }) {
  const { label, tone } = groupState(group)

  return <span className="flex items-center gap-2 whitespace-nowrap"><StatusDot tone={tone} />{label}</span>
}

/** How long an open group still takes reports. */
function Wait({ group }: { group: SignalGroup }) {
  const left = useEverySecond((now) => (Date.parse(group.window_expires_at) > now ? timeLeftWords(group.window_expires_at, now) : "Time is up"))

  return group.status === "open" ? <span className="whitespace-nowrap tabular-nums">{left}</span> : <span className="text-muted-foreground">Closed</span>
}

const columnsOf = (names: Names): Column<SignalGroup>[] => [
  { label: "Status", className: "w-40", cell: (group) => <State group={group} /> },
  {
    label: "Address", isMain: true, cell: (group) => <Address>{group.victim_ip}</Address>, says: (group) => vectorName(group.vector),
    after: (group) => <span className="truncate text-muted-foreground @max-2xl:hidden">{names.byAddress.get(group.victim_ip)?.service}</span>,
    below: (group) => <><State group={group} /><span className="truncate">{vectorName(group.vector)}</span></>,
  },
  { label: "Attack", className: "w-40 max-w-40", cell: (group) => <Name>{vectorName(group.vector)}</Name> },
  { label: "Detectors", className: "w-28 text-right tabular-nums @max-4xl:hidden", cell: (group) => group.source_count },
  { label: "Confidence", className: "w-28 text-right tabular-nums", cell: (group) => <Confidence value={group.derived_confidence} /> },
  { label: "Waits for reports", className: "w-40 text-right @max-3xl:hidden", cell: (group) => <Wait group={group} /> },
]

function openWords({ count, has_more: hasMore }: { count: number; has_more: boolean }): string {
  if (count === 0) return "None waits for more reports."

  return `${hasMore ? "More than " : ""}${count} ${count === 1 && !hasMore ? "waits" : "wait"} for more reports.`
}

/**
 * The reports of open attacks that made no rule. Another report of the same attack can have
 * one, so this counts reports, not attacks. The link lists the same ones.
 */
function WithoutRule() {
  const { data, error } = useHeldAttacks()

  if (error || (data && !data.isAll)) return " Reports of open attacks without a rule could not all be read."

  if (!data || data.reports.length === 0) return null
  const { length } = data.reports
  const rule = data.reports.some(({ attack }) => attack?.coverage === "unknown") ? "known rule" : "rule"

  return <> <Link href="/events?attack=none,unknown" className="text-foreground underline underline-offset-4">{length === 1 ? `1 report of an open attack has no ${rule} of its own.` : `${length} reports of open attacks have no ${rule} of their own.`}</Link></>
}

/** What the detectors reported together, attack by attack. */
export function GroupsTab() {
  const { values, refusal, isFiltered, change, clear, selected, select } = useUrlFilters(FILTERS, DEFAULTS, CHOICES)
  const router = useRouter()
  const names = useNames()
  const { data: open, isOld: openIsOld } = useSignalGroups(OPEN_GROUPS)
  const columns = useMemo(() => columnsOf(names), [names])
  const list = useList(sourceOf(values), refusal === null ? values : null)

  return (
    <WithDetails
      id={selected}
      onSelect={select}
      onOpenPage={() => router.push(`/correlation/groups/${selected}`)}
      panel={selected === null ? null : (props) => <GroupPanel key={selected} id={selected} group={list.rows?.find((group) => group.group_id === selected)} {...props} />}
    >
      <PageHeader title="Attacks" note={<>Reports of one attack from all detectors together.{openIsOld ? " How many wait for more reports is not known." : open ? ` ${openWords(open)}` : ""}<WithoutRule /></>} />
      <Filters onClear={isFiltered ? clear : null}>
        <SelectFilter label="Status" value={values.status} options={STATUS_OPTIONS} onChange={(status) => change({ status })} />
        <SelectFilter label="Attack" value={values.vector === "all" ? "" : values.vector} options={VECTOR_OPTIONS} onChange={(vector) => change({ vector })} />
        <SinceFilter value={values.since} onChange={(since) => change({ since })} />
      </Filters>
      <List
        name="attacks" list={list} columns={columns} idOf={idOf} timeOf={timeOf} selected={selected} onSelect={select} refusal={refusal} onClear={isFiltered ? clear : null}
        empty={{ title: "No attack is listed", detail: "Only reports about an address of a customer are listed here, and only while correlation is on.", action: <Button variant="outline" size="sm" nativeButton={false} role="link" render={<Link href="/events" />}>Show all reports</Button> }}
        failure={(error) => apiErrorMessage(error, "Detectors can still send reports.")}
      />
    </WithDetails>
  )
}
