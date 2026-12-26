"use client"

import { useEffect, useMemo } from "react"
import { useRouter, useSearchParams } from "next/navigation"
import { ChevronDown } from "lucide-react"
import { useBulkWithdraw } from "@/components/dashboard/bulk-withdraw"
import { UnloadedPanel, WithDetails } from "@/components/dashboard/details"
import { DiversionsUnknownNotice, DivertedIndicator } from "@/components/dashboard/diverted-indicator"
import { ExportButton, Filters, List, Name, SelectFilter, TextFilter, type Column, type Option } from "@/components/dashboard/list"
import { useNowView } from "@/components/dashboard/now-provider"
import { PageHeader } from "@/components/dashboard/page-header"
import { Match } from "@/components/dashboard/provider-status"
import { RulePanel, useRuleKeys } from "@/components/dashboard/rule-details"
import { describeMatch } from "@/components/dashboard/flowspec-preview"
import { Address, RuleAction, RuleEnd, StatusDot, StatusWord } from "@/components/dashboard/rule-parts"
import { WithdrawProvider } from "@/components/dashboard/withdraw-provider"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { useConfigInventory, useConfigSettings, useMitigation, usePops } from "@/hooks/use-api"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import { useList, type ListSource } from "@/hooks/use-list"
import { steadyState } from "@/hooks/use-now"
import { useNames, useSteady } from "@/hooks/use-overview"
import { usePermissions } from "@/hooks/use-permissions"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { openAddRule } from "@/lib/add-rule"
import { apiErrorMessage, formatRoutingScope, getAllMitigations, getMitigations, isNotFound, readBlackholeSettings, type Mitigation } from "@/lib/api"
import { ruleRow, type RuleRow } from "@/lib/rule-row"
import { forRecord } from "@/lib/rule-state"

const FILTERS = ["q", "status", "customer", "pop"] as const
const DEFAULTS = { status: "active" }

/** What each choice asks the controller for. The first one is what the Overview calls active: a rule stays there until its removal is confirmed. */
const STATUS = new Map([
  ["active", { label: "Active", statuses: ["active", "escalated", "withdrawing"] }],
  ["withdrawing", { label: "Being removed", statuses: ["withdrawing"] }],
  ["ended", { label: "Ended", statuses: ["expired", "withdrawn"] }],
  ["expired", { label: "Expired", statuses: ["expired"] }],
  ["withdrawn", { label: "Withdrawn", statuses: ["withdrawn"] }],
])

const STATUS_OPTIONS: Option[] = [{ value: "all", label: "Any status" }, ...Array.from(STATUS, ([value, { label }]) => ({ value, label }))]

/** The order is no filter: "Clear filters" leaves it, and the list says how it is sorted. */
const ORDER = ["sort"] as const

const ORDER_OPTIONS: Option[] = [{ value: "", label: "Newest first" }, { value: "end", label: "Ending first" }]

/** Rules that ended have no time left. By their end the oldest would come first, so they stay the newest first. */
const HAS_TIME_LEFT: ReadonlySet<string> = new Set(["active", "withdrawing"])

type Values = Record<(typeof FILTERS)[number], string>

const queryOf = ({ q, status, customer, pop }: Values) => ({
  q: q || undefined, status: status === "all" ? undefined : STATUS.get(status)?.statuses ?? [status], customer_id: customer || undefined, pop: pop || undefined,
})

const idOf = ({ id }: RuleRow) => id
const timeOf = ({ mitigation }: RuleRow) => mitigation.created_at
const endOf = ({ mitigation }: RuleRow) => mitigation.expires_at

const sourceOf = (values: Values, isByEnd: boolean): ListSource<Mitigation> => ({
  name: "mitigations", idOf: (rule) => rule.mitigation_id,
  read: async (limit) => {
    const { mitigations, has_more } = await getMitigations({ ...queryOf(values), sort: isByEnd ? "expires_at" : undefined, limit })

    return { rows: mitigations, has_more }
  },
})

const CSV = ["mitigation_id", "status", "victim_ip", "dst_prefix", "src_prefix", "vector", "action_type", "customer_id", "created_at", "expires_at", "routing_scope", "dscp", "dst_ports", "src_ports"]

const csvRow = (rule: Mitigation) => [
  rule.mitigation_id, rule.status, rule.victim_ip, rule.dst_prefix, rule.src_prefix ?? "", rule.vector, rule.action_type,
  rule.customer_id ?? "", rule.created_at, rule.expires_at, formatRoutingScope(rule.vpn_scope), rule.dscp?.toString() ?? "",
  rule.dst_ports.join(" "), rule.src_ports?.join(" ") ?? "",
]

function State({ row }: { row: RuleRow }) {
  return <span className="flex items-center gap-2 whitespace-nowrap"><StatusDot tone={row.tone} /><StatusWord row={row} /></span>
}

/** For an ended rule, how it ended: the time of the row is when it was added. */
function End({ row }: { row: RuleRow }) {
  if (row.state.group !== "ended") return <RuleEnd row={row} ring />

  return <span className="text-muted-foreground">{row.mitigation.status === "withdrawn" ? "Withdrawn" : "Expired"}</span>
}

const COLUMNS: Column<RuleRow>[] = [
  { label: "Status", className: "w-36", cell: (row) => <State row={row} /> },
  {
    label: "Address", isMain: true, cell: (row) => <Address>{row.address}</Address>, says: (row) => row.attack,
    after: ({ mitigation, service }) => (
      <>
        <span className="truncate text-muted-foreground @max-4xl:hidden">{mitigation.vpn_scope?.name ?? service}</span>
        <DivertedIndicator host={mitigation.victim_ip} scope={mitigation.vpn_scope?.identity ?? null} pop={mitigation.pop} />
      </>
    ),
    below: (row) => <span className="flex flex-wrap items-center gap-x-2 gap-y-1"><State row={row} /><RuleAction rule={row.mitigation} />{row.state.group === "ended" ? null : <RuleEnd row={row} />}{row.mitigation.upstreams ? <span className="basis-full text-muted-foreground"><Match row={row} /></span> : null}</span>,
  },
  { label: "Rule", className: "w-72 @max-4xl:w-40", cell: (row) => <span className="flex items-center gap-2.5 whitespace-nowrap"><RuleAction rule={row.mitigation} /><span title={row.mitigation.upstreams ? undefined : describeMatch(row.mitigation)} className="truncate text-muted-foreground @max-4xl:hidden"><Match row={row} /></span></span> },
  { label: "Attack", className: "w-40 max-w-40 @max-3xl:hidden", cell: (row) => <Name>{row.attack}</Name> },
  { label: "Time left", className: "w-36", cell: (row) => <End row={row} /> },
]

const BLACKHOLE_SETUP_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/reference/configuration.md#blackhole"

/** The forms that start empty. "Add rule" at the top of every page starts from a playbook. */
function AddByHand({ canBlackhole, blackholeOff }: { canBlackhole: boolean; blackholeOff: boolean }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="outline" size="sm" />}>Add by hand<ChevronDown aria-hidden="true" /></DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72">
        <DropdownMenuItem className="items-start py-1.5" onClick={() => openAddRule("rule")}>
          <span>Custom rule<span className="block text-xs text-muted-foreground">You choose what it matches and what it does</span></span>
        </DropdownMenuItem>
        {canBlackhole ? (
          <DropdownMenuItem className="items-start py-1.5" onClick={() => openAddRule("blackhole")}>
            <span>Blackhole an address<span className="block text-xs text-muted-foreground">Drops everything that is sent to it</span></span>
          </DropdownMenuItem>
        ) : blackholeOff ? (
          <DropdownMenuItem disabled className="items-start py-1.5" aria-description="Blackhole creation is off in prefixd.yaml.">
            <span>Blackhole an address<span className="block text-xs text-muted-foreground">Off in prefixd.yaml. <a href={BLACKHOLE_SETUP_GUIDE} target="_blank" rel="noopener noreferrer" className="pointer-events-auto underline underline-offset-2 hover:text-foreground" onClick={(event) => event.stopPropagation()}>How to turn it on<span className="sr-only"> (opens in a new tab)</span></a></span></span>
          </DropdownMenuItem>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function Rules() {
  const { values, refusal, isFiltered, change, clear, cleared, selected, select } = useUrlFilters(FILTERS, DEFAULTS)
  const { values: { sort }, change: changeOrder } = useUrlFilters(ORDER)
  const hasTimeLeft = HAS_TIME_LEFT.has(values.status)
  const isByEnd = hasTimeLeft && sort === "end"
  const router = useRouter()
  const { canWithdraw, isAdmin, role } = usePermissions()
  const { data: config } = useConfigSettings()
  const blackhole = isAdmin ? readBlackholeSettings(config?.settings) : null
  const canBlackhole = isAdmin && blackhole?.enabled !== false
  const blackholeOff = isAdmin && blackhole?.enabled === false
  const { context } = useNowView()
  const names = useNames()
  const { attackOf } = useAttackRates(HOUR)
  const { data: inventory, error: inventoryError } = useConfigInventory()
  const { data: popRows, error: popsError } = usePops()
  const query = { ...values, isByEnd }
  const list = useList(sourceOf(values, isByEnd), refusal === null ? query : null)
  const bulk = useBulkWithdraw(list.isOld ? undefined : list.rows, JSON.stringify(query))
  const rowOf = (rule: Mitigation, isOld: boolean) => ruleRow(rule, steadyState(rule, forRecord(context, isOld)), names)
  const rows = useSteady((list.rows ?? NOTHING).map((rule) => rowOf(rule, list.isStale)))

  const listed = rows.find(({ id }) => id === selected)
  const linked = useMitigation((list.rows || list.error || refusal !== null) && !listed ? selected : null)
  const open = listed ?? (linked.data && rowOf(linked.data, linked.isOld))
  const onRuleKey = useRuleKeys(open)
  const isMissing = linked.error !== undefined && isNotFound(linked.error)

  const customers = useMemo(() => (inventory?.customers ?? []).flatMap(({ customer_id, name }) => (customer_id ? [{ value: customer_id, label: name || customer_id }] : [])).toSorted((a, b) => a.label.localeCompare(b.label)), [inventory])
  // "all" is what the controller calls every location, and no location has it as its name.
  const pops = [...new Set(popRows?.map(({ pop }) => pop).filter((pop) => pop !== "" && pop !== "all"))].toSorted()

  const picking = useMemo(() => {
    const { picked, canPick, onPick, label, allLabel } = bulk.picking

    return { picked, onPick, allLabel, canPick: ({ mitigation }: RuleRow) => canPick(mitigation), label: ({ mitigation }: RuleRow) => label(mitigation) }
  }, [bulk.picking])

  return (
    <WithDetails
      data-shows-rules
      id={selected}
      onSelect={select}
      onOpenPage={() => router.push(`/mitigations/${selected}`)}
      onOtherKey={onRuleKey}
      panel={selected === null ? null : (props) => (open
        ? <RulePanel key={open.id} row={open} attack={attackOf(open.mitigation)} {...props} />
        : <UnloadedPanel name="rule" id={selected} isMissing={isMissing} missing="It can have been removed from the records." error={isMissing ? undefined : linked.error ?? (list.rows ? undefined : list.error)} onRetry={() => { void linked.mutate(); list.retry() }} {...props} />)}
    >
      <PageHeader
        title="Rules"
        note={<>What prefixd limits, drops or marks, the {isByEnd ? "next to end" : "newest"} first. Routers do not report whether they apply a rule.{role === "viewer" ? " Only an operator or admin can add or change rules." : null}</>}
        actions={<>{canWithdraw ? <AddByHand canBlackhole={canBlackhole} blackholeOff={blackholeOff} /> : null}<ExportButton name="mitigations" headers={CSV} read={async () => (await getAllMitigations(queryOf(values))).map(csvRow)} isEmpty={!list.rows?.length || list.isOld || list.error !== undefined} /></>}
      />
      <Filters onClear={isFiltered ? clear : null}>
        <TextFilter key={cleared} label="Search rules" placeholder="Address, customer or ID" value={values.q} onChange={(q, isStep) => change({ q }, isStep)} />
        <SelectFilter label="Status" value={values.status} options={STATUS_OPTIONS} onChange={(status) => change({ status })} />
        <SelectFilter label="Customer" value={values.customer} options={[{ value: "", label: "All customers" }, ...customers]} rest={inventoryError ? "The customers could not be read" : undefined} onChange={(customer) => change({ customer })} />
        {pops.length > 1 || values.pop || popsError ? <SelectFilter label="Location" value={values.pop} options={[{ value: "", label: "All locations" }, ...pops.map((value) => ({ value, label: value }))]} rest={popsError ? "The locations could not be read" : undefined} onChange={(pop) => change({ pop })} /> : null}
        {hasTimeLeft ? <SelectFilter label="Order" value={isByEnd ? "end" : ""} options={ORDER_OPTIONS} onChange={(order) => changeOrder({ sort: order })} /> : null}
      </Filters>
      {canWithdraw ? bulk.above : null}
      {rows.length > 0 ? <DiversionsUnknownNotice className="text-warning" /> : null}
      <List
        name={values.status === "active" ? "active rules" : "rules"} list={{ ...list, rows: list.rows && rows }} columns={COLUMNS} idOf={idOf} timeOf={isByEnd ? endOf : timeOf} isByEnd={isByEnd} selected={selected} onSelect={select} refusal={refusal} onClear={isFiltered ? clear : null}
        picking={canWithdraw ? picking : undefined}
        empty={{ title: "No active rules", detail: "Playbooks add a rule when a detector reports an attack.", action: <Button variant="outline" size="sm" onClick={() => change({ status: "all" })}>Show all rules</Button> }}
        failure={(error) => apiErrorMessage(error, "Rules can still be active.")}
        elsewhere="A filter can find them, and the export has them all."
      />
    </WithDetails>
  )
}

const NOTHING: Mitigation[] = []

/** Every rule that was stored, with what an operator can do to it. */
export function RulesView() {
  const ip = useSearchParams().get("ip")

  // The search in links from before, which was for every status.
  useEffect(() => {
    if (ip === null) return
    const next = new URLSearchParams(window.location.search)
    next.delete("ip")
    next.set("q", ip)

    if (!next.has("status")) next.set("status", "all")
    window.history.replaceState(null, "", `/mitigations?${next}`)
  }, [ip])

  if (ip !== null) return <PageHeader title="Rules" />

  return <WithdrawProvider><Rules /></WithdrawProvider>
}
