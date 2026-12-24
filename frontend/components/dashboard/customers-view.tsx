"use client"

import { useMemo, useState, type ReactNode } from "react"
import Link from "next/link"
import { CustomerPanel, NoCustomerPanel } from "@/components/dashboard/customer-panel"
import { Answer, AnswerLinks, elementOf, OldAnswer, Statement, WithDetails } from "@/components/dashboard/details"
import { addressHref } from "@/components/dashboard/event-detail-panel"
import { Filters, ItemRow, Name, Refusal, SelectFilter, TextFilter, type Option } from "@/components/dashboard/list"
import { PageHeader } from "@/components/dashboard/page-header"
import { Ago, StatusDot, StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { useCustomers, type CustomerFacts } from "@/components/dashboard/use-customers"
import { useReload } from "@/components/dashboard/use-reload"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useConfigInventory, useSafelist } from "@/hooks/use-api"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { apiErrorMessage, type ConfigCustomer, type ConfigInventoryResponse } from "@/lib/api"
import { parseNetwork, widthOf, type Network } from "@/lib/destination"
import { ownerOf, type Owner } from "@/lib/ownership"
import { protectionOf } from "@/lib/safelist"
import { cn } from "@/lib/utils"

const TITLE = { title: "Customers", note: "Which addresses belong to whom. An address that is not listed here gets no rule from a report." }
const FILTERS = ["q", "show"] as const
const SHOW_OPTIONS: Option[] = [{ value: "", label: "All customers" }, { value: "active", label: "With active rules" }, { value: "gaps", label: "Without prefixes" }]
const CHOICES = { show: SHOW_OPTIONS }
const COLUMNS = "@2xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1.2fr)_minmax(0,.7fr)_minmax(0,.9fr)]"
const PAGE = 100
const NO_RULES = new Map<string, never>()
const LINK = "rounded-sm py-0.5 underline underline-offset-4"
const EDIT_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/tutorials/quickstart.md#configuration-and-persistence"
const INVENTORY_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/reference/configuration.md#inventoryyaml"

const number = (value: number) => value.toLocaleString("en-US")
const several = (count: number, one: string) => `${number(count)} ${count === 1 ? one : `${one}s`}`

/** The page of the customers: whose an address is, the list, and the details of one of them. */
export function CustomersView() {
  const { data, error, mutate } = useConfigInventory()
  const reload = useReload()
  const retry = () => { void mutate() }

  const header = (
    <div className="space-y-2">
      <PageHeader {...TITLE} actions={reload.button} />
      {reload.result}
    </div>
  )

  return (
    <>
      {reload.dialog}
      {data ? <Loaded data={data} header={header} canReload={reload.button !== null} onRetry={error ? retry : null} /> : (
        <div className="grid gap-4">
          {header}
          <Card className="gap-0 py-0">
            {error ? <ErrorState title="The customers could not be loaded" detail={apiErrorMessage(error, "The controller still uses the ones it has.")} onRetry={retry} /> : <LoadingRows label="Loading the customers" rows={5} />}
          </Card>
        </div>
      )}
    </>
  )
}

/** What a list of customers can be searched for, in one text for each. */
function textsOf(customers: ConfigCustomer[]): string[] {
  return customers.map(({ customer_id: id, name, prefixes, services }) => [
    id, name, ...prefixes,
    ...services.flatMap((service) => [service.service_id, service.name, ...service.assets.flatMap(({ ip, role }) => [ip, role ?? ""])]),
  ].join("\n").toLowerCase())
}

interface LoadedProps {
  data: ConfigInventoryResponse
  header: ReactNode
  canReload: boolean
  /** The last read failed. */
  onRetry: (() => void) | null
}

function Loaded({ data, header, canReload, onRetry }: LoadedProps) {
  const { customers } = data
  const { formatMoment } = useTimeFormat()
  const facts = useCustomers(customers)
  const { values: { q, show }, refusal, change, clear, cleared, isFiltered, selected, select } = useUrlFilters(FILTERS, undefined, CHOICES)
  const [shown, setShown] = useState({ for: `${q} ${show}`, rows: PAGE })
  const byName = useMemo(() => customers.toSorted((a, b) => a.name.localeCompare(b.name)), [customers])
  const texts = useMemo(() => textsOf(byName), [byName])
  const asked = useMemo(() => parseNetwork(q), [q])
  const owner = useMemo(() => (asked ? ownerOf(facts.ownership, asked) : null), [asked, facts.ownership])
  const customer = customers.find(({ customer_id: id }) => id === selected)
  const filter = `${q} ${show}`
  const limit = shown.for === filter ? shown.rows : PAGE
  const { rules } = facts
  // The rules are worked out once a second, and only one filter asks for them.
  const wanted = show === "active" ? rules ?? NO_RULES : null

  const rows = useMemo(() => {
    const word = q.toLowerCase()
    const named = owner?.kind === "one" ? new Set([owner.customer, ...owner.others].map((one) => one.customer_id)) : owner?.kind === "parts" ? new Set(owner.customers.map((one) => one.customer_id)) : null

    return byName.filter((entry, index) => (named ? named.has(entry.customer_id) : texts[index].includes(word))
      && (wanted === null || wanted.has(entry.customer_id)) && (show !== "gaps" || entry.prefixes.length === 0))
  }, [byName, texts, q, owner, show, wanted])

  const gaps = customers.filter(({ prefixes }) => prefixes.length === 0).length
  const active = customers.filter(({ customer_id: id }) => rules?.has(id)).length

  return (
    <WithDetails
      id={selected}
      onSelect={select}
      panel={selected === null ? null : (props) => (customer ? <CustomerPanel key={customer.customer_id} {...props} customer={customer} facts={facts} /> : <NoCustomerPanel {...props} id={selected} />)}
    >
      {header}
      {onRetry ? <StaleState title="The customers could not be read again." readAt={null} onRetry={onRetry} /> : null}
      <Filters onClear={isFiltered ? clear : null}>
        <TextFilter key={cleared} isWide label="Search customers" placeholder="Whose is 203.0.113.10?" value={q} onChange={(value, isStep) => change({ q: value }, isStep)} />
        <SelectFilter label="Show" value={show} options={SHOW_OPTIONS} onChange={(value) => change({ show: value })} />
      </Filters>
      <Answer>{owner && asked ? <OwnerAnswer isOld={onRetry !== null} text={q} asked={asked} owner={owner} onSelect={select} /> : null}</Answer>
      {refusal === null ? null : <Card className="py-0"><Refusal onClear={clear}>{refusal}</Refusal></Card>}
      {refusal !== null || owner?.kind === "none" ? null : (
        <Card className="gap-0 py-0">
          <div className="flex min-h-12 flex-wrap items-center gap-x-1.5 border-b px-4 py-2">
            <p>
              {isFiltered ? `${number(rows.length)} of ${several(customers.length, "customer")}` : several(customers.length, "customer")}
              {rules && active > 0 && !isFiltered ? <span className="text-muted-foreground">, <button type="button" onClick={() => change({ show: "active" })} className={LINK}>{number(active)} with active rules</button></span> : null}
              {gaps > 0 && !isFiltered ? <span className="text-warning">, <button type="button" onClick={() => change({ show: "gaps" })} className={LINK}>{number(gaps)} without prefixes</button></span> : null}
            </p>
          </div>
          {facts.retry ? (
            <div role="status" className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-b px-4 py-3">
              <p className="text-pretty"><strong className="font-medium text-warning">The reports could not be read.</strong> So the last ones are not known.</p>
              <Button variant="outline" size="sm" onClick={facts.retry}>Retry</Button>
            </div>
          ) : null}
          {facts.unowned > 0 && !isFiltered ? (
            <p className="flex items-start gap-2.5 border-b px-4 py-3 text-pretty">
              <StatusIcon tone="warn" className="mt-0.5" />
              <span>{facts.isCut ? "At least " : ""}{several(facts.unowned, "report")} in the last 24 hours {facts.unowned === 1 ? "was" : "were"} about addresses that no customer has. <Link href="/events?outcome=not_owned&since=24h" className={LINK}>See {facts.unowned === 1 ? "it" : "them"}</Link></span>
            </p>
          ) : null}
          {customers.length === 0 ? <EmptyState title="No customers" description="No address has a customer, so no report makes a rule." action={<a href={INVENTORY_GUIDE} target="_blank" rel="noopener noreferrer" className={LINK}>Inventory guide<span className="sr-only"> (opens in a new tab)</span></a>} />
            : rows.length === 0 ? <EmptyState {...show === "active" && !rules ? { title: "Not known which customers have active rules", description: "The rules could not be read." } : { title: "No customer matches", description: "The search looks at names, IDs, prefixes, services and their addresses." }} />
              : <CustomerRows rows={rows.slice(0, limit)} facts={facts} selected={selected} onSelect={select} />}
          {rows.length > limit ? (
            <div className="flex min-h-13 flex-wrap items-center justify-between gap-x-6 gap-y-2 border-t px-4 py-2 text-muted-foreground">
              <p>The first {number(limit)} of {number(rows.length)}, by name.</p>
              <Button variant="outline" size="sm" onClick={() => {
                setShown({ for: filter, rows: limit + PAGE })
                requestAnimationFrame(() => elementOf(rows[limit].customer_id)?.focus({ preventScroll: true }))
              }}>Show more</Button>
            </div>
          ) : null}
          <p className="border-t px-4 py-3 text-pretty text-muted-foreground">
            The list is the file <span className="font-mono text-[0.8125rem]">inventory.yaml</span>, loaded <time dateTime={data.loaded_at}>{formatMoment(data.loaded_at)}</time>. Change it there, then {canReload ? "press Reload" : "an admin reloads it here"}. <a href={EDIT_GUIDE} target="_blank" rel="noopener noreferrer" className={LINK}>How to change it with Docker Compose<span className="sr-only"> (opens in a new tab)</span></a>. Only the log of the controller names keys in it that it does not know.
          </p>
        </Card>
      )}
    </WithDetails>
  )
}

/** Whose the address is, and what that means for a report about it. */
function OwnerAnswer({ isOld, text, asked, owner, onSelect }: { isOld: boolean; text: string; asked: Network; owner: Owner; onSelect: (id: string) => void }) {
  const safelist = useSafelist()
  const isHost = asked.length === widthOf(asked)
  const address = <span className="font-mono text-[0.8125rem] wrap-anywhere">{text}</span>
  const protection = safelist.data && !safelist.isOld ? protectionOf(safelist.data, asked) : null
  const open = ({ customer_id: id, name }: ConfigCustomer) => <button type="button" data-opens={id} onClick={() => onSelect(id)} className={LINK}>{name}</button>

  return (
    <>
      {owner.kind === "one" ? (
        <Statement
          icon={<StatusIcon tone="ok" className="mt-0.5" />}
          lead={<>{address} belongs to {open(owner.customer)}</>}
          rest={(
            <>
              {owner.service ? <>Service {owner.service.name}{owner.asset?.role ? `, listed as ${owner.asset.role}` : ""}.</> : isHost ? "No service lists it." : "Services have single addresses, so a network has none."}
              {owner.prefix ? <> It is in <span className="font-mono text-[0.8125rem] inline-block wrap-anywhere">{owner.prefix}</span>.</> : " No prefix of the customer has it, only the service."}
              {owner.others.length > 0 ? <> {owner.others.map(({ name }) => name).join(", ")} {owner.others.length === 1 ? "has" : "have"} a prefix with it too, but {owner.service ? "the one with the service" : "the first one in the file"} counts.</> : null}
            </>
          )}
        />
      ) : owner.kind === "parts" ? (
        <Statement
          icon={<StatusIcon tone="warn" className="mt-0.5" />}
          lead={<>{address} has no single owner</>}
          rest={`${owner.customers.length === 1 ? `${owner.customers[0].name} has only a part of it` : `${number(owner.customers.length)} customers have addresses in it`}. A report about the whole network is refused and makes no rule.`}
        />
      ) : (
        <Statement
          icon={<StatusIcon tone="warn" className="mt-0.5" />}
          lead={<>Nobody owns {address}</>}
          rest={isHost ? "No customer lists it. A report about it makes no rule; only a person can add one." : "No customer has any of it. A report about it is refused, and a rule for it can't be added either."}
        />
      )}
      {isOld ? <OldAnswer /> : null}
      {protection && protection.kind !== "none" ? (
        <p className="pl-6.5 text-pretty">{protection.kind === "all" ? "It is a protected address" : "A part of it is protected"} (<Link href={`/admin?tab=safelist&q=${encodeURIComponent(text)}`} className={cn("font-mono text-[0.8125rem] inline-block wrap-anywhere", LINK)}>{protection.entries[0].prefix}</Link>{protection.entries.length > 1 ? ` and ${number(protection.entries.length - 1)} more` : ""}), so {protection.kind === "all" ? "it gets no new rule at all" : "there is no new rule for all of it"}.</p>
      ) : protection ? null : <p className="pl-6.5 text-muted-foreground">Whether it is a protected address is not known{safelist.isLoading ? " yet" : ""}.</p>}
      {isHost ? <AnswerLinks><Link href={addressHref(text.split("/")[0]) ?? ""} className={LINK}>History of this address</Link></AnswerLinks> : null}
    </>
  )
}

function prefixWords(prefixes: string[]) {
  if (prefixes.length === 0) return <span className="font-medium text-warning">No prefix</span>

  return <><span className="font-mono text-[0.8125rem]">{prefixes[0]}</span>{prefixes.length > 1 ? <span className="text-muted-foreground"> and {number(prefixes.length - 1)} more</span> : null}</>
}

interface CustomerRowsProps {
  rows: ConfigCustomer[]
  facts: CustomerFacts
  selected: string | null
  onSelect: (id: string) => void
}

function CustomerRows({ rows, facts: { rules, reports, span, isLoading }, selected, onSelect }: CustomerRowsProps) {
  const unknown = isLoading ? "…" : "Not known"

  return (
    <div className="@container">
      <div aria-hidden="true" className={cn("hidden gap-x-4 px-4 pt-2.5 pb-1 text-xs text-muted-foreground @2xl:grid", COLUMNS)}>
        <span>Customer</span><span>Prefixes</span><span>Active rules</span><span>Last report</span>
      </div>
      <ul aria-label="Customers">
        {rows.map(({ customer_id: id, name, prefixes }, index) => {
          const own = rules?.get(id)
          const last = reports?.get(id)?.[0]
          const count = own ? several(own.length, "rule") : rules ? "None" : unknown
          const none = reports ? `None in ${span}` : unknown

          return (
            // Nothing stops the file from having one ID twice.
            <ItemRow key={`${id} ${index}`} id={id} columns={COLUMNS} isSelected={selected === id} onSelect={onSelect} name={<Name>{name}</Name>} below={<Name>{id}</Name>}>
              <span className={cn("flex items-center gap-2 tabular-nums @2xl:order-2", !own && "text-muted-foreground")}>{own ? <StatusDot tone={own[0].tone} /> : null}<span className="sr-only">Active rules: </span>{count === "None" ? <><span className="@2xl:hidden">No rules</span><span className="@max-2xl:hidden">None</span></> : count}</span>
              <span className="truncate @max-2xl:col-span-full @max-2xl:text-[0.8125rem] @2xl:order-1"><span className="sr-only">Prefixes: </span>{prefixWords(prefixes)}</span>
              <span className={cn("truncate @max-2xl:hidden @2xl:order-3", !last && "text-muted-foreground")}><span className="sr-only">Last report: </span>{last ? <Ago at={last.ingested_at} /> : none}</span>
            </ItemRow>
          )
        })}
      </ul>
    </div>
  )
}
