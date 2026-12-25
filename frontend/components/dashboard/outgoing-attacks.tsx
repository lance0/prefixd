"use client"

import { useRef, useState } from "react"
import { Download, MessageSquareText } from "lucide-react"
import { detailsOrTitle, elementOf, Heading, PanelFrame, Several, Statement, UnloadedPanel, WithDetails, type PanelProps } from "@/components/dashboard/details"
import { AddressLinks } from "@/components/dashboard/event-detail-panel"
import { IncidentReportDialog } from "@/components/dashboard/incident-report-dialog"
import { Filters, ItemRow, Name, Refusal, SelectFilter, type Option } from "@/components/dashboard/list"
import { PageHeader } from "@/components/dashboard/page-header"
import { Address, StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useConfigInventory, useOutgoingReport } from "@/hooks/use-api"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { apiErrorCode, apiErrorMessage, apiErrorStatus, type AttackSender, type OutgoingReportResponse } from "@/lib/api"
import { downloadCsv } from "@/lib/csv"
import { parseNetwork } from "@/lib/destination"
import { formatBps, formatPps, formatTimestampTick } from "@/lib/format"
import { customerText, SENT_CSV, sentCsvRows, type Period } from "@/lib/outgoing"
import { ownerOf, ownershipOf } from "@/lib/ownership"
import { vectorName } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

const FILTERS = ["since"] as const
const DEFAULTS = { since: "30d" }
const SINCE_OPTIONS: Option[] = [{ value: "7d", label: "Last 7 days" }, { value: "30d", label: "Last 30 days" }, { value: "90d", label: "Last 90 days" }]
const CHOICES = { since: SINCE_OPTIONS }
const COLUMNS = "@2xl:grid-cols-[minmax(0,1.4fr)_minmax(0,1.4fr)_minmax(0,.9fr)_minmax(0,.7fr)_6.5rem]"
const PAGE = 100
const GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/how-to/outgoing-attacks.md"

const number = (value: number) => value.toLocaleString("en-US")
const several = (count: number, one: string) => `${number(count)} ${count === 1 ? one : `${one}s`}`

/** An address that moved has an entry for each customer. */
const idOf = ({ address, customer_id: customer }: AttackSender) => (customer === null ? address : `${address} ${customer}`)
const customerOf = ({ customer_name: name, customer_id: id }: AttackSender) => name ?? id ?? "No customer recorded"
const attacksOf = ({ attack_count: count, day_count: days }: AttackSender) => `${several(count, "attack")}${count === 1 ? "" : ` on ${several(days, "day")}`}`
const fileOf = ({ address }: AttackSender) => `outgoing-${address.replaceAll(/[/:]/g, "-")}`
const isNetwork = ({ address }: AttackSender) => address.includes("/")

function failure(error: Error, canBeShorter: boolean): string {
  if (apiErrorStatus(error) === 404) return "This controller is older than the dashboard and does not have this list. Upgrade the controller to see it."

  if (apiErrorCode(error) === "storage_unavailable") return `The controller is busy, or this period takes too long to read. Try again${canBeShorter ? ", or choose a shorter period" : ""}.`

  return apiErrorMessage(error)
}

/** Which own addresses sent attacks, and what to tell their customers. */
export function OutgoingAttacks() {
  const { values: { since }, refusal, change, clear, selected, select } = useUrlFilters(FILTERS, DEFAULTS, CHOICES)
  const { data, error, isOld, mutate } = useOutgoingReport(refusal === null ? Number.parseInt(since, 10) : null)
  const retry = () => { void mutate() }
  const sender = data?.senders.find((entry) => idOf(entry) === selected)
  /** Of one entry, as it was when it was asked for. It stays when the list is read again, also without that entry. */
  const [text, setText] = useState<{ of: string; words: string; file: string } | null>(null)
  const opener = useRef<HTMLButtonElement>(null)
  const place = `${since} ${selected}`

  if (text !== null && text.of !== place) setText(null)
  const shorter = since === "7d" ? "The API can read a shorter period." : "Choose a shorter period."

  return (
    <WithDetails
      id={selected}
      onSelect={select}
      panel={selected === null || refusal !== null ? null : (props) => (
        <>
          {data && sender ? (
            <SenderPanel
              key={selected} {...props} sender={sender} report={data} shorter={shorter}
              onText={(button) => { opener.current = button; setText({ of: place, words: customerText(sender, data), file: `${fileOf(sender)}.txt` }) }}
            />
          ) : <UnloadedPanel {...props} name="entry" id={selected} isMissing={data !== undefined} missing={data?.complete === false ? "The list is partial, so it can be missing here." : "No attack of it is stored for this period."} error={data ? undefined : error} onRetry={retry} />}
          <IncidentReportDialog
            markdown={text?.words ?? null} filename={text?.file ?? ".txt"} open={text !== null} onOpenChange={(open) => { if (!open) setText(null) }}
            title="Text for the customer" description="prefixd sends nothing. Copy the text, change what you like and send it yourself."
            finalFocus={() => (opener.current?.isConnected && !opener.current.disabled ? opener.current : detailsOrTitle())}
          />
        </>
      )}
    >
      <PageHeader title="Outgoing attacks" note="Addresses in your network that sent attacks. They got no rule." />
      <Filters onClear={null}>
        <SelectFilter label="Time" value={since} options={SINCE_OPTIONS} onChange={(value) => change({ since: value })} />
      </Filters>
      <Card role="region" aria-label="Addresses" className="gap-0 py-0">
        {refusal !== null ? <Refusal onClear={clear}>{refusal}</Refusal>
          : data ? (
            <>
              {isOld ? <div className="border-b px-4"><StaleState title="The list could not be read again." readAt={data.end} onRetry={retry} /></div> : null}
              {data.complete ? null : (
                <div role="status" className="border-b px-4 py-3">
                  <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead="This period has too many attacks, so the list is partial." rest={`Addresses can be missing, and the numbers can be too low. ${shorter}`} />
                </div>
              )}
              {data.senders.length === 0 ? (
                <EmptyState
                  title="No address in your network sent an attack in this period"
                  description="Only detectors that report the direction can show one."
                  action={<a href={GUIDE} target="_blank" rel="noopener noreferrer" className="rounded-sm py-0.5 underline underline-offset-4">What this list shows<span className="sr-only"> (opens in a new tab)</span></a>}
                />
              ) : <Senders key={since} senders={data.senders} selected={selected} onSelect={select} />}
              <p className="border-t px-4 py-3 text-pretty text-muted-foreground">{periodWords(data)} Counted from the reports that are still stored.</p>
            </>
          ) : error ? <ErrorState title="The outgoing attacks could not be loaded" detail={failure(error, since !== "7d")} onRetry={retry} />
            : <LoadingRows label="Loading the outgoing attacks" rows={5} />}
      </Card>
    </WithDetails>
  )
}

/** "25 Nov to 25 Dec 2026 (UTC).", with both years when they differ. */
function periodWords({ start, end }: Period): string {
  const day = (time: string) => formatTimestampTick(time, "UTC", true).slice(0, 6)
  const [from, to] = [start, end].map((time) => new Date(time).getUTCFullYear())

  return `${day(start)}${from === to ? "" : ` ${from}`} to ${day(end)} ${to} (UTC).`
}

function Senders({ senders, selected, onSelect }: { senders: AttackSender[]; selected: string | null; onSelect: (id: string) => void }) {
  const { timeZone, formatTick, formatTime } = useTimeFormat()
  const [limit, setLimit] = useState(PAGE)

  return (
    <div className="@container">
      <div aria-hidden="true" className={cn("hidden gap-x-4 px-4 pt-2.5 pb-1 text-xs text-muted-foreground @2xl:grid", COLUMNS)}>
        <span>Address</span><span>Customer</span><span>Attacks</span><span className="text-right">Highest rate</span><span className="text-right">Last ({timeZone === "UTC" ? "UTC" : "local"})</span>
      </div>
      <ul aria-label="Addresses that sent attacks">
        {senders.slice(0, limit).map((sender) => {
          const { attack_count: count, day_count: days, max_bps: bps, last_at: last } = sender
          const customer = <span className="sr-only">Customer: </span>
          const muted = sender.customer_id === null && "text-muted-foreground"

          return (
            <ItemRow
              key={idOf(sender)} id={idOf(sender)} columns={COLUMNS} isSelected={idOf(sender) === selected} onSelect={onSelect}
              name={<><Address className="wrap-anywhere">{sender.address}</Address><span className="sr-only">, {customerOf(sender)}, {attacksOf(sender)}</span></>}
              below={<span className="min-w-0 @2xl:hidden">{customer}<Name>{customerOf(sender)}</Name></span>}
            >
              <span className={cn("min-w-0 @max-2xl:hidden", muted)}>{customer}<Name>{customerOf(sender)}</Name></span>
              <span className="grid gap-y-0.5 text-right tabular-nums @max-3xs:text-left @2xl:contents">
                <span className="@2xl:text-left"><span className="sr-only">Attacks: </span>{number(count)}<span className="@2xl:hidden">{count === 1 ? " attack" : " attacks"}</span>{count === 1 ? null : ` on ${several(days, "day")}`}</span>
                <span className="@max-2xl:hidden"><span className="sr-only">Highest rate: </span>{formatBps(bps)}</span>
                <time dateTime={last} title={formatTime(last)} className="whitespace-nowrap text-muted-foreground @max-2xl:text-[0.8125rem]"><span className="sr-only">Last: </span>{formatTick(last, true).slice(0, 12)}</time>
              </span>
            </ItemRow>
          )
        })}
      </ul>
      {senders.length > limit ? (
        <div className="flex min-h-13 flex-wrap items-center justify-between gap-x-6 gap-y-2 border-t px-4 py-2 text-muted-foreground">
          <p>The first {number(limit)} of {number(senders.length)}.</p>
          <Button variant="outline" size="sm" onClick={() => {
            setLimit(limit + PAGE)
            requestAnimationFrame(() => elementOf(idOf(senders[limit]))?.focus({ preventScroll: true }))
          }}>Show more</Button>
        </div>
      ) : null}
    </div>
  )
}

/** Whose the address is today, when that is not the customer of the reports. */
function Moved({ sender }: { sender: AttackSender }) {
  const { data, error } = useConfigInventory()
  const network = parseNetwork(sender.address)

  if (error) return <p className="text-pretty text-muted-foreground">Whose address this is today could not be read.</p>

  if (!data || !network) return null
  const owner = ownerOf(ownershipOf(data.customers), network)
  const today = owner.kind === "one" ? owner.customer : null

  // A network can have several owners, and then none of them is the one.
  if (owner.kind === "parts" || (today?.customer_id ?? null) === sender.customer_id) return null

  return <p className="text-pretty wrap-anywhere">{sender.customer_id === null ? "No customer was recorded." : `Recorded for ${customerOf(sender)}.`} Today this {isNetwork(sender) ? "network" : "address"} belongs to {today?.name ?? "no customer"}.</p>
}

function SenderPanel({ sender, report, shorter, onText, ...props }: PanelProps & { sender: AttackSender; report: OutgoingReportResponse; shorter: string; onText: (button: HTMLButtonElement) => void }) {
  const { formatTime } = useTimeFormat()
  const { address, attacks } = sender

  return (
    <PanelFrame
      {...props}
      title={address}
      note={`${customerOf(sender)} · ${attacksOf(sender)}`}
      actions={(
        <>
          {isNetwork(sender) ? null : <Button variant="outline" size="sm" disabled={!report.complete} onClick={({ currentTarget }) => onText(currentTarget)} className="max-md:h-auto max-md:min-h-9 max-md:max-w-full max-md:py-1 max-md:text-left max-md:whitespace-normal"><MessageSquareText aria-hidden="true" />Text for the customer</Button>}
          <Button variant="outline" size="sm" disabled={!report.complete} onClick={() => downloadCsv(`${fileOf(sender)}.csv`, SENT_CSV, sentCsvRows(sender, report))}><Download aria-hidden="true" />CSV</Button>
        </>
      )}
    >
      {report.complete ? null : <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead="The list is partial, so there is nothing to pass on." rest={`This period has too many attacks. ${shorter}`} />}
      <div className="space-y-2">
        <p className="text-pretty text-muted-foreground">{isNetwork(sender) ? "This names a whole network, not one address, so there is no text for a customer." : "This names an address, not a person or a device. If the address is shared or changes, check who used it at that time."}</p>
        <Moved sender={sender} />
      </div>
      <section aria-label="Attacks">
        <Heading aside="Times in UTC">Attacks</Heading>
        <Several all={attacks} first={10} what="attacks">
          {({ first_at: first, last_at: last, kinds, max_bps: bps, max_pps: pps, reports, sources, pops }) => (
            <li key={first} className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 border-t py-2 tabular-nums first:border-t-0 @max-3xs:grid-cols-1">
              <time dateTime={first} title={formatTime(first)}>{formatTimestampTick(first, "UTC", true)}</time>
              <span className="text-right @max-3xs:text-left">{formatBps(bps)}</span>
              <span className="text-pretty wrap-anywhere text-muted-foreground">{kinds.map(vectorName).join(", ")} · <bdi>{[...sources, ...pops].join(", ")}</bdi></span>
              <span className="text-right text-muted-foreground @max-3xs:text-left">{formatPps(pps)}</span>
              {reports > 1 ? <span className="col-span-full text-muted-foreground">{several(reports, "report")}, the last at <time dateTime={last} title={formatTime(last)}>{formatTimestampTick(last, "UTC", true)}</time></span> : null}
            </li>
          )}
        </Several>
      </section>
      <AddressLinks address={address} />
    </PanelFrame>
  )
}
