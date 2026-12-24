"use client"

import { useState } from "react"
import Link from "next/link"
import { ChevronRight, CircleDashed, Eye } from "lucide-react"
import { Heading, Statement } from "@/components/dashboard/details"
import { addressHref } from "@/components/dashboard/event-detail-panel"
import { describeMatch } from "@/components/dashboard/flowspec-preview"
import { SelectFilter, SINCE_OPTIONS, sinceTime } from "@/components/dashboard/list"
import { Ago } from "@/components/dashboard/rule-parts"
import { ErrorState, StaleState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { useList, type ListState } from "@/hooks/use-list"
import { useSWR } from "@/hooks/use-swr"
import { apiErrorCode, apiErrorMessage, formatRoutingScope, getObservedRules, getObservedTotals, EVENT_OUTCOMES, type ObservedRule, type ObservedTotals, type ObservedVersion } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { OUTCOMES as REPORT_OUTCOMES } from "@/lib/report"
import { answeredBy, groupRecords, notCheckedWords, observedWords, reasonWords, secondsWords, versionsOf } from "@/lib/playbook-words"

/** The controller answers two of these reads at a time for everybody, so it is asked seldom. */
const INTERVAL = 60_000

const TIMES = SINCE_OPTIONS.filter(({ value }) => value !== "")

const count = (number: number, one: string, more = `${one}s`) => `${number.toLocaleString("en-US")} ${number === 1 ? one : more}`

/** The outcomes of real reports, as the list of reports names them. */
const OUTCOMES = new Map(EVENT_OUTCOMES.map((outcome) => [outcome as string, REPORT_OUTCOMES[outcome].label]))

const idOf = ({ observation_id: id, sequence }: ObservedRule) => `${id} ${sequence}`

/** What a playbook that observes would have done with the reports of the detectors. It did none of it. */
export function PlaybookObserved({ name }: { name: string }) {
  const [since, setSince] = useState("7d")

  const { data, error, mutate } = useSWR(["observed-totals", name, since], async () => {
    const totals = await getObservedTotals({ playbook: name, start: sinceTime(since) })

    return { totals, readAt: new Date(controllerNow()).toISOString() }
  }, { refreshInterval: INTERVAL, revalidateOnFocus: false })

  // Not at the same time as the totals, because the controller has room for two reads.
  const records = useList({
    name: "observed-records", idOf, interval: INTERVAL,
    read: async (limit) => {
      const { observations, has_more } = await getObservedRules({ playbook: name, start: sinceTime(since), limit })

      return { rows: observations, has_more }
    },
  }, data && data.totals.playbooks.length > 0 ? { name, since } : null)

  const retry = () => { void mutate() }

  return (
    <section aria-label="What it would have done">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h3 className="font-medium">What it would have done</h3>
        <SelectFilter label="Time of the records" value={since} options={TIMES} onChange={setSince} />
      </div>
      {error && data ? <StaleState title="The records could not be read again." readAt={data.readAt} onRetry={retry} /> : null}
      {data ? <Totals name={name} totals={data.totals} records={records} />
        : error && apiErrorCode(error) === "route_not_found" ? <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead="This controller keeps no such records" rest="A newer version of prefixd records what an observing playbook would have done." />
          : error ? <ErrorState title="The records could not be loaded" detail={apiErrorMessage(error, "This says nothing about what the playbook would have done.")} onRetry={retry} />
            : <div role="status" aria-label="Loading the records" className="space-y-3"><Skeleton className="h-10" /><Skeleton className="h-32" /></div>}
    </section>
  )
}

function Totals({ name, totals, records }: { name: string; totals: ObservedTotals; records: ListState<ObservedRule> }) {
  const { formatMoment, formatTime } = useTimeFormat()
  const { current, others, isUnclear } = versionsOf(totals, name)
  const { oldest_kept: oldest } = totals

  return (
    <div className="space-y-5">
      {current ? <Version version={current} records={records} /> : (
        <Statement
          icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />}
          lead={isUnclear ? "It is not known which version observes now" : others.length > 0 ? "No records for this version in this time" : "No records in this time"}
          rest={isUnclear ? "Another playbook uses the settings of an earlier version. All versions are below." : "prefixd makes one when a report matches this playbook. Under heavy load some can be missing."}
        />
      )}
      {others.length > 0 || totals.has_more ? (
        <div>
          <Heading>{isUnclear ? "Versions" : "Other versions"}</Heading>
          <p className="mb-2 text-pretty text-muted-foreground">{isUnclear ? "Each was recorded under this name, with other settings." : "Recorded under this name, but with other settings, so they are not counted above."}</p>
          <ul className="space-y-1.5">
            {others.map((version) => (
              <li key={version.playbook_hash} className="flex items-baseline justify-between gap-3">
                <span>Would have answered {answerWords(version)}</span>
                <span className="shrink-0 text-xs text-muted-foreground">until <time dateTime={version.last_observed_at} title={formatTime(version.last_observed_at)}>{formatMoment(version.last_observed_at)}</time></span>
              </li>
            ))}
          </ul>
          {totals.has_more ? <p className="mt-2 text-muted-foreground">There are more versions. A shorter time shows them.</p> : null}
        </div>
      ) : null}
      <div className="text-muted-foreground">
        <p className="text-pretty">
          {oldest && Date.parse(oldest) > Date.parse(totals.start) ? <>The records of this controller go back only to <time dateTime={oldest}>{formatMoment(oldest)}</time>. </> : null}
          Whether the speaker and the routers would take a rule is not checked.
        </p>
        <details className="group mt-1.5">
          <summary className="flex w-fit cursor-pointer list-none items-center gap-1 rounded-sm hover:text-foreground [&::-webkit-details-marker]:hidden"><ChevronRight aria-hidden="true" className="size-3.5 transition-transform group-open:rotate-90 motion-reduce:transition-none" />Everything that is not checked</summary>
          <ul className="mt-1.5 list-disc space-y-1 pl-9">{totals.not_checked.map((code) => <li key={code}>{notCheckedWords(code)}</li>)}</ul>
        </details>
      </div>
    </div>
  )
}

/** "120 of 134 reports", those that it would have answered of those that it matched. */
function answerWords(version: ObservedVersion): string {
  const { count: answered, isExact } = answeredBy(version)

  return `${isExact ? "" : "at most "}${answered.toLocaleString("en-US")} of ${count(version.events, "report")}`
}

function Line({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="grid grid-cols-[1fr_auto] items-baseline gap-x-4 border-t py-2 first:border-t-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="text-right tabular-nums">{value}{note ? <span className="block text-xs text-muted-foreground">{note}</span> : null}</dd>
    </div>
  )
}

function Counts({ items }: { items: [string, number][] }) {
  return <ul className="space-y-1.5">{items.map(([label, times]) => <li key={label} className="flex items-baseline justify-between gap-3"><span>{label}</span><span className="text-muted-foreground tabular-nums">{times.toLocaleString("en-US")}</span></li>)}</ul>
}

function Version({ version, records }: { version: ObservedVersion; records: ListState<ObservedRule> }) {
  const { results, refusals, added_rules: added, added_rule_seconds: seconds, playbook_hash: hash } = version
  const { hasMore, error, readAt, retry } = records
  // Those for the time that was chosen before are no answer to this one.
  const rows = records.isOld ? undefined : records.rows
  const groups = rows ? groupRecords(rows, hash) : null
  const addresses = new Set((rows ?? []).flatMap((row) => (row.playbook_hash === hash ? [row.victim_ip] : []))).size
  const [codes, outcomes] = [refusals, version.real_outcomes].map((counts) => Object.entries(counts).toSorted(([, a], [, b]) => b - a))

  return (
    <>
      <Statement icon={<Eye aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead={`It would have answered ${answerWords(version)}.`} rest={<>It made no rule. The last report was <Ago at={version.last_observed_at} />.</>} />
      <dl>
        <Line label="New rules" value={added.toLocaleString("en-US")} note={added > 0 ? `${secondsWords(seconds)} together` : undefined} />
        <Line label="Addresses" value={rows ? `${hasMore && addresses > 0 ? "At least " : ""}${hasMore && addresses === 0 ? "Not known" : addresses.toLocaleString("en-US")}` : error ? "Not known" : "…"} />
        {results.awaiting_corroboration > 0 ? <Line label="Rules waiting for another detector" value={results.awaiting_corroboration.toLocaleString("en-US")} /> : null}
        {results.refused > 0 ? <Line label="Rules refused" value={results.refused.toLocaleString("en-US")} /> : null}
        {results.not_evaluated > 0 ? <Line label="Rules that could not be judged" value={results.not_evaluated.toLocaleString("en-US")} /> : null}
      </dl>
      {codes.length > 0 ? (
        <div>
          <Heading>{results.refused > 0 ? "Why they were refused" : "Why they could not be judged"}{results.refused > 0 && results.not_evaluated > 0 ? " or not judged" : ""}</Heading>
          <Counts items={codes.map(([code, times]) => [reasonWords(code), times])} />
        </div>
      ) : null}
      {outcomes.length > 0 ? (
        <div>
          <Heading>What really came of these reports</Heading>
          <Counts items={outcomes.map(([outcome, times]) => [OUTCOMES.get(outcome) ?? reasonWords(outcome), times])} />
        </div>
      ) : null}
      <div>
        <Heading>Rules it would have made, extended or tried</Heading>
        {error && rows ? <StaleState title="The rules could not be read again." readAt={readAt} onRetry={retry} /> : null}
        {groups === null ? (error ? <ErrorState title="The rules could not be loaded" detail={apiErrorMessage(error)} onRetry={retry} /> : <Skeleton className="h-24" />)
          : groups.length === 0 ? <p className="text-muted-foreground">{hasMore ? "None of its records is among the newest ones that are loaded." : "None of its records is there any more."}</p>
            : <ul className="divide-y">{groups.map(({ key, newest, reports }) => <Observation key={key} record={newest} reports={reports} />)}</ul>}
        {rows && hasMore ? <OlderRecords list={records} /> : null}
      </div>
    </>
  )
}

/** One rule that it would have made or tried, with the newest report that it is about. */
function Observation({ record, reports }: { record: ObservedRule; reports: number }) {
  const { victim_ip: address, match_criteria: match, reason, code } = record
  const href = addressHref(address)

  return (
    <li className="py-2.5 first:pt-0">
      <p className="flex flex-wrap items-baseline justify-between gap-x-3">
        {href ? <Link href={href} className="min-w-0 rounded-sm font-mono text-[0.8125rem] font-medium wrap-anywhere hover:underline">{address}</Link> : <span className="min-w-0 font-mono text-[0.8125rem] font-medium wrap-anywhere">{address}</span>}
        <Link href={`/events?id=${encodeURIComponent(record.event_id)}`} className="shrink-0 rounded-sm text-muted-foreground underline underline-offset-4 hover:text-foreground">{reports === 1 ? "Report" : `Newest of ${reports} reports`}<span className="sr-only"> about {address}</span></Link>
      </p>
      <p className="text-pretty">{observedWords(record)}{match && record.action_type ? <span className="text-muted-foreground"> · <span className="wrap-anywhere">{describeMatch({ ...match, action_type: record.action_type })}</span></span> : null}{match?.scope ? <span className="text-muted-foreground"> · <span className="wrap-anywhere">{formatRoutingScope(match.scope)}</span></span> : null}</p>
      {reason || code ? <p className="text-pretty wrap-anywhere text-muted-foreground">{reason ?? reasonWords(code ?? "")}</p> : null}
    </li>
  )
}

function OlderRecords({ list: { rows, isFull, more, loadMore } }: { list: ListState<ObservedRule> }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-3 text-muted-foreground">
      <p>{`From the newest ${(rows?.length ?? 0).toLocaleString("en-US")} records.`}{isFull ? " The older ones cannot be shown; a shorter time leaves out others." : ""}{more === "failed" ? <span role="alert" className="block text-destructive">Older ones could not be loaded. Try again.</span> : null}</p>
      {isFull ? null : <Button variant="outline" size="sm" aria-disabled={more === "loading" || undefined} onClick={() => { void loadMore() }}>Load more</Button>}
    </div>
  )
}
