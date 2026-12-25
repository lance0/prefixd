"use client"

import type { ReactNode } from "react"
import { BookOpen, CircleDashed, Crosshair, Globe, KeyRound, ScrollText, Send, Settings, Shield, Tag } from "lucide-react"
import { Fact, Heading, PanelFrame, Path, Statement, WithDetails, type PanelProps } from "@/components/dashboard/details"
import { StatusIcon } from "@/components/dashboard/rule-parts"
import { EmptyState } from "@/components/dashboard/states"
import { Card } from "@/components/ui/card"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { destColor, destId, destLabel, destSummary, envOf, SECRET_FIELDS } from "@/lib/alert-destinations"
import { NEVER_SENT, NEWS, newsLabel, newsWords, otherNews } from "@/lib/alert-news"
import type { AlertingDestination, AlertingTestResult } from "@/lib/api"
import { cn } from "@/lib/utils"

const GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/how-to/alerting.md"
const NO_FILTERS: readonly never[] = []

export interface AlertRow {
  /** Stays with it when the order changes. */
  key: string
  dest: AlertingDestination
  /** What the last test said, as long as it is about this destination. */
  result?: AlertingTestResult
  /** In the draft only: it is not saved, or not like this. */
  isDraft?: "new" | "changed" | null | false
  /** Saved configuration changed under an open draft, so kept secrets must be re-entered. */
  needsSecret?: boolean
}

/** What it gets: its own choice, or what is chosen for all. */
const eventsOf = (dest: AlertingDestination, common: string[]) => (dest.events && dest.events.length > 0 ? dest.events : common)

const allNews = (dest: AlertingDestination, common: string[]) => `${newsWords(eventsOf(dest, common))}${dest.operations ? ", problems in prefixd" : ""}`

/** The name of a destination, with the color of its product. */
function DestName({ dest }: { dest: AlertingDestination }) {
  return <span className="flex min-w-0 items-center gap-2.5"><span aria-hidden="true" className={cn("size-2.5 shrink-0 rounded-sm", destColor(dest))} /><span className="truncate">{destLabel(dest)}</span></span>
}

function TestResult({ result, className }: { result: AlertingTestResult; className?: string }) {
  const isOk = result.status === "ok"

  return <span className={cn("flex min-w-0 items-center gap-2", className)}><StatusIcon tone={isOk ? "ok" : "bad"} /><span className={cn("truncate", !isOk && "font-medium text-destructive")}>{isOk ? "Test accepted" : "Test failed"}</span></span>
}

interface AlertsViewProps {
  /** The title of the page, with its buttons. */
  header: ReactNode
  notices?: ReactNode
  rows: AlertRow[]
  /** The choice of news for all of them. */
  common: string[]
  /** The button that tests them, beside their number. */
  test?: ReactNode
  /** What the test does besides sending a message. */
  pages?: string
  /** Below the list: what the test did not answer. */
  testError?: string | null
  /** For the open destination, in its details. */
  actions?: (index: number) => ReactNode
  /** The one that is edited, below its row. */
  editing?: number
  below?: (index: number) => ReactNode
  empty: string
  children?: ReactNode
}

const COLUMNS = "@2xl:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)_8.5rem]"

/** Where the news goes: one line for each destination, with the details of one of them beside it. */
export function AlertsView({ header, notices, rows, common, test, pages = "", testError, actions, editing, below, empty, children }: AlertsViewProps) {
  const { selected, select } = useUrlFilters(NO_FILTERS)
  const index = selected === null ? -1 : rows.findIndex(({ dest }, place) => destId(dest, place) === selected)

  return (
    <WithDetails
      id={selected}
      onSelect={select}
      panel={selected === null ? null : (props) => (index < 0
        ? <NoDestinationPanel {...props} />
        : <DestinationPanel {...props} row={rows[index]} index={index} total={rows.length} common={common} test={test} pages={pages} actions={actions?.(index)} />)}
    >
      {header}
      {notices}
      <Card className="gap-0 py-0">
        <div className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b px-4 py-2">
          <p>{rows.length} {rows.length === 1 ? "destination" : "destinations"}</p>
          {rows.length > 0 && test ? <div className="flex flex-wrap items-center gap-x-3 gap-y-2">{pages ? <p className="text-[0.8125rem] text-muted-foreground">{pages}</p> : null}{test}</div> : null}
        </div>
        {testError ? <p role="alert" className="border-b px-4 py-3 text-pretty text-destructive wrap-anywhere">The test could not be run. {testError}</p> : null}
        {rows.length === 0 ? <EmptyState title="No alerts are sent" description={empty} /> : (
          <ul aria-label="Destinations" className="@container">
            {rows.map(({ key, dest, result, isDraft, needsSecret }, place) => {
              const id = destId(dest, place)
              const isEdited = editing === place
              const summary = destSummary(dest)
              const news = allNews(dest, common)

              return (
                <li key={key} className="border-t first:border-t-0">
                  <div
                    onClick={isEdited ? undefined : () => select(id)}
                    className={cn("grid min-h-14 grid-cols-[minmax(0,1fr)] items-center gap-x-4 gap-y-0.5 px-4 py-2.5", COLUMNS, isEdited ? "bg-foreground/3" : selected === id ? "cursor-pointer bg-foreground/5" : "cursor-pointer hover:bg-foreground/3")}
                  >
                    <span className="min-w-0">
                      {isEdited ? <span className="block py-0.5 font-medium"><DestName dest={dest} /></span> : (
                        <button type="button" data-item={id} aria-current={selected === id || undefined} className="block max-w-full rounded-sm py-0.5 text-left font-medium">
                          <DestName dest={dest} /><span className="sr-only">{summary ? `, ${summary}` : ""}, destination {place + 1}</span>
                        </button>
                      )}
                      {summary || isDraft || needsSecret ? <span className="flex min-w-0 items-center gap-2 pl-5 text-[0.8125rem] text-muted-foreground">{summary ? <span className="truncate">{summary}</span> : null}{needsSecret ? <span className="shrink-0 font-medium text-destructive">Enter secret again</span> : isDraft ? <span className="shrink-0 font-medium text-warning">Not saved</span> : null}</span> : null}
                    </span>
                    <span className="min-w-0 text-pretty text-muted-foreground @max-2xl:pl-5 @2xl:line-clamp-2">{news}</span>
                    {result ? <TestResult result={result} className="@max-2xl:pl-5" /> : null}
                  </div>
                  {below?.(place)}
                </li>
              )
            })}
          </ul>
        )}
        <p aria-live="polite" className="sr-only">{rows.some(({ result }) => result) ? `Test: ${rows.flatMap(({ dest, result }) => (result ? [`${destLabel(dest)} ${result.status === "ok" ? "accepted" : "failed"}`] : [])).join(", ")}` : ""}</p>
      </Card>
      {children}
    </WithDetails>
  )
}

interface DestinationPanelProps extends PanelProps {
  row: AlertRow
  index: number
  total: number
  common: string[]
  test?: ReactNode
  pages: string
  actions?: ReactNode
}

function DestinationPanel({ row: { dest, result, isDraft, needsSecret }, index, total, common, test, pages, actions, ...props }: DestinationPanelProps) {
  const own = Boolean(dest.events && dest.events.length > 0)
  const events = eventsOf(dest, common)
  const isAll = events.length === 0
  const groups = NEWS.map(({ group, news }) => ({ group, chosen: news.filter(({ event }) => isAll || events.includes(event)) }))
  const others = otherNews(events)
  const headers = Object.keys(dest.headers ?? {})
  const summary = destSummary(dest)

  return (
    <PanelFrame {...props} title={destLabel(dest)} isAddress={false} note={`Destination ${index + 1} of ${total}`} actions={actions}>
      {needsSecret ? <Statement icon={<StatusIcon tone="bad" className="mt-0.5" />} lead="Enter the secret again" rest="The saved alerts changed while this draft was open, so the old secret can no longer be kept." /> : null}
      {isDraft ? <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={isDraft === "new" ? "Not saved yet" : "Its changes are not saved yet"} rest={isDraft === "new" ? "Until then nothing is sent there, not even a test." : "Until then a test uses what is saved."} /> : null}
      {isDraft === "new" ? null : result ? (
        <Statement
          icon={<StatusIcon tone={result.status === "ok" ? "ok" : "bad"} className="mt-0.5" />}
          lead={result.status === "ok" ? "The test message was accepted" : "The test message failed"}
          rest={result.status === "ok" ? "Look there to see that it arrived." : <span className="wrap-anywhere">{result.error ?? "The controller gives no reason."}</span>}
        />
      ) : (
        <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead="Not known whether the last alert arrived" rest={`The controller does not tell.${test ? " A test message shows whether it works now." : ""}`} />
      )}
      {test && isDraft !== "new" ? <div className="space-y-2">{test}{total > 1 || pages !== "" ? <p className="text-pretty text-muted-foreground">{[total > 1 ? "The controller can only test all of them together." : "", pages].filter(Boolean).join(" ")}</p> : null}</div> : null}
      <section aria-label="What it gets">
        <Heading aside={own ? "Its own choice" : "As for all"}>What it gets</Heading>
        <dl>
          {groups.map(({ group, chosen }) => <Fact key={group} icon={group === "Rules" ? Shield : Crosshair} label={group}>{chosen.length === 0 ? <span className="text-muted-foreground">Nothing</span> : <ul>{chosen.map(({ event, label }) => <li key={event}>{label}</li>)}</ul>}</Fact>)}
          {others.length > 0 ? <Fact icon={ScrollText} label="Others"><ul>{others.map((event) => <li key={event}><span className="font-mono text-[0.8125rem]">{newsLabel(event)}</span>{NEVER_SENT.has(event) ? <span className="block text-muted-foreground">prefixd never sends it</span> : null}</li>)}</ul></Fact> : null}
          <Fact icon={Settings} label="prefixd">{dest.operations ? "Problems, and when they are over" : <span className="text-muted-foreground">Nothing about its own problems</span>}</Fact>
        </dl>
      </section>
      <section aria-label="Where it goes">
        <Heading>Where it goes</Heading>
        <dl>
          {summary && dest.type !== "pagerduty" ? <Fact icon={Send} label={dest.type === "slack" ? "Channel" : dest.type === "telegram" ? "Chat" : "Region"}>{dest.type === "telegram" ? dest.chat_id : dest.type === "opsgenie" ? dest.region?.toUpperCase() : summary}</Fact> : null}
          {dest.type === "pagerduty" && summary ? <Fact icon={Globe} label="Events URL"><Path label="Copy the events URL">{dest.events_url ?? ""}</Path></Fact> : null}
          {SECRET_FIELDS.flatMap(([field, label]) => {
            const env = envOf(dest, field)

            if (!env && !dest[field]) return []

            return [
              <Fact key={field} icon={KeyRound} label={label.charAt(0).toUpperCase() + label.slice(1)}>
                {env ? <>From a variable<span className="block font-mono text-xs leading-5 text-muted-foreground">{env}</span></> : field === "secret" ? <span className="text-muted-foreground">Not known whether one is set</span> : "Set"}
              </Fact>,
            ]
          })}
          {headers.length > 0 ? <Fact icon={Tag} label="Headers"><span className="font-mono text-[0.8125rem]">{headers.join(", ")}</span></Fact> : null}
        </dl>
      </section>
      <MoreGuide />
    </PanelFrame>
  )
}

function MoreGuide() {
  return (
    <a href={GUIDE} target="_blank" rel="noopener noreferrer" className="flex w-fit items-center gap-2 rounded-sm py-0.5 text-muted-foreground hover:text-foreground">
      <BookOpen aria-hidden="true" className="size-3.5" />Guide for alerts<span className="sr-only"> (opens in a new tab)</span>
    </a>
  )
}

/** For a link to a place in the list that has none. */
function NoDestinationPanel(props: PanelProps) {
  return (
    <PanelFrame {...props} title="No destination" isAddress={false} note="Alerts">
      <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead="There is no such destination now" rest="It may have been removed, or the order changed." />
    </PanelFrame>
  )
}
