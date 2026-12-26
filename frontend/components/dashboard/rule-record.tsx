"use client"

import { useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { ChevronDown, CornerDownRight, Crosshair, FileClock, Fingerprint, Gauge, Hash, ListTree, Radar, Route, ScrollText, Tags, UserRound, UsersRound } from "lucide-react"
import { ConfidenceBar } from "@/components/dashboard/confidence-bar"
import { CopyButton, Fact, Heading, Id, MoreLink, Statement } from "@/components/dashboard/details"
import { ExportEvidence } from "@/components/dashboard/export-evidence"
import { describeMatch, formatFlowSpecRule } from "@/components/dashboard/flowspec-preview"
import { useNowView } from "@/components/dashboard/now-provider"
import { Proof } from "@/components/dashboard/proof"
import { ReportRate } from "@/components/dashboard/report-parts"
import { RuleAction, RuleEnd, StatusDot, StatusIcon, StatusWord } from "@/components/dashboard/rule-parts"
import { RuleTimeline } from "@/components/dashboard/rule-timeline"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { useMitigations } from "@/hooks/use-api"
import { MOST_ROWS, useList, type ListPage } from "@/hooks/use-list"
import { steadyState } from "@/hooks/use-now"
import { useNames } from "@/hooks/use-overview"
import { apiErrorMessage, getEvents, type Event, type Mitigation } from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { decisionReason } from "@/lib/decision"
import { addedByHand, ruleRow } from "@/lib/rule-row"
import { exportIsEarlier, forRecord } from "@/lib/rule-state"
import { cn } from "@/lib/utils"

interface PartProps {
  mitigation: Mitigation
  level: "h2" | undefined
}

/** The request that is still open, as it was first recorded. Nobody can change it. */
function Removal({ mitigation: { withdrawal_pending: pending }, level }: PartProps) {
  const { formatTime } = useTimeFormat()

  if (!pending) return null

  return (
    <section aria-label="Removal">
      <Heading level={level}>Removal</Heading>
      <p className="text-pretty text-muted-foreground">
        Requested <time dateTime={pending.requested_at} className="tabular-nums">{formatTime(pending.requested_at)}</time>. The rule may still be active on the router until the deletion is confirmed.
      </p>
      <dl>
        {pending.actor ? <Fact icon={UserRound} label="By">{pending.actor}</Fact> : null}
        {pending.reason ? <Fact icon={ScrollText} label="Reason">{pending.reason}</Fact> : null}
        <Fact icon={Fingerprint} label="Operation"><Id name="the operation ID">{pending.operation_id}</Id></Fact>
      </dl>
      {!pending.actor || !pending.reason ? <p className="text-muted-foreground">Who asked for it and why needs the operator role.</p> : null}
    </section>
  )
}

const FALLBACK = { no_reflector_ports: "No reflector source ports", no_matching_playbook: "No playbook for the reported attack" }

/** Why the rule was added, from what was recorded then. What the attack looks like now is on its own page. */
function Decision({ mitigation, level }: PartProps) {
  const decision = mitigation.policy_decision
  const recorded = decision?.status === "recorded" ? decision : null
  const selection = recorded?.selection
  const gate = recorded?.correlation
  const evidence = gate?.status === "recorded" ? gate : null
  const others = evidence ? evidence.source_count - evidence.contributing_sources.length : 0
  const group = evidence?.signal_group_id ?? (decision ? null : mitigation.correlation?.signal_group_id)

  return (
    <section aria-label="Why it was added" className="space-y-2">
      <Heading level={level}>Why it was added</Heading>
      <p className="wrap-anywhere">{decisionReason(mitigation)}</p>
      {selection ? (
        <dl>
          <Fact icon={ListTree} label="Step">{selection.step_index + 1}{selection.rule_index === null ? null : `, rule ${selection.rule_index + 1}`}<span className="block text-muted-foreground">Of the playbook <span className="font-mono text-[0.8125rem]">{selection.playbook}</span></span></Fact>
          {selection.fallback_reason ? <Fact icon={CornerDownRight} label="Fallback">{FALLBACK[selection.fallback_reason]}</Fact> : null}
          {evidence ? (
            <>
              <Fact icon={UsersRound} label="Needed">
                {evidence.min_sources === 1 ? "One detector" : `${evidence.min_sources} detectors`} and {formatConfidence(evidence.confidence_threshold)} confidence
                <span className="block text-muted-foreground">{evidence.gate_playbook === null ? "As set for all detectors" : <>Set for <span className="font-mono text-[0.8125rem]">{evidence.gate_playbook}</span></>}</span>
              </Fact>
              <Fact icon={Radar} label="Detectors">{evidence.contributing_sources.join(", ")}{others > 0 ? <span className="whitespace-nowrap text-muted-foreground"> and {others} more</span> : null}</Fact>
              <Fact icon={Gauge} label="Confidence"><ConfidenceBar value={evidence.derived_confidence} /></Fact>
            </>
          ) : null}
        </dl>
      ) : null}
      {selection ? <p className="text-pretty text-muted-foreground wrap-anywhere">{evidence ? evidence.explanation : gate?.status === "disabled" ? "Correlation was off, so no second detector was needed." : "What the detectors had reported by then is not recorded."}</p> : null}
      {group ? <MoreLink icon={Crosshair} href={`/correlation/groups/${group}`}>The attack, with its reports</MoreLink> : null}
    </section>
  )
}

/** The saved blackhole route (ADR 027): the frozen next hop and communities, not router state. */
function BlackholeRoute({ mitigation, level }: PartProps) {
  const route = mitigation.blackhole

  return (
    <section aria-label="Blackhole route">
      <Heading level={level}>Blackhole route</Heading>
      <Statement
        icon={<StatusIcon tone="bad" className="mt-0.5" />}
        lead={<>It asks routers to drop all traffic to <span className="font-mono">{mitigation.victim_ip}</span>, also good traffic.</>}
        rest="This is the route that prefixd saved. Whether a router drops the traffic depends on its blackhole policy, and nobody checks that here."
      />
      <dl className="mt-2">
        <Fact icon={Crosshair} label="Prefix"><span className="font-mono text-[0.8125rem]">{mitigation.dst_prefix}</span></Fact>
        <Fact icon={Route} label="Next hop"><span className="font-mono text-[0.8125rem]">{route?.next_hop ?? "Not known"}</span></Fact>
        <Fact icon={Tags} label="Communities"><span className="font-mono text-[0.8125rem]">{route ? [...route.communities, ...route.large_communities].join(" ") || "None" : "Not known"}</span></Fact>
      </dl>
    </section>
  )
}

/** The rule with every condition, as routers get it. */
function FlowSpecText({ mitigation, level }: PartProps) {
  const text = formatFlowSpecRule(mitigation)

  return (
    <section aria-label="The rule in full">
      <Heading level={level}>The rule in full</Heading>
      <p className="mb-2 text-pretty wrap-anywhere">{describeMatch(mitigation)} to <span className="font-mono text-[0.8125rem]">{mitigation.victim_ip}</span></p>
      <p className="flex items-start gap-1 rounded-lg bg-muted/50 p-3">
        <code className="min-w-0 flex-1 font-mono text-xs leading-5 wrap-anywhere">{text}</code>
        <CopyButton text={text} label="Copy the rule" />
      </p>
      {mitigation.victim_ip.includes("/") ? <p className="mt-2 text-pretty text-muted-foreground">The rule and its report are about the whole network. Reports and rules for single addresses in it are not part of them.</p> : null}
    </section>
  )
}

/** Rules that one event produced share its ID (ADR 028). */
function SiblingRules({ mitigation, level }: PartProps) {
  const { data, error, isOld, mutate } = useMitigations({ victim_ip: mitigation.victim_ip, limit: 100 })
  const { context } = useNowView()
  const names = useNames()
  const siblings = (data?.mitigations ?? []).filter((other) => other.triggering_event_id === mitigation.triggering_event_id && other.mitigation_id !== mitigation.mitigation_id)
  const retry = () => { void mutate() }

  if (siblings.length === 0 && !error) return null

  return (
    <section aria-label="Other rules from the same report">
      <Heading level={level}>Other rules from the same report</Heading>
      {error ? data ? <StaleState title="The other rules could not be read again." readAt={null} onRetry={retry} /> : <ErrorState title="The other rules could not be loaded" onRetry={retry} /> : null}
      {siblings.length > 0 ? (
        <>
          <ul className="divide-y">
            {siblings.map((sibling) => {
              const row = ruleRow(sibling, steadyState(sibling, forRecord(context, isOld)), names)

              return (
                <li key={sibling.mitigation_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                  <span className="flex items-center gap-2"><StatusDot tone={row.tone} /><StatusWord row={row} /></span>
                  <RuleAction rule={sibling} />
                  <Link href={`/mitigations/${sibling.mitigation_id}`} className="min-w-0 rounded-sm wrap-anywhere hover:underline">{describeMatch(sibling)}</Link>
                  <span className="ml-auto text-muted-foreground"><RuleEnd row={row} /></span>
                </li>
              )
            })}
          </ul>
          <p className="mt-1 text-pretty text-muted-foreground">Each rule is withdrawn on its own.{data?.has_more ? " Only the newest 100 rules of this address were searched." : null}</p>
        </>
      ) : null}
    </section>
  )
}

const REPORT = "rounded-sm font-mono text-xs leading-5 underline underline-offset-4"

function KeptReports({ mitigationId }: { mitigationId: string }) {
  const { formatTime } = useTimeFormat()
  const readPage = async (limit: number, cursor?: string): Promise<ListPage<Event>> => {
    const { events, has_more, next_cursor } = await getEvents({ mitigation_id: mitigationId, limit, cursor })

    return { rows: events, has_more, next: next_cursor ? () => readPage(limit, next_cursor) : null }
  }
  const list = useList<Event>(
    { name: "events", idOf: (event) => event.event_id, pageSize: 20, read: (limit) => readPage(limit) },
    { mitigation_id: mitigationId },
  )
  const { rows, error, isStale, readAt, retry, more, loadMore, hasMore, showLatest } = list
  // The page beside this panel can list the same report.
  const shown = useRef<HTMLUListElement>(null)
  const loadAndGoOn = async (button: HTMLElement) => {
    const first = await loadMore()
    const { activeElement: focused } = document

    if (first && (focused === button || focused === document.body)) requestAnimationFrame(() => shown.current?.querySelector<HTMLElement>(`[data-opens="${CSS.escape(first)}"]`)?.focus({ preventScroll: true }))
  }

  return (
    <div className="@container pt-3">
      <p className="text-pretty text-muted-foreground">A refused report that renewed this rule is not listed; its reason names the rule. Reports from before outcomes were stored, or removed by retention, can be missing.</p>
      {!rows ? (error ? <ErrorState title="The reports could not be loaded" detail={apiErrorMessage(error)} onRetry={retry} /> : <LoadingRows label="Loading reports that kept this rule" rows={3} />) : (
        <>
          {isStale ? <StaleState title="These reports could not be read again." readAt={readAt} onRetry={retry} /> : null}
          {showLatest ? <Button variant="outline" size="sm" onClick={showLatest} className="mt-3">Show latest reports</Button> : null}
          {rows.length === 0 ? <p className="mt-3 text-muted-foreground">No ban that lists this rule is stored.</p> : (
            <>
              <ul ref={shown} className="mt-3">
                {rows.map((event) => (
                  <li key={event.event_id} className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-baseline gap-x-3 border-t py-2 first:border-t-0 @max-3xs:grid-cols-1 @max-3xs:gap-y-1">
                    <time dateTime={event.ingested_at} className="text-muted-foreground tabular-nums @max-3xs:col-span-full">{formatTime(event.ingested_at)}</time>
                    <Link href={`/events?id=${encodeURIComponent(event.event_id)}`} data-opens={event.event_id} className="min-w-0 rounded-sm truncate hover:underline"><bdi>{event.source}</bdi></Link>
                    <span className="shrink-0"><ReportRate event={event} /></span>
                  </li>
                ))}
              </ul>
              {more === "failed" ? <p role="alert" className="mt-2 text-destructive">Older reports could not be loaded. Try again.</p> : null}
              {hasMore && rows.length < MOST_ROWS ? (
                <Button variant="outline" size="sm" disabled={list.isOld} aria-disabled={more === "loading" || undefined} onClick={(event) => { void loadAndGoOn(event.currentTarget) }} className="mt-3">
                  {more === "loading" ? "Loading…" : "Load more"}
                </Button>
              ) : null}
              {hasMore && rows.length >= MOST_ROWS ? <p role="status" className="mt-2 text-muted-foreground">The newest {MOST_ROWS.toLocaleString("en-US")} reports. There are older ones, which this list cannot show.</p> : null}
            </>
          )}
        </>
      )}
    </div>
  )
}

function ReportsThatKeptRule({ mitigation }: Pick<PartProps, "mitigation">) {
  const [isOpen, setIsOpen] = useState(false)

  return (
    <section aria-label="Reports that kept this rule" className="mt-4">
      <Button variant="outline" size="sm" aria-expanded={isOpen} onClick={() => setIsOpen(!isOpen)} className="h-auto min-h-8 w-full justify-between gap-2 py-2 text-left whitespace-normal">
        <span className="min-w-0">Reports that kept this rule</span>
        <ChevronDown aria-hidden="true" className={cn("shrink-0 transition-transform", isOpen && "rotate-180")} />
      </Button>
      {isOpen ? <KeptReports mitigationId={mitigation.mitigation_id} /> : null}
    </section>
  )
}

function Records({ mitigation, level }: PartProps) {
  const byHand = addedByHand(mitigation)
  const report = (id: string) => <Link href={`/events?id=${encodeURIComponent(id)}`} className={REPORT}>{id}</Link>

  return (
    <section aria-label="Records">
      <Heading level={level} aside={<CopyButton text={JSON.stringify(mitigation, null, 2)} label="Copy the whole record as JSON" />}>Records</Heading>
      <dl>
        {mitigation.reason ? <Fact icon={ScrollText} label="Reason">{mitigation.reason}</Fact> : null}
        {byHand ? null : <Fact icon={Radar} label="First report">{report(mitigation.triggering_event_id)}</Fact>}
        {byHand || mitigation.last_event_id === mitigation.triggering_event_id ? null : <Fact icon={FileClock} label="Last report">{report(mitigation.last_event_id)}</Fact>}
        <Fact icon={Fingerprint} label="Rule ID"><Id name="the rule ID">{mitigation.mitigation_id}</Id></Fact>
        <Fact icon={Hash} label="Scope hash"><Id name="the scope hash">{mitigation.scope_hash}</Id></Fact>
      </dl>
      <ReportsThatKeptRule mitigation={mitigation} />
    </section>
  )
}

interface RuleRecordProps {
  mitigation: Mitigation
  now: number
  /** The read that the rule on screen comes from says nothing about now. */
  isOld: boolean
  /** Two columns on the page of a rule, one in the panel. */
  isPage: boolean
}

/** What is proven about a rule. A record that could not be read again proves nothing about now. */
export function RuleProof({ mitigation, isOld, level }: PartProps & { isOld: boolean }) {
  const { context } = useNowView()

  return (
    <section aria-label="What is proven">
      <Heading level={level}>What is proven</Heading>
      <Proof mitigation={mitigation} context={forRecord(context, isOld)} />
    </section>
  )
}

/** Everything that is stored about one rule. It loads its parts when it is shown. */
export function RuleRecord({ mitigation, now, isOld, isPage }: RuleRecordProps) {
  const { context } = useNowView()
  const level = isPage ? "h2" : undefined
  const part: PartProps = { mitigation, level }
  const own = mitigation.export_evidence
  // The same as what is proven says. A failed read says it by itself.
  const isEarlier = isOld || (own?.status === "observed" || own?.status === "no_local_route" ? exportIsEarlier(mitigation, context) : false)

  const why: ReactNode = (
    <>
      <Decision {...part} />
      {mitigation.action_type === "blackhole" ? <BlackholeRoute {...part} /> : <FlowSpecText {...part} />}
      <SiblingRules {...part} />
      <Records {...part} />
    </>
  )

  const course: ReactNode = (
    <>
      <Removal {...part} />
      {isPage ? <RuleProof {...part} isOld={isOld} /> : null}
      {own ? <ExportEvidence evidence={isEarlier ? { ...own, historical: true } : own} now={now} kind={mitigation.action_type === "blackhole" ? "blackhole" : "flowspec"} level={level} /> : null}
      <RuleTimeline mitigation={mitigation} now={now} level={level} />
    </>
  )

  if (!isPage) return <div className="space-y-6">{course}{why}</div>

  return (
    <div className="grid gap-x-10 gap-y-6 rounded-xl bg-card p-5 ring-1 ring-foreground/10 lg:grid-cols-2">
      <div className="min-w-0 space-y-6">{course}</div>
      <div className="min-w-0 space-y-6">{why}</div>
    </div>
  )
}
