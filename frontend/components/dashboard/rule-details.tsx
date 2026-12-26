"use client"

import { useState } from "react"
import dynamic from "next/dynamic"
import Link from "next/link"
import { useSWRConfig } from "swr"
import { CalendarClock, CalendarPlus, ChevronDown, Crosshair, FileText, History, NotebookText, Radar, RefreshCw, Server, Zap } from "lucide-react"
import { elementOf, Fact, Heading, MoreLink, PanelFrame, Statement, type PanelProps } from "@/components/dashboard/details"
import { DivertedIndicator } from "@/components/dashboard/diverted-indicator"
import { ChangeBlackholeDialog } from "@/components/dashboard/change-blackhole-dialog"
import { ExtendLifetimeDialog } from "@/components/dashboard/extend-lifetime-dialog"
import { IncidentReportDialog } from "@/components/dashboard/incident-report-dialog"
import { useNowView } from "@/components/dashboard/now-provider"
import { ProviderStatus } from "@/components/dashboard/provider-status"
import { Ago, RuleEnd, StatusIcon, StopTime } from "@/components/dashboard/rule-parts"
import { RuleProof, RuleRecord } from "@/components/dashboard/rule-record"
import { OriginTag } from "@/components/dashboard/status-pill"
import { useCoverage } from "@/components/dashboard/overview/parts"
import { StaleState } from "@/components/dashboard/states"
import { useWithdraw } from "@/components/dashboard/withdraw-provider"
import { WithdrawalPendingPill } from "@/components/dashboard/withdrawal-pending"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Kbd } from "@/components/ui/kbd"
import { Skeleton } from "@/components/ui/skeleton"
import { useConfigSettings, useEvent, useMitigation } from "@/hooks/use-api"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { useSingleKeyShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { steadyState } from "@/hooks/use-now"
import { usePermissions } from "@/hooks/use-permissions"
import { getIncidentReport, invalidateMitigationRequestCache, type Mitigation } from "@/lib/api"
import type { Attack } from "@/lib/attack-rates"
import { openAddRule } from "@/lib/add-rule"
import type { Need } from "@/hooks/use-overview"
import { useNames } from "@/hooks/use-overview"
import { mitigationTargetHref } from "@/lib/destination"
import { formatBps, formatPps } from "@/lib/format"
import { playbookHref } from "@/lib/playbook-words"
import { atLifetimeLimit, endingOf } from "@/lib/rule-ending"
import { canEnd, isNewer, noRuleWords, RULE_DUE, RULE_UNKNOWN, ruleRow, vectorName, type RuleRow } from "@/lib/rule-row"
import { heldNote, forRecord } from "@/lib/rule-state"
import { ruleWords } from "@/lib/rule-words"
import { cn } from "@/lib/utils"

const AttackChart = dynamic(() => import("@/components/dashboard/rates-chart").then((chart) => chart.AttackChart), {
  ssr: false,
  loading: () => <Skeleton className="h-33" />,
})

/** `isOld` is about the read that the record comes from. */
function useRowOf(): (mitigation: Mitigation, isOld: boolean) => RuleRow {
  const { context } = useNowView()
  const names = useNames()

  return (mitigation, isOld) => ruleRow(mitigation, steadyState(mitigation, forRecord(context, isOld)), names)
}

/** The rule as every view shows it, from its record and what is known about the speaker now. */
export const useRuleRow = (mitigation: Mitigation, isOld: boolean): RuleRow => useRowOf()(mitigation, isOld)

/** The rule's own record, or the row of the list while that is the newer one or the only one. */
function useOwnRow<Listed extends RuleRow | null | undefined>(listed: Listed) {
  const { data, error, isOld, mutate } = useMitigation(listed?.id ?? null)
  const rowOf = useRowOf()
  const record = listed && data && !isNewer(listed.mitigation, data) ? data : null

  return { row: record ? rowOf(record, isOld) : listed, isOld: record ? isOld : listed?.state.id === "stale", error, mutate }
}

/** The state in words. "Active" says what is known, and what routers leave out. */
function StateText({ row }: { row: RuleRow }) {
  const { healthIsCurrent, context: { health } } = useNowView()
  const { state, tone, label, mitigation } = row

  const [lead, rest] = state.id === "held"
    ? ["The speaker holds this rule", heldNote(health, healthIsCurrent).text]
    : state.id === "ended"
      ? ["This rule has ended", mitigation.status === "withdrawn" ? "It was withdrawn." : "It expired."]
      : [state.problem ?? label, state.detail]

  return <Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={lead} rest={rest} />
}

function RuleFacts({ row, attack }: { row: RuleRow; attack: Attack | null }) {
  const { formatMoment, formatTick } = useTimeFormat()
  const { mitigation } = row
  const decision = mitigation.policy_decision
  const playbook = decision?.status === "recorded" ? decision.selection.playbook : null
  const isOver = row.state.group === "ended"
  // A rule that was added by hand has no attack that extends it.
  const { data: report, isOld } = useEvent(!isOver && decision?.status === "recorded" ? mitigation.last_event_id : null)
  const live = !isOld && report?.attack?.state === "open" ? report.attack.rules?.find((rule) => rule.mitigation_id === row.id) : undefined
  const { data: config } = useConfigSettings()
  const dryRun = mitigation.origin_mode === "dry-run" || report?.outcome === "dry_run"
  const ending = live?.automatic_stop_at ? endingOf(live, dryRun, atLifetimeLimit(mitigation, config?.settings)) : null
  // The attack can go on with reports that this rule is not for.
  const isExtendedByReports = !mitigation.upstreams && attack?.rules.includes(row.id)

  return (
    <dl>
      <Fact icon={Zap} label="Rule">{ruleWords(mitigation)}</Fact>
      <Fact icon={Crosshair} label="Attack">{vectorName(mitigation.vector)}</Fact>
      {row.service || row.customer ? <Fact icon={Server} label="Service">{row.service ?? null}{row.customer ? <span className={cn(row.service && "block text-muted-foreground")}>{mitigation.customer_id ? <Link href={`/inventory?id=${encodeURIComponent(mitigation.customer_id)}`} className="rounded-sm hover:underline">{row.customer}</Link> : row.customer}</span> : null}</Fact> : null}
      {attack ? <Fact icon={Radar} label="Reported by">{attack.detectors.join(", ")}<span className="block text-muted-foreground">Last report <Ago at={attack.last.ingested_at} /></span></Fact> : null}
      {playbook ? <Fact icon={NotebookText} label="Playbook"><Link href={playbookHref(playbook)} className="rounded-sm font-mono text-[0.8125rem] hover:underline">{playbook}</Link></Fact> : null}
      <Fact icon={CalendarPlus} label="Added">{formatMoment(mitigation.created_at)}</Fact>
      {!isOver && Date.parse(mitigation.updated_at) - row.start > 5_000 ? <Fact icon={RefreshCw} label="Last change"><Ago at={mitigation.updated_at} /></Fact> : null}
      <Fact icon={CalendarClock} label={isOver ? "Ended" : "Ends"}>
        {isOver
          ? formatMoment(row.end)
          : ending?.isExtended ? <>Extended automatically<span className="block text-muted-foreground">Until <StopTime at={ending.at} /> if the attack stays open</span></>
          : <><RuleEnd row={row} /><span className="block text-pretty text-muted-foreground">{ending ? `At ${formatTick(mitigation.expires_at)}. ${ending.note ?? ""}` : isExtendedByReports ? `At ${formatTick(mitigation.expires_at)} if reports stop` : `At ${formatTick(mitigation.expires_at)}`}</span></>}
      </Fact>
    </dl>
  )
}

/** Beside a list, `--attack` is the color that the attack has there. */
const COLOR = "var(--attack, var(--series-1))"

/** The rate of one attack over the last hour, and its latest reports. */
function AttackReports({ attack, level }: { attack: Attack; level?: "h2" }) {
  const rates = useAttackRates(HOUR)
  // Only what is old or missing for all attacks; the chart shows by itself where this one has no rate.
  const coverage = useCoverage({ ...rates, attacks: [] })

  return (
    <>
      <section aria-label="Reported rate">
        <Heading level={level} aside={attack.peak === null ? null : `Highest ${formatBps(attack.peak)}`}>Reported rate, last hour</Heading>
        {attack.peak === null
          ? <p className="text-muted-foreground">{attack.reports === 0 ? `${rates.shortened ? "Its last report is older than the loaded ones." : "No report in the last hour."} The attack is still open.` : "The detectors sent no rate with their reports."}</p>
          : attack.times.length < 2 ? <p className="text-muted-foreground">Too many reports to draw.</p>
          : <AttackChart attack={attack} color={COLOR} className="h-33" />}
        {coverage ? <p className="mt-2 text-xs text-pretty text-muted-foreground">{coverage}</p> : null}
      </section>
      <section aria-label="Latest reports" className="@container">
        <Heading level={level} aside={rates.shortened ? `${attack.reports} loaded` : `${attack.reports} in the last hour`}>Latest reports</Heading>
        <ul>
          {attack.recent.map((event) => (
            <li key={event.event_id} className="flex min-h-8 items-center gap-x-3 @max-3xs:flex-wrap @max-3xs:py-1.5">
              <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full @max-3xs:mt-1.75 @max-3xs:self-start", event.action !== "ban" && "bg-muted-foreground")} style={event.action === "ban" ? { background: COLOR } : undefined} />
              <Link href={`/events?id=${encodeURIComponent(event.event_id)}`} className="truncate rounded-sm hover:underline @max-3xs:grow @max-3xs:basis-4/5 @max-3xs:wrap-anywhere @max-3xs:whitespace-normal">{event.source}</Link>
              <span className="whitespace-nowrap tabular-nums @max-3xs:pl-4.5">{event.action === "unban" ? "Called it off" : event.bps !== null ? formatBps(event.bps) : event.pps !== null ? formatPps(event.pps) : "No rate"}</span>
              <span className="ml-auto whitespace-nowrap text-muted-foreground @max-3xs:ml-0 @max-3xs:pl-4.5"><Ago at={event.ingested_at} /></span>
            </li>
          ))}
        </ul>
      </section>
    </>
  )
}

/** Report, Extend and Withdraw, for whoever may use them. */
export function RuleActions({ row, onChanged, hasKeys = false }: { row: RuleRow; onChanged: () => Promise<void>; hasKeys?: boolean }) {
  const { mitigation } = row
  const withdraw = useWithdraw()
  const { canWithdraw, role } = usePermissions()
  const [singleKeys] = useSingleKeyShortcuts()
  const now = useEverySecond((time) => Math.floor(time / 15_000) * 15_000)
  const [report, setReport] = useState<{ markdown: string | null; loading: boolean } | null>(null)

  const makeReport = async () => {
    setReport({ markdown: null, loading: true })
    const markdown = await getIncidentReport({ mitigation_id: mitigation.mitigation_id }).catch(() => null)
    setReport((current) => current && { markdown, loading: false })
  }

  return (
    <>
      {role === "viewer" ? <p className="text-pretty text-muted-foreground">Only an operator or admin can change this rule.</p> : null}
      {canWithdraw && canEnd(row) ? (
        <Button variant="outline" size="sm" className="text-destructive hover:text-destructive" onClick={(event) => withdraw(mitigation, event.currentTarget)}>
          Withdraw{hasKeys && singleKeys ? <Kbd aria-hidden="true" className="max-lg:hidden">W</Kbd> : null}
        </Button>
      ) : null}
      {/* The controller never extends a blackhole the way it extends a FlowSpec rule. */}
      {mitigation.action_type === "blackhole" ? <ChangeBlackholeDialog mitigation={mitigation} onChanged={onChanged} /> : <ExtendLifetimeDialog mitigation={mitigation} now={now} onUpdated={onChanged} />}
      {mitigation.dst_prefix ? <Button variant="outline" size="sm" onClick={makeReport}><FileText aria-hidden="true" />Report</Button> : null}
      <IncidentReportDialog
        markdown={report?.markdown ?? null}
        filename={`incident-${mitigation.victim_ip.replaceAll(/[/:]/g, "-")}-${mitigation.mitigation_id.slice(0, 8)}.md`}
        open={report !== null}
        onOpenChange={(open) => { if (!open) setReport(null) }}
        loading={report?.loading ?? false}
      />
    </>
  )
}

/** The keys of an open `RulePanel`, for the page around it. */
export function useRuleKeys(listed: RuleRow | null | undefined): (key: string) => boolean {
  // As in the panel, so that the key does what the button does.
  const { row } = useOwnRow(listed)
  const withdraw = useWithdraw()
  const { canWithdraw } = usePermissions()

  return (key) => {
    if (key !== "w" || !row || !canWithdraw || !canEnd(row)) return false
    withdraw(row.mitigation, elementOf(row.id))

    return true
  }
}

/** Reads the rule and the lists again after a change. */
export function useRefreshRule(id: string) {
  const { mutate } = useSWRConfig()

  return async () => {
    // An answer that is still on its way can be from before the change.
    invalidateMitigationRequestCache()
    await Promise.allSettled([mutate(["mitigation", id]), mutate("live-rules")])
  }
}

/** The states that need more than one word, for the panel and the page. */
export function RuleTags({ mitigation }: { mitigation: Mitigation }) {
  const now = useEverySecond((time) => Math.floor(time / 60_000) * 60_000)

  return (
    <>
      <WithdrawalPendingPill pending={mitigation.withdrawal_pending} now={now} />
      <OriginTag origin={mitigation.origin_mode} showUnknown />
      <DivertedIndicator host={mitigation.victim_ip} scope={mitigation.vpn_scope?.identity ?? null} pop={mitigation.pop} showUnknown />
    </>
  )
}

/** State, facts and reports of a rule. On its page they stand side by side. */
export function RuleSummary({ row, attack, isPage = false }: { row: RuleRow; attack: Attack | null; isPage?: boolean }) {
  const { status, shortened } = useAttackRates(HOUR)

  // No reports of an attack are normal for a rule that was added by hand, but not when nobody could read them.
  const missing = status === "failed" ? "The reports could not be loaded. The page keeps trying." : shortened || status === "stale" ? "No report of it is loaded." : null
  const reports = attack ? <AttackReports attack={attack} level={isPage ? "h2" : undefined} /> : missing ? <p className="text-muted-foreground">{missing}</p> : null

  if (isPage) {
    return (
      <div className="grid gap-x-10 gap-y-6 rounded-xl bg-card p-5 ring-1 ring-foreground/10 lg:grid-cols-2">
        <div className="space-y-4"><StateText row={row} /><ProviderStatus row={row} level="h2" /><RuleFacts row={row} attack={attack} /></div>
        {reports ? <div className="space-y-6">{reports}</div> : null}
      </div>
    )
  }

  return (
    <>
      <StateText row={row} />
      <div className="flex flex-wrap gap-2 empty:hidden"><RuleTags mitigation={row.mitigation} /></div>
      <ProviderStatus row={row} />
      <RuleFacts row={row} attack={attack} />
      {reports}
    </>
  )
}

/** One rule beside a list, with all that its own page has. */
export function RulePanel({ row: listed, attack, Title, onClose }: PanelProps & { row: RuleRow; attack: Attack | null }) {
  const { row, isOld, error, mutate } = useOwnRow(listed)
  const refresh = useRefreshRule(listed.id)
  const [isOpen, setOpen] = useState(false)
  const now = useEverySecond((time) => Math.floor(time / 15_000) * 15_000)
  const { mitigation } = row
  const history = mitigationTargetHref(mitigation)

  return (
    <PanelFrame
      Title={Title}
      onClose={onClose}
      title={row.address}
      href={`/mitigations/${listed.id}`}
      note={[vectorName(mitigation.vector), row.service ?? row.customer].filter(Boolean).join(" on ")}
      actions={<RuleActions row={row} onChanged={refresh} hasKeys />}
    >
      {error ? <StaleState title="This rule could not be read again." readAt={null} onRetry={() => { void mutate() }} /> : null}
      <RuleSummary row={row} attack={attack} />
      <RuleProof mitigation={mitigation} level={undefined} isOld={isOld} />
      <div>
        <Button variant="outline" size="sm" aria-expanded={isOpen} onClick={() => setOpen(!isOpen)} className="w-full justify-between text-left max-md:h-auto max-md:min-h-9 max-md:py-1 max-md:whitespace-normal">
          Decision, history and full record<ChevronDown aria-hidden="true" className={cn("transition-transform", isOpen && "rotate-180")} />
        </Button>
        {isOpen ? <div className="pt-4"><RuleRecord mitigation={mitigation} now={now} isOld={isOld} isPage={false} /></div> : null}
      </div>
      {history ? <MoreLink icon={History} href={history}>History of this address</MoreLink> : null}
    </PanelFrame>
  )
}

/** Where an attack without a rule has more: its signal group, or the history of its address. */
export function attackHref(address: string, need: Need | null): string {
  return need?.group ? `/correlation/groups/${need.group}` : `/ip-history?ip=${encodeURIComponent(address)}`
}

/** An attack that has no rule. `need` says what it waits for. */
export function AttackPanel({ address, vector, service, attack, need, isRuleDue, Title, onClose }: PanelProps & {
  address: string
  vector: string
  service: string | null
  attack: Attack | null
  need: Need | null
  /** Its rule can be newer than the list of rules. */
  isRuleDue: boolean
}) {
  const { canWithdraw } = usePermissions()
  const { status } = useNowView()
  const history = `/ip-history?ip=${encodeURIComponent(address)}`

  return (
    <PanelFrame
      Title={Title}
      onClose={onClose}
      title={address}
      href={attackHref(address, need)}
      note={[vectorName(vector), service].filter(Boolean).join(" on ")}
      actions={canWithdraw ? <Button size="sm" onClick={() => openAddRule()}>Add rule</Button> : null}
    >
      {need
        ? <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={need.problem} rest={need.detail} />
        : status !== "current" ? <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead={`${RULE_UNKNOWN}.`} rest={status === "loading" ? "The rules are still loading." : "The rules could not be read."} />
        : isRuleDue ? <Statement icon={<StatusIcon tone="busy" className="mt-0.5" />} lead={`${RULE_DUE}.`} rest="The report is newer than the list of rules, which is read again in a few seconds." />
        : <Statement icon={<StatusIcon tone="muted" className="mt-0.5" />} lead="No rule" rest={attack ? `${noRuleWords(attack, false)}.` : null} />}
      {attack ? <AttackReports attack={attack} /> : <p className="text-muted-foreground">No report of it is loaded.</p>}
      <MoreLink icon={History} href={history}>History of this address</MoreLink>
    </PanelFrame>
  )
}
