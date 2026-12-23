"use client"

import { useState, type ComponentType, type ReactNode } from "react"
import dynamic from "next/dynamic"
import Link from "next/link"
import { useSWRConfig } from "swr"
import { CalendarClock, CalendarPlus, ChevronDown, Crosshair, FileText, History, Maximize2, NotebookText, Radar, RefreshCw, Server, X, Zap } from "lucide-react"
import { DivertedIndicator } from "@/components/dashboard/diverted-indicator"
import { ExtendLifetimeDialog } from "@/components/dashboard/extend-lifetime-dialog"
import { IncidentReportDialog } from "@/components/dashboard/incident-report-dialog"
import { useNowView } from "@/components/dashboard/now-provider"
import { Proof } from "@/components/dashboard/proof"
import { Ago, RuleEnd, StatusIcon } from "@/components/dashboard/rule-parts"
import { RefreshFailureNotice, RuleRecord } from "@/components/dashboard/rule-record"
import { OriginTag } from "@/components/dashboard/status-pill"
import { useCoverage } from "@/components/dashboard/overview/parts"
import { useWithdraw } from "@/components/dashboard/withdraw-provider"
import { WithdrawalPendingPill } from "@/components/dashboard/withdrawal-pending"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Kbd } from "@/components/ui/kbd"
import { Skeleton } from "@/components/ui/skeleton"
import { useMitigation } from "@/hooks/use-api"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { usePermissions } from "@/hooks/use-permissions"
import { getIncidentReport, invalidateMitigationRequestCache, type Mitigation } from "@/lib/api"
import type { Attack } from "@/lib/attack-rates"
import { openAddRule } from "@/lib/add-rule"
import type { Need } from "@/hooks/use-overview"
import { useNames } from "@/hooks/use-overview"
import { mitigationTargetHref } from "@/lib/destination"
import { formatBps, formatPps } from "@/lib/format"
import { canEnd, noRuleWords, RULE_DUE, RULE_UNKNOWN, ruleRow, vectorName, type RuleRow } from "@/lib/rule-row"
import { heldNote, ruleState } from "@/lib/rule-state"
import { ruleWords } from "@/lib/rule-words"
import { cn } from "@/lib/utils"

const AttackChart = dynamic(() => import("@/components/dashboard/rates-chart").then((chart) => chart.AttackChart), {
  ssr: false,
  loading: () => <Skeleton className="h-33" />,
})

/** The rule as every view shows it, from its record and what is known about the speaker now. */
export function useRuleRow(mitigation: Mitigation): RuleRow {
  const { context } = useNowView()
  const names = useNames()

  return ruleRow(mitigation, ruleState(mitigation, context), names)
}

/** The state in words. "Active" says what is known, and what routers leave out. */
function StateText({ row }: { row: RuleRow }) {
  const { healthIsCurrent, context: { health } } = useNowView()
  const { state, tone, label, mitigation } = row

  const [lead, rest] = state.id === "held"
    ? ["The speaker holds this rule", heldNote(health, healthIsCurrent).text]
    : state.id === "ended"
      ? ["This rule has ended", mitigation.status === "withdrawn" ? "It was withdrawn." : "Its time ran out."]
      : [state.problem ?? label, state.detail]

  return <Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={lead} rest={rest} />
}

function Statement({ icon, lead, rest }: { icon: ReactNode; lead: ReactNode; rest: ReactNode }) {
  return (
    <div className="flex gap-2.5">
      {icon}
      <div className="min-w-0 text-pretty">
        <p className="font-medium">{lead}</p>
        {rest ? <p className="mt-0.5 text-muted-foreground">{rest}</p> : null}
      </div>
    </div>
  )
}

function Fact({ icon: Icon, label, children }: { icon: typeof Zap; label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_1fr] items-start gap-3 py-1.5">
      <dt className="flex items-center gap-2 text-muted-foreground"><Icon aria-hidden="true" className="size-3.5 shrink-0" />{label}</dt>
      <dd className="min-w-0 wrap-anywhere">{children}</dd>
    </div>
  )
}

function RuleFacts({ row, attack }: { row: RuleRow; attack: Attack | null }) {
  const { formatMoment, formatTick } = useTimeFormat()
  const { mitigation } = row
  const decision = mitigation.policy_decision
  const playbook = decision?.status === "recorded" ? decision.selection.playbook : null
  const isOver = row.state.group === "ended"

  return (
    <dl>
      <Fact icon={Zap} label="Rule">{ruleWords(mitigation)}</Fact>
      <Fact icon={Crosshair} label="Attack">{vectorName(mitigation.vector)}</Fact>
      {row.service || row.customer ? <Fact icon={Server} label="Service">{row.service ?? row.customer}{row.service && row.customer ? <span className="block text-muted-foreground">{row.customer}</span> : null}</Fact> : null}
      {attack ? <Fact icon={Radar} label="Reported by">{attack.detectors.join(", ")}<span className="block text-muted-foreground">Last report <Ago at={attack.last.ingested_at} /></span></Fact> : null}
      {playbook ? <Fact icon={NotebookText} label="Playbook"><Link href="/config" className="rounded-sm font-mono text-[13px] hover:underline">{playbook}</Link></Fact> : null}
      <Fact icon={CalendarPlus} label="Added">{formatMoment(mitigation.created_at)}</Fact>
      {!isOver && Date.parse(mitigation.updated_at) - row.start > 5_000 ? <Fact icon={RefreshCw} label="Last change"><Ago at={mitigation.updated_at} /></Fact> : null}
      <Fact icon={CalendarClock} label={isOver ? "Ended" : "Ends"}>
        {isOver
          ? formatMoment(row.end)
          : <><RuleEnd row={row} /><span className="block text-muted-foreground">{attack?.open ? `At ${formatTick(mitigation.expires_at)} if reports stop` : `At ${formatTick(mitigation.expires_at)}`}</span></>}
      </Fact>
    </dl>
  )
}

function Heading({ children, aside, level: Level = "h3" }: { children: ReactNode; aside?: ReactNode; level?: "h2" | "h3" }) {
  return <div className="mb-2 flex items-baseline justify-between gap-3"><Level className="font-medium">{children}</Level>{aside ? <span className="text-xs text-muted-foreground tabular-nums">{aside}</span> : null}</div>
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
          ? <p className="text-muted-foreground">The detectors sent no rate with their reports.</p>
          : attack.times.length < 2 ? <p className="text-muted-foreground">Too many reports to draw.</p>
          : <AttackChart attack={attack} color={COLOR} className="h-33" />}
        {coverage ? <p className="mt-2 text-xs text-pretty text-muted-foreground">{coverage}</p> : null}
      </section>
      <section aria-label="Latest reports">
        <Heading level={level} aside={rates.shortened ? `${attack.reports} loaded` : `${attack.reports} in the last hour`}>Latest reports</Heading>
        <ul>
          {attack.recent.map((event) => (
            <li key={event.event_id} className="flex h-8 items-center gap-3">
              <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full", event.action !== "ban" && "bg-muted-foreground")} style={event.action === "ban" ? { background: COLOR } : undefined} />
              <Link href={`/events?id=${encodeURIComponent(event.event_id)}`} className="truncate rounded-sm hover:underline">{event.source}</Link>
              <span className="whitespace-nowrap tabular-nums">{event.action === "unban" ? "Called it off" : event.bps !== null ? formatBps(event.bps) : event.pps !== null ? formatPps(event.pps) : "No rate"}</span>
              <span className="ml-auto text-muted-foreground"><Ago at={event.ingested_at} /></span>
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
  const { canWithdraw } = usePermissions()
  const now = useEverySecond((time) => Math.floor(time / 15_000) * 15_000)
  const [report, setReport] = useState<{ markdown: string | null; loading: boolean } | null>(null)

  const makeReport = async () => {
    setReport({ markdown: null, loading: true })
    const markdown = await getIncidentReport({ mitigation_id: mitigation.mitigation_id }).catch(() => null)
    setReport((current) => current && { markdown, loading: false })
  }

  return (
    <>
      {canWithdraw && canEnd(row) ? (
        <Button variant="outline" size="sm" className="text-destructive hover:text-destructive" onClick={(event) => withdraw(mitigation, event.currentTarget)}>
          Withdraw{hasKeys ? <Kbd aria-hidden="true" className="max-lg:hidden">W</Kbd> : null}
        </Button>
      ) : null}
      <ExtendLifetimeDialog mitigation={mitigation} now={now} onUpdated={onChanged} />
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

/** Reads the rule and the lists again after a change. */
export function useRefreshRule(id: string) {
  const { mutate } = useSWRConfig()

  return async () => {
    // An answer that is still on its way can be from before the change.
    invalidateMitigationRequestCache()
    await Promise.allSettled([mutate(["mitigation", id]), mutate("live-rules")])
  }
}

type TitleTag = "h2" | ComponentType<{ className?: string; children?: ReactNode }>

interface PanelProps {
  /** A dialog needs its own kind of title. */
  Title: TitleTag
  onClose: () => void
}

function PanelFrame({ Title, onClose, address, href, note, actions, children }: PanelProps & {
  address: ReactNode
  /** The page that has more, opened with Enter. */
  href: string
  note: string
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <div data-panel className="flex min-h-0 flex-1 flex-col">
      <div className="border-b px-5 pt-4 pb-4">
        <div className="flex items-start gap-1">
          <div className="min-w-0 flex-1">
            <Title className="font-mono text-base leading-6 font-medium wrap-anywhere">{address}</Title>
            <p className="text-muted-foreground">{note}</p>
          </div>
          <Button variant="ghost" size="icon-sm" nativeButton={false} role="link" aria-label="Open the full page" title="Open the full page (Enter)" render={<Link href={href} />} className="text-muted-foreground"><Maximize2 /></Button>
          <Button variant="ghost" size="icon-sm" aria-label="Close details" onClick={onClose} className="-mr-1.5 text-muted-foreground"><X /></Button>
        </div>
        {actions ? <div className="mt-3 flex flex-wrap gap-2 empty:hidden">{actions}</div> : null}
      </div>
      <div className="min-h-0 flex-1 space-y-6 overflow-y-auto overscroll-contain px-5 py-4">{children}</div>
    </div>
  )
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
  const { context } = useNowView()
  const { status, shortened } = useAttackRates(HOUR)

  // No reports of an attack are normal for a rule that was added by hand, but not when nobody could read them.
  const missing = status === "failed" ? "The reports could not be loaded. The page keeps trying." : shortened || status === "stale" ? "No report of it is loaded." : null
  const reports = attack ? <AttackReports attack={attack} level={isPage ? "h2" : undefined} /> : missing ? <p className="text-muted-foreground">{missing}</p> : null

  if (isPage) {
    return (
      <div className="grid gap-x-10 gap-y-6 rounded-xl bg-card p-5 ring-1 ring-foreground/10 lg:grid-cols-2">
        <div className="space-y-4"><StateText row={row} /><RuleFacts row={row} attack={attack} /></div>
        {reports ? <div className="space-y-6">{reports}</div> : null}
      </div>
    )
  }

  return (
    <>
      <StateText row={row} />
      <div className="flex flex-wrap gap-2 empty:hidden"><RuleTags mitigation={row.mitigation} /></div>
      <RuleFacts row={row} attack={attack} />
      {reports}
      <section aria-label="What is proven"><Heading>What is proven</Heading><Proof mitigation={row.mitigation} context={context} /></section>
    </>
  )
}

/** One rule beside a list, with all that its own page has. */
export function RulePanel({ row: listed, attack, Title, onClose }: PanelProps & { row: RuleRow; attack: Attack | null }) {
  // The list has the rule already; its own record is newer once it is read.
  const { data, error } = useMitigation(listed.id)
  const row = useRuleRow(data ?? listed.mitigation)
  const refresh = useRefreshRule(listed.id)
  const [isOpen, setOpen] = useState(false)
  const now = useEverySecond((time) => Math.floor(time / 15_000) * 15_000)
  const { mitigation } = row

  return (
    <PanelFrame
      Title={Title}
      onClose={onClose}
      address={row.address}
      href={`/mitigations/${listed.id}`}
      note={[vectorName(mitigation.vector), row.service ?? row.customer].filter(Boolean).join(" on ")}
      actions={<RuleActions row={row} onChanged={refresh} hasKeys />}
    >
      {error ? <RefreshFailureNotice /> : null}
      <RuleSummary row={row} attack={attack} />
      <div>
        <Button variant="outline" size="sm" aria-expanded={isOpen} onClick={() => setOpen(!isOpen)} className="w-full justify-between">
          Decision, history and full record<ChevronDown aria-hidden="true" className={cn("transition-transform", isOpen && "rotate-180")} />
        </Button>
        {isOpen ? <div className="pt-4"><RuleRecord mitigation={mitigation} now={now} refreshFailed={Boolean(error)} isPage={false} /></div> : null}
      </div>
      <Link href={mitigationTargetHref(mitigation)} className="flex w-fit items-center gap-2 rounded-sm text-muted-foreground hover:text-foreground"><History aria-hidden="true" className="size-3.5" />History of this address</Link>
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
      address={address}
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
      <Link href={history} className="flex w-fit items-center gap-2 rounded-sm text-muted-foreground hover:text-foreground"><History aria-hidden="true" className="size-3.5" />History of this address</Link>
    </PanelFrame>
  )
}
