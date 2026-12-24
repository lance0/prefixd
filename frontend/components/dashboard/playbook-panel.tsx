"use client"

import type { ReactNode } from "react"
import { Building2, CircleDashed, Clock, Crosshair, Eye, Gauge, ListTree, Network, Radar, ScrollText, Server, Shield, Users, Zap } from "lucide-react"
import { Fact, Heading, MoreLink, PanelFrame, Statement, type PanelProps } from "@/components/dashboard/details"
import { inventoryMismatch } from "@/components/dashboard/playbook-match"
import { PlaybookObserved } from "@/components/dashboard/playbook-observed"
import { StatusIcon } from "@/components/dashboard/rule-parts"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { useNames } from "@/hooks/use-overview"
import { usePermissions } from "@/hooks/use-permissions"
import type { ConfigPlaybook, PlaybookStep } from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { resolveCorroborationRequirement } from "@/lib/corroboration"
import { playbookMode } from "@/lib/playbook-mode"
import { partWords, secondsWords, sizeWords, stepWords, thenWords } from "@/lib/playbook-words"
import { vectorName } from "@/lib/rule-row"

function Exact({ children }: { children: ReactNode }) {
  return <span className="block text-xs text-muted-foreground tabular-nums">{children}</span>
}

/** Which reports it answers, and what else a rule needs. Only what is set, because the rest is any. */
function AnswerFacts({ playbook }: { playbook: ConfigPlaybook }) {
  const { match, unban_hold_seconds: hold } = playbook
  const { byId } = useNames()
  const { data: inventory } = useConfigInventory()
  const { customer_id: customer, service_id: service, min_bps: bps, min_pps: pps } = match
  const id = (value: string, name: string | undefined) => <>{name ?? <span className="font-mono text-[0.8125rem]">{value}</span>}{name && name !== value ? <Exact><span className="font-mono">{value}</span></Exact> : null}</>

  return (
    <section aria-label="When it answers">
      <Heading>When it answers</Heading>
      <dl>
        <Fact icon={Crosshair} label="Attack">{vectorName(match.vector)}</Fact>
        <Fact icon={Gauge} label="Size">
          {sizeWords(match)?.replace(/^of /, "") ?? "Any"}
          {bps === undefined ? null : <Exact>{bps.toLocaleString("en-US")} bps</Exact>}
          {pps === undefined ? null : <Exact>{pps.toLocaleString("en-US")} pps</Exact>}
        </Fact>
        {match.scope === "prefix" ? <Fact icon={Network} label="Target">A whole network, not one address</Fact> : null}
        {match.source ? <Fact icon={Radar} label="Detector"><bdi>{match.source}</bdi></Fact> : null}
        {customer ? <Fact icon={Building2} label="Customer">{id(customer, byId.get(customer))}</Fact> : null}
        {service ? <Fact icon={Server} label="Service">{id(service, byId.get(`${customer} ${service}`))}</Fact> : null}
        {match.require_top_ports ? <Fact icon={ListTree} label="Ports">Only reports that name destination ports</Fact> : null}
        <NeedsFact playbook={playbook} />
        {hold == null ? null : <Fact icon={Clock} label="Hold">{hold === 0 ? "Off for this playbook" : `If the attack ends, its rule stays for ${secondsWords(hold)} after the last report, but not past its own time`}</Fact>}
      </dl>
      {inventory && inventoryMismatch(match, inventory.customers) ? <p className="mt-1.5 text-pretty text-warning">The inventory has no such customer or service, so it matches nothing.</p> : null}
    </section>
  )
}

function Step({ step, index }: { step: PlaybookStep; index: number }) {
  const { rules, require_confidence_at_least: confidence, require_persistence_seconds: persistence } = step
  const words = stepWords(step)

  const conditions = [
    ...(confidence == null ? [] : [`confidence of ${formatConfidence(confidence)} or more`]),
    ...(persistence == null ? [] : [`${secondsWords(persistence)} of attack`]),
  ]

  return (
    <li className="flex gap-3 py-1.5">
      <span aria-hidden="true" className="w-3.5 shrink-0 text-center text-muted-foreground tabular-nums">{index + 1}</span>
      <div className="min-w-0 text-pretty">
        <p className={index > 0 ? "text-muted-foreground" : undefined}>
          {rules?.length ? `${rules.length} ${rules.length === 1 ? "rule" : "rules"}` : `${words.charAt(0).toUpperCase()}${words.slice(1)}`} for {secondsWords(step.ttl_seconds)}
        </p>
        {rules?.length ? <ul className="mt-1 space-y-1 text-muted-foreground">{rules.map((rule, part) => <li key={part} className="wrap-anywhere">{partWords(rule)}</li>)}</ul> : null}
        {step.rate_bps && step.rate_bps >= 1000 ? <Exact>{step.rate_bps.toLocaleString("en-US")} bps</Exact> : null}
        {conditions.length > 0 ? <p className="text-muted-foreground">Needs {conditions.join(" and ")}</p> : null}
        {index > 0 ? <p className="font-medium text-warning">Not used today</p> : null}
      </div>
    </li>
  )
}

/** What has to be true besides the match before there is a rule. */
function NeedsFact({ playbook }: { playbook: ConfigPlaybook }) {
  const { data, error } = useCorrelationConfig()
  const { correlation } = playbook
  const isOwn = correlation?.min_sources != null || correlation?.confidence_threshold != null

  const halfLife = correlation?.confidence_decay_half_life_seconds ?? data?.config.confidence_decay_half_life_seconds

  // The same rule as for an attack, which an observing playbook never has.
  const needs = resolveCorroborationRequirement({ playbookName: playbook.name, playbooks: [{ ...playbook, mode: "enforce" }], correlationConfig: error ? undefined : data?.config })

  return (
    <Fact icon={Users} label="Needs">
      {needs.kind === "known" ? (
        <>{needs.minSources === 1 ? "One detector" : `${needs.minSources} detectors`}{needs.confidenceThreshold > 0 ? ` and ${formatConfidence(needs.confidenceThreshold)} confidence` : ""}<span className="block text-muted-foreground">{isOwn ? "Set for this playbook" : "As set for all detectors"}</span></>
      ) : needs.kind === "correlation_off" ? <>One report<span className="block text-muted-foreground">Correlation is off{isOwn ? ", so its own setting does nothing" : ""}</span></>
        : <span className="text-muted-foreground">Not known{isOwn ? ". It has its own setting" : ""}</span>}
      {needs.kind === "known" && halfLife ? <span className="block text-muted-foreground">Older reports count less: half after {secondsWords(halfLife)}</span> : null}
    </Fact>
  )
}

interface PlaybookPanelProps extends PanelProps {
  playbook: ConfigPlaybook
  /** Its place, from 0. */
  index: number
  total: number
  actions?: ReactNode
  /** It differs from what the controller uses. */
  isDraft?: boolean
  /** The controller has it, and it observes there. */
  isObserving: boolean
}

export function PlaybookPanel({ playbook, index, total, actions, isDraft = false, isObserving, ...props }: PlaybookPanelProps) {
  const { isOperator } = usePermissions()
  const { match, steps, name } = playbook
  const vector = encodeURIComponent(match.vector)
  const attack = /^[A-Z]{2}/.test(vectorName(match.vector)) ? vectorName(match.vector) : vectorName(match.vector).toLowerCase()
  const observes = playbookMode(playbook) === "observe"
  const rate = steps[0]?.rate_bps

  return (
    <PanelFrame {...props} title={name || "No name"} isAddress={name !== ""} note={`Number ${index + 1} of ${total}`} actions={actions}>
      <Statement
        icon={observes ? <Eye aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warning" /> : <Zap aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />}
        lead={thenWords(playbook)}
        rest={<>{steps.length === 1 && rate ? <Exact>{rate.toLocaleString("en-US")} bps</Exact> : null}{observes ? "It only observes, so it makes no rules. Playbooks below it can still answer." : "When it answers a report, the playbooks below it are not asked."}</>}
      />
      {isDraft ? <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead="Not saved yet" rest="The controller still uses the playbooks that it loaded." /> : null}
      <AnswerFacts playbook={playbook} />
      {steps.length > 1 || steps[0]?.rules?.length ? <section aria-label="What it does">
        <Heading>{observes ? "What it would do" : "What it does"}</Heading>
        <ol>{steps.map((step, place) => <Step key={place} step={step} index={place} />)}</ol>
        {steps.length > 1 ? <p className="mb-1.5 text-pretty text-muted-foreground">prefixd runs only the first step. The others are kept, but never happen.</p> : null}
      </section> : null}
      {isObserving ? <PlaybookObserved key={name} name={name} /> : null}
      <nav aria-label="More about this playbook" className="space-y-1.5">
        <MoreLink icon={Radar} href={`/events?vector=${vector}${match.source ? `&source=${encodeURIComponent(match.source)}` : ""}`}>Reports of {attack}{match.source ? ` by ${match.source}` : ""}</MoreLink>
        <MoreLink icon={Shield} href={`/mitigations?status=all&q=${vector}`}>Rules for {attack}</MoreLink>
        {isOperator ? <MoreLink icon={ScrollText} href="/audit-log?action=update_playbooks">Changes to the playbooks</MoreLink> : null}
      </nav>
    </PanelFrame>
  )
}

/** For a name from a link that no playbook has. */
export function NoPlaybookPanel({ name, ...props }: PanelProps & { name: string }) {
  return (
    <PanelFrame {...props} title={name} note="Playbook">
      <Statement icon={<CircleDashed aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead="There is no playbook with this name now" rest="It may have been renamed or removed. Rules that it made keep its name." />
    </PanelFrame>
  )
}
