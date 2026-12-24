"use client"

import { CalendarClock, CalendarPlus, Crosshair, Fingerprint, Gauge, Radar, ShieldCheck, Zap } from "lucide-react"
import Link from "next/link"
import { ConfidenceBar } from "@/components/dashboard/confidence-bar"
import { Fact, Heading, Id, PanelFrame, Statement, UnloadedPanel, type PanelProps } from "@/components/dashboard/details"
import { AddressLinks } from "@/components/dashboard/event-detail-panel"
import { StatusIcon } from "@/components/dashboard/rule-parts"
import { ErrorState, StaleState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Skeleton } from "@/components/ui/skeleton"
import { useConfigPlaybooks, useCorrelationConfig, useSignalGroupDetail } from "@/hooks/use-api"
import { useNames } from "@/hooks/use-overview"
import { apiErrorMessage, isNotFound, type CorrelationConfig, type SignalGroup, type SignalGroupDetailResponse } from "@/lib/api"
import { formatConfidence, isConfidence } from "@/lib/confidence"
import { controllerNow } from "@/lib/controller-clock"
import { resolveCorroborationRequirement, type CorroborationRequirement } from "@/lib/corroboration"
import { playbookHref } from "@/lib/playbook-words"
import { vectorName, type Tone } from "@/lib/rule-row"

// What the detectors reported together about one attack, for the list, the panel and the page.

/**
 * What came of the reports, not whether the attack goes on: a group closes as soon as it added a rule.
 * One without, open or closed, can have extended a rule that was there before, or a limit refused it.
 * With `isOld`, the attack could not be read again. Only one that has closed is still what it was.
 */
export function groupState({ status, corroboration_met: isMet }: Pick<SignalGroup, "status" | "corroboration_met">, isOld = false): { label: string; tone: Tone } {
  if (status === "resolved") return { label: "Rule added", tone: "muted" }

  if (status === "expired") return { label: "No new rule", tone: "muted" }

  if (isOld) return { label: "Out of date", tone: "warn" }

  return isMet ? { label: "No new rule yet", tone: "muted" } : { label: "Waits for reports", tone: "warn" }
}

const detectors = (count: number) => `${count} detector${count === 1 ? "" : "s"}`

/** What is missing, or was when the group closed. Two numbers that look the same get more digits. */
function shortfall(group: SignalGroup, { minSources, confidenceThreshold }: Extract<CorroborationRequirement, { kind: "known" }>): string {
  const isOpen = group.status === "open" && Date.parse(group.window_expires_at) > controllerNow()
  const isAlone = group.source_count < minSources
  const isUnsure = group.derived_confidence < confidenceThreshold
  let digits = 2

  while (isUnsure && digits < 6 && group.derived_confidence.toFixed(digits) === confidenceThreshold.toFixed(digits)) digits += 1
  const [confidence, threshold] = [group.derived_confidence.toFixed(digits), confidenceThreshold.toFixed(digits)]

  if (isOpen) {
    const lines = [
      isAlone ? `Waiting for ${minSources - group.source_count} more detector${minSources - group.source_count === 1 ? "" : "s"}.` : "",
      isUnsure ? `Confidence ${confidence} is below the ${threshold} this playbook needs.` : "",
    ].filter(Boolean)

    return lines.join(" ") || "Both requirements look met. It is judged again with the next report."
  }

  if (isAlone) return `It closed with ${group.source_count} of the ${detectors(minSources)}${isUnsure ? ` and confidence ${confidence} below the ${threshold}` : ""} this playbook needs now.`

  return isUnsure
    ? `It closed with confidence ${confidence} below the ${threshold} this playbook needs now.`
    : `It closed with ${detectors(group.source_count)} and confidence ${confidence}, meeting what this playbook needs now.`
}

/** What the playbook of the group needs, which can have changed since the group was made. */
function useRequirement(group: SignalGroup): { requirement: CorroborationRequirement; config: CorrelationConfig | undefined } {
  const { data: correlation, error: correlationError } = useCorrelationConfig()
  const { data: playbooks, error: playbooksError } = useConfigPlaybooks()
  const config = correlationError ? undefined : correlation?.config

  return { config, requirement: resolveCorroborationRequirement({ playbookName: group.playbook_name, playbooks: playbooksError ? undefined : playbooks?.playbooks, correlationConfig: config }) }
}

function GroupStatement({ group, requirement, isOld }: { group: SignalGroup; requirement: CorroborationRequirement; isOld: boolean }) {
  if (isOld && group.status === "open") {
    return <Statement icon={<StatusIcon tone="warn" className="mt-0.5" />} lead="Out of date" rest={`When it was last read, ${group.corroboration_met ? "enough detectors agreed" : "there was not enough evidence yet"}.`} />
  }

  const [tone, lead, rest]: [Tone, string, string] = group.corroboration_met
    ? ["ok", "Enough detectors agree", requirement.kind === "known" ? `${group.source_count} reported it, and ${requirement.minSources} ${requirement.minSources === 1 ? "is" : "are"} needed.` : `${detectors(group.source_count)} reported it.`]
    : requirement.kind === "correlation_off"
      ? ["muted", "No second detector is needed", "Correlation is off, so reports are not held for a second detector."]
      : [group.status === "open" ? "warn" : "muted", group.status === "open" ? "Not enough evidence yet" : "There was not enough evidence", requirement.kind === "known" ? shortfall(group, requirement) : "What it needs is not known."]

  return <Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={lead} rest={rest} />
}

function noRule({ status, corroboration_met: isMet }: SignalGroup): string {
  // Reports can also extend a rule that was there before, which the attack does not link to.
  if (isMet || status === "resolved") return "None is linked to this attack. The address can have one from before."

  return status === "expired" ? "The time for more reports ended before enough detectors agreed." : "Limits and the rules that are there decide too, also when enough detectors agree."
}

function GroupFacts({ group, requirement, config }: { group: SignalGroupDetailResponse; requirement: CorroborationRequirement; config: CorrelationConfig | undefined }) {
  const { formatTime } = useTimeFormat()
  const needed = (value: string) => (requirement.kind === "known" ? value : requirement.kind === "correlation_off" ? "Not applied" : "Unknown")
  const halfLife = config?.confidence_decay_half_life_seconds

  return (
    <dl>
      <Fact icon={Zap} label="Rule">
        {group.mitigation_id
          ? <><Link href={`/mitigations/${group.mitigation_id}`} className="rounded-sm font-mono text-xs leading-5 underline underline-offset-4">{group.mitigation_id}</Link><span className="block text-muted-foreground">Open it for its state now.</span></>
          : <>No linked rule<span className="block text-muted-foreground">{noRule(group)}</span></>}
      </Fact>
      <Fact icon={Crosshair} label="Attack">{vectorName(group.vector)}</Fact>
      <Fact icon={Radar} label="Detectors">{group.source_count}<span className="block text-muted-foreground">Needed: {needed(requirement.kind === "known" ? String(requirement.minSources) : "")}</span></Fact>
      <Fact icon={Gauge} label="Confidence">
        <ConfidenceBar value={group.derived_confidence} />
        <span className="block text-muted-foreground">Needed: {needed(requirement.kind === "known" ? formatConfidence(requirement.confidenceThreshold) : "")}</span>
        {halfLife && halfLife > 0 ? <span className="block text-muted-foreground">Older reports count less: half after {halfLife} seconds.</span> : null}
      </Fact>
      {group.playbook_name ? <Fact icon={ShieldCheck} label="Playbook"><Link href={playbookHref(group.playbook_name)} className="rounded-sm font-mono text-[0.8125rem] hover:underline">{group.playbook_name}</Link></Fact> : null}
      <Fact icon={CalendarPlus} label="First report"><time dateTime={group.created_at} className="tabular-nums">{formatTime(group.created_at)}</time></Fact>
      <Fact icon={CalendarClock} label={group.status === "open" ? "Waits until" : "Waited until"}><time dateTime={group.window_expires_at} className="tabular-nums">{formatTime(group.window_expires_at)}</time></Fact>
      <Fact icon={Fingerprint} label="Attack ID"><Id name="the attack ID">{group.group_id}</Id></Fact>
    </dl>
  )
}

/** Without a time a report is last, since nobody knows where it belongs. */
const receivedAt = (time: string | null | undefined) => (time ? Date.parse(time) : Number.POSITIVE_INFINITY)

function GroupReports({ group, level }: { group: SignalGroupDetailResponse; level?: "h2" }) {
  const { formatTime } = useTimeFormat()
  const events = group.events.toSorted((a, b) => receivedAt(a.ingested_at) - receivedAt(b.ingested_at))
  const weight = events.reduce((sum, event) => sum + event.source_weight, 0)

  // The share of the confidence that a report brings, before its age counts.
  const shareOf = (confidence: number | null, own: number) => (isConfidence(confidence) ? (weight === 0 ? 0 : (confidence * own) / weight) : confidence === null ? null : Number.NaN)

  return (
    <section aria-label="Reports">
      <Heading level={level} aside={`${events.length} report${events.length === 1 ? "" : "s"}`}>Reports of this attack</Heading>
      {events.length === 0 ? <p className="text-muted-foreground">No report of it is recorded.</p> : (
        <div className="@container">
          <table className="w-full">
            <thead>
              <tr className="h-8 text-xs text-muted-foreground">
                <th scope="col" className="pr-2 text-left font-normal">Detector</th>
                <th scope="col" className="px-2 text-right font-normal @max-sm:hidden">Reported</th>
                <th scope="col" className="px-2 text-right font-normal @max-sm:hidden">Weight</th>
                <th scope="col" className="pl-2 text-right font-normal">Adds</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.event_id} className="border-t align-top">
                  <td className="py-2 pr-2">
                    <Link href={`/events?id=${encodeURIComponent(event.event_id)}`} className="rounded-sm font-medium wrap-anywhere hover:underline"><bdi>{event.source ?? "Unknown detector"}</bdi></Link>
                    <span className="block text-xs text-muted-foreground tabular-nums">{event.ingested_at ? <time dateTime={event.ingested_at}>{formatTime(event.ingested_at)}</time> : "Time not known"}</span>
                    {event.is_corroborating ? <span className="block text-xs text-muted-foreground">Only confirms; it adds no rule alone.</span> : null}
                    <span className="block text-xs text-muted-foreground tabular-nums @sm:hidden">{formatConfidence(event.confidence)} × weight {event.source_weight.toFixed(1)}</span>
                  </td>
                  <td className="px-2 py-2 text-right tabular-nums @max-sm:hidden">{formatConfidence(event.confidence)}</td>
                  <td className="px-2 py-2 text-right tabular-nums @max-sm:hidden">{event.source_weight.toFixed(1)}</td>
                  <td className="py-2 pl-2 text-right tabular-nums">{formatConfidence(shareOf(event.confidence, event.source_weight))}</td>
                </tr>
              ))}
            </tbody>
            <tfoot>
              <tr className="border-t font-medium">
                <th scope="row" className="py-2 pr-2 text-left font-medium">Confidence</th>
                <td className="@max-sm:hidden" />
                <td className="px-2 py-2 text-right tabular-nums @max-sm:hidden">{weight.toFixed(1)}</td>
                <td className="py-2 pl-2 text-right tabular-nums">{formatConfidence(group.derived_confidence)}</td>
              </tr>
            </tfoot>
          </table>
        </div>
      )}
    </section>
  )
}

/** State, facts and reports. On its page they stand side by side, as those of a rule do. */
export function GroupSummary({ group, isOld, isPage = false }: { group: SignalGroupDetailResponse; isOld: boolean; isPage?: boolean }) {
  const { requirement, config } = useRequirement(group)

  if (isPage) {
    return (
      <div className="grid gap-x-10 gap-y-6 rounded-xl bg-card p-5 ring-1 ring-foreground/10 lg:grid-cols-2">
        <div className="space-y-4"><GroupStatement group={group} requirement={requirement} isOld={isOld} /><GroupFacts group={group} requirement={requirement} config={config} /></div>
        <GroupReports group={group} level="h2" />
      </div>
    )
  }

  return (
    <>
      <GroupStatement group={group} requirement={requirement} isOld={isOld} />
      <GroupFacts group={group} requirement={requirement} config={config} />
      <GroupReports group={group} />
    </>
  )
}

/** A group beside the list. The list has no reports and no rule, so they are read here. */
export function GroupPanel({ group, id, ...props }: PanelProps & { group: SignalGroup | undefined; id: string }) {
  const { data, error, isOld, mutate } = useSignalGroupDetail(id)
  const known = data ?? group
  const names = useNames()

  if (!known) {
    const isMissing = Boolean(error && isNotFound(error))

    return <UnloadedPanel {...props} name="attack" id={id} error={isMissing ? undefined : error} onRetry={() => { void mutate() }} isMissing={isMissing} missing="It may be older than what is kept." />
  }

  return (
    <PanelFrame {...props} title={known.victim_ip} href={`/correlation/groups/${known.group_id}`} note={[vectorName(known.vector), names.byAddress.get(known.victim_ip)?.service].filter(Boolean).join(" on ")}>
      {data && error ? <StaleState title="This attack could not be read again." readAt={null} onRetry={() => { void mutate() }} /> : null}
      {data ? <GroupSummary group={data} isOld={isOld} /> : error ? <ErrorState title="The reports of this attack could not be loaded" detail={apiErrorMessage(error)} onRetry={() => { void mutate() }} />
        : <div role="status" aria-label="Loading the attack" className="space-y-3"><Skeleton className="h-10" /><Skeleton className="h-40" /></div>}
      <AddressLinks address={known.victim_ip} />
    </PanelFrame>
  )
}
