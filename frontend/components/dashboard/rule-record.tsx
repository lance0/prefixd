"use client"

import { useState } from "react"
import Link from "next/link"
import { AlertTriangle, Check, CheckCircle2, Copy, Terminal } from "lucide-react"
import { ActionBadge } from "@/components/dashboard/action-badge"
import { ConfidenceBar } from "@/components/dashboard/confidence-bar"
import { DecisionCard } from "@/components/dashboard/decision-card"
import { EvidenceLadder, useLadderSpeakerEvidence } from "@/components/dashboard/evidence-ladder"
import { ExportEvidenceCard } from "@/components/dashboard/export-evidence"
import { Field, FieldList } from "@/components/dashboard/field"
import { describeMatch, FlowSpecPreview, formatFlowSpecRule, tcpFlagsLabel } from "@/components/dashboard/flowspec-preview"
import { MitigationTimeline } from "@/components/dashboard/mitigation-timeline"
import { ErrorState } from "@/components/dashboard/states"
import { StatusBadge } from "@/components/dashboard/status-badge"
import { StatusPill, Tag } from "@/components/dashboard/status-pill"
import { WithdrawalPendingCard, WithdrawalPendingPill } from "@/components/dashboard/withdrawal-pending"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { toast } from "@/components/ui/toast"
import { useConfigInventory, useMitigations, useSignalGroupDetail } from "@/hooks/use-api"
import { formatRoutingScope, type Mitigation } from "@/lib/api"
import { copyText } from "@/lib/clipboard"
import { formatConfidence } from "@/lib/confidence"
import { formatBps } from "@/lib/format"
import { cn } from "@/lib/utils"

function protocolName(proto: number | null): string {
  if (proto === null) return "any"

  switch (proto) {
    case 1: return "ICMP"
    case 6: return "TCP"
    case 17: return "UDP"
    default: return `${proto}`
  }
}

/** The saved blackhole route (ADR 027): the frozen next hop and communities, not router state. */
function BlackholeRouteCard({ mitigation }: { mitigation: Mitigation }) {
  const route = mitigation.blackhole

  return (
    <Card data-testid="blackhole-card">
      <CardHeader>
        <CardTitle>Blackhole route</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p role="note" className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <span>
            All traffic to <span className="font-mono">{mitigation.victim_ip}</span> is dropped, including legitimate traffic.
            This is the route prefixd saved; router enforcement depends on the router&apos;s blackhole policy and is not verified here.
          </span>
        </p>
        <FieldList className="grid-cols-1 sm:grid-cols-3">
          <Field label="Host prefix"><span className="font-mono">{mitigation.dst_prefix}</span></Field>
          <Field label="Next hop"><span className="font-mono">{route?.next_hop ?? "unknown"}</span></Field>
          <Field label="Communities"><span className="font-mono">{route?.communities.join(" ") || "unknown"}</span></Field>
          {route && route.large_communities.length > 0 && (
            <Field label="Large communities" className="sm:col-span-3"><span className="font-mono">{route.large_communities.join(" ")}</span></Field>
          )}
        </FieldList>
      </CardContent>
    </Card>
  )
}

export function RefreshFailureNotice({ message = "Could not refresh. This information may be out of date." }: { message?: string }) {
  return <p role="alert" className="text-destructive">{message}</p>
}

/** The rule as routers get it, to read and to copy. */
function FlowSpecCard({ mitigation }: { mitigation: Mitigation }) {
  const [copied, setCopied] = useState<string | null>(null)

  const copyToClipboard = async (text: string, field: string) => {
    if (!(await copyText(text))) {
      toast.error("Copy failed — clipboard unavailable", { subject: "copy" })

      return
    }

    setCopied(field)
    setTimeout(() => setCopied(null), 2000)
  }

  return (
    <Card>
      <CardHeader className="flex flex-wrap items-center justify-between gap-2">
        <CardTitle>FlowSpec rule</CardTitle>
        <div className="flex items-center gap-1">
          <Button
            variant="ghost"
            size="sm"
            className="h-8 px-2"
            onClick={() => copyToClipboard(formatFlowSpecRule(mitigation), "flowspec")}
          >
            {copied === "flowspec" ? <Check className="size-3.5 text-success" aria-hidden="true" /> : <Terminal className="size-3.5" aria-hidden="true" />}
            Copy rule
          </Button>
          <Button
            variant="ghost"
            size="sm"
            className="h-8 px-2"
            onClick={() => copyToClipboard(JSON.stringify(mitigation, null, 2), "rule")}
          >
            {copied === "rule" ? <Check className="size-3.5 text-success" aria-hidden="true" /> : <Copy className="size-3.5" aria-hidden="true" />}
            Copy JSON
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <FlowSpecPreview {...mitigation} />
        <p className="text-sm">
          <span className="text-muted-foreground">Matches </span>
          <span className="font-medium">{describeMatch(mitigation)}</span>
          <span className="text-muted-foreground"> → </span>
          <span className="font-mono">{mitigation.victim_ip}</span>
        </p>
        {mitigation.victim_ip.includes("/") && (
          <p className="text-xs text-muted-foreground">
            This mitigation and its report use the exact destination. Events and mitigations for individual addresses inside it are not aggregated.
          </p>
        )}
        <FieldList className="grid-cols-2 sm:grid-cols-4">
          <Field label="Routing scope"><span className="break-words font-mono">{formatRoutingScope(mitigation.vpn_scope)}</span></Field>
          <Field label="Destination prefix"><span className="font-mono">{mitigation.dst_prefix || "any"}</span></Field>
          <Field label="Protocol">{protocolName(mitigation.protocol)}</Field>
          <Field label="Destination ports"><span className="font-mono">{mitigation.dst_ports.length > 0 ? mitigation.dst_ports.join(", ") : "any"}</span></Field>
          {mitigation.src_prefix ? (
            <Field label="Source prefix"><span className="font-mono break-all">{mitigation.src_prefix}</span></Field>
          ) : null}
          {mitigation.src_ports?.length ? (
            <Field label="Source ports"><span className="font-mono">{mitigation.src_ports.join(", ")}</span></Field>
          ) : null}
          {mitigation.tcp_flags ? (
            <Field label="TCP flags"><span className="font-mono">{tcpFlagsLabel(mitigation.tcp_flags)}</span></Field>
          ) : null}
          {mitigation.fragment === "non_first" ? (
            <Field label="Fragments">non-first fragments only</Field>
          ) : null}
          {mitigation.packet_length ? (
            <Field label="Packet length">
              <span className="tabular-nums">{mitigation.packet_length.min}–{mitigation.packet_length.max} bytes</span>
            </Field>
          ) : null}
          <Field label="Action applied">
            <span className="font-medium">{mitigation.action_type === "discard" ? "discard" : mitigation.action_type === "mark" ? `mark DSCP ${mitigation.dscp ?? "unavailable"}` : `rate-limit ${formatBps(mitigation.rate_bps)}`}</span>
          </Field>
        </FieldList>
      </CardContent>
    </Card>
  )
}

/** Rules that one event produced share its ID (ADR 028). */
function SiblingRules({ mitigation, now }: { mitigation: Mitigation; now: number }) {
  const { data: victimMitigations, error: victimMitigationsError } = useMitigations({ victim_ip: mitigation.victim_ip, limit: 100 })

  const siblings = (victimMitigations?.mitigations ?? []).filter(
    (other) => other.triggering_event_id === mitigation.triggering_event_id && other.mitigation_id !== mitigation.mitigation_id,
  )

  if (siblings.length === 0 && !victimMitigationsError) return null

  return (
    <Card data-testid="sibling-rules">
      <CardHeader>
        <CardTitle>Other rules from this event</CardTitle>
      </CardHeader>
      <CardContent>
        {victimMitigationsError && (
          <div className={siblings.length > 0 ? "mb-3" : undefined}>
            <RefreshFailureNotice
              message={victimMitigations ? undefined : "Could not load the other rules from this event."}
            />
          </div>
        )}
        {siblings.length > 0 && (
          <>
            <ul className="space-y-2">
              {siblings.map((sibling) => (
                <li key={sibling.mitigation_id} className="flex flex-wrap items-center gap-2 text-sm">
                  <StatusBadge status={sibling.status} />
                  <WithdrawalPendingPill pending={sibling.withdrawal_pending} now={now} />
                  <ActionBadge actionType={sibling.action_type} rateBps={sibling.rate_bps} dscp={sibling.dscp} />
                  <Link href={`/mitigations/${sibling.mitigation_id}`} className="min-w-0 break-words rounded-sm hover:underline">
                    {describeMatch(sibling)}
                  </Link>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-xs text-muted-foreground">Each rule is withdrawn on its own.</p>
          </>
        )}
      </CardContent>
    </Card>
  )
}

/** The attack that several detectors reported together, as it is now. */
function SignalGroupCard({ mitigation }: { mitigation: Mitigation }) {
  const decision = mitigation.policy_decision
  const legacyGroup = decision ? null : mitigation.correlation
  const snapshot = decision?.status === "recorded" ? decision.correlation : null
  const groupId = snapshot?.status === "recorded" ? snapshot.signal_group_id : legacyGroup?.signal_group_id
  const { data: signalGroupDetail, error: signalGroupError, isLoading: isSignalGroupLoading, mutate: mutateSignalGroup } = useSignalGroupDetail(groupId ?? null)

  if (!groupId) return null

  return (
    <Card data-testid="correlation-card">
      <CardHeader className="flex flex-wrap items-center justify-between gap-2">
        <CardTitle>Current signal group</CardTitle>
        {legacyGroup && (legacyGroup.corroboration_met ? (
          <StatusPill tone="success" icon={<CheckCircle2 aria-hidden="true" />}>Corroborated</StatusPill>
        ) : (
          <StatusPill tone="warning" icon={<AlertTriangle aria-hidden="true" />}>Pending</StatusPill>
        ))}
      </CardHeader>
      <CardContent className="space-y-4">
        {legacyGroup && <FieldList>
          <Field label="Signal group">
            <Link
              href={`/correlation/groups/${groupId}`}
              className="break-all rounded-sm font-mono hover:underline"
            >
              {groupId}
            </Link>
          </Field>
          <Field label="Derived confidence">
            <ConfidenceBar value={legacyGroup.derived_confidence} />
          </Field>
          <Field label="Sources" className="sm:col-span-2">
            <span className="flex flex-wrap items-center gap-2">
              <span className="tabular-nums">{legacyGroup.source_count} source{legacyGroup.source_count !== 1 ? "s" : ""}</span>
              {legacyGroup.contributing_sources?.map((source) => (
                <Tag key={source}>{source}</Tag>
              ))}
            </span>
          </Field>
        </FieldList>}

        {isSignalGroupLoading && !signalGroupError ? (
          <div className="space-y-2">
            <p className="text-xs text-muted-foreground">Contributing sources</p>
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-3/4" />
          </div>
        ) : signalGroupError && !signalGroupDetail ? (
          <div className="rounded-md border">
            <ErrorState
              title="Unable to load contributing sources"
              detail="Retry, or open the signal group."
              onRetry={() => { void mutateSignalGroup() }}
            />
          </div>
        ) : signalGroupDetail?.events && signalGroupDetail.events.length > 0 ? (
          <div>
            <p className="mb-2 text-xs text-muted-foreground">Contributing sources</p>
            <div className="overflow-hidden rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead>Source</TableHead>
                    <TableHead className="text-right">Confidence</TableHead>
                    <TableHead className="text-right">Weight</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {signalGroupDetail.events.map((event) => (
                    <TableRow key={event.event_id}>
                      <TableCell>{event.source}</TableCell>
                      <TableCell numeric>{formatConfidence(event.confidence)}</TableCell>
                      <TableCell numeric>{event.source_weight.toFixed(1)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </div>
        ) : <p className="text-sm text-muted-foreground">No group events available.</p>}
      </CardContent>
    </Card>
  )
}

function CustomerCard({ mitigation }: { mitigation: Mitigation }) {
  const { data: inventory } = useConfigInventory()
  const customer = inventory?.customers.find(({ customer_id }) => customer_id === mitigation.customer_id)
  const service = customer?.services.find(({ service_id }) => service_id === mitigation.service_id)

  return (
    <Card>
      <CardHeader>
        <CardTitle>Customer</CardTitle>
      </CardHeader>
      <CardContent>
        {customer ? (
          <FieldList className="sm:grid-cols-1">
            <Field label="Customer">
              <span className="font-medium">{customer.name}</span>
              <span className="block font-mono text-xs text-muted-foreground">{customer.customer_id}</span>
            </Field>
            {service && (
              <Field label="Service affected">
                <span className="font-medium">{service.name}</span>
                <span className="block font-mono text-xs text-muted-foreground">{service.service_id}</span>
              </Field>
            )}
            <Field label="Policy profile"><Tag>{customer.policy_profile}</Tag></Field>
          </FieldList>
        ) : (
          <p className="text-sm text-muted-foreground">No customer context found in inventory.</p>
        )}
      </CardContent>
    </Card>
  )
}

function MetadataCard({ mitigation }: { mitigation: Mitigation }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Metadata</CardTitle>
      </CardHeader>
      <CardContent>
        <FieldList className="sm:grid-cols-1">
          <Field label="Mitigation ID"><span className="break-all font-mono text-xs">{mitigation.mitigation_id}</span></Field>
          <Field label="Scope hash"><span className="break-all font-mono text-xs">{mitigation.scope_hash}</span></Field>
          <Field label="Triggering event">
            <Link
              href={`/events?id=${encodeURIComponent(String(mitigation.triggering_event_id))}`}
              className="break-all rounded-sm font-mono text-xs hover:underline"
            >
              {mitigation.triggering_event_id}
            </Link>
          </Field>
          {mitigation.last_event_id !== mitigation.triggering_event_id && (
            <Field label="Last event (TTL extension)">
              <Link
                href={`/events?id=${encodeURIComponent(String(mitigation.last_event_id))}`}
                className="break-all rounded-sm font-mono text-xs hover:underline"
              >
                {mitigation.last_event_id}
              </Link>
            </Field>
          )}
          {mitigation.reason && (
            <Field label="Lifecycle reason"><span className="text-pretty">{mitigation.reason}</span></Field>
          )}
        </FieldList>
      </CardContent>
    </Card>
  )
}

interface RuleRecordProps {
  mitigation: Mitigation
  now: number
  /** The rule on screen is from before the last failed read. */
  refreshFailed: boolean
  /** Two columns on the page of a rule, one in the panel. */
  isPage: boolean
}

/** Everything that is stored about one rule. It loads its parts when it is shown. */
export function RuleRecord({ mitigation, now, refreshFailed, isPage }: RuleRecordProps) {
  const { speaker, controllerPop } = useLadderSpeakerEvidence([mitigation])

  return (
    <div className={cn("grid gap-6", isPage && "lg:grid-cols-3")}>
      <div className={cn("min-w-0 space-y-6", isPage && "lg:col-span-2")}>
        <DecisionCard mitigation={mitigation} />
        <EvidenceLadder mitigation={mitigation} speaker={speaker} controllerPop={controllerPop} refreshFailed={refreshFailed} />
        {mitigation.export_evidence ? <ExportEvidenceCard evidence={mitigation.export_evidence} now={now} kind={mitigation.action_type === "blackhole" ? "blackhole" : "flowspec"} /> : null}
        {mitigation.action_type === "blackhole" ? <BlackholeRouteCard mitigation={mitigation} /> : <FlowSpecCard mitigation={mitigation} />}
        <SiblingRules mitigation={mitigation} now={now} />
        <SignalGroupCard mitigation={mitigation} />
      </div>
      <div className="min-w-0 space-y-6">
        <WithdrawalPendingCard pending={mitigation.withdrawal_pending} now={now} />
        <MitigationTimeline mitigation={mitigation} now={now} />
        <CustomerCard mitigation={mitigation} />
        <MetadataCard mitigation={mitigation} />
      </div>
    </div>
  )
}
