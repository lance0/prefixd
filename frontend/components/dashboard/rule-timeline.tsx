"use client"

import { Fragment, type ReactNode } from "react"
import Link from "next/link"
import { ActorBadge } from "@/components/dashboard/actor-badge"
import { Heading } from "@/components/dashboard/details"
import { ErrorState, StaleState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useAuditLog } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { apiErrorMessage, type AuditEntry, type Mitigation } from "@/lib/api"
import { actionName, changeName, cleanupNote, reasonOf } from "@/lib/change"
import { addedByHand } from "@/lib/rule-row"
import { cn } from "@/lib/utils"

// ponytail: one page at the API maximum; a rule with more history shows its latest entries and says so.
const AUDIT_LIMIT = 1000

function Step({ label, at, now, isAhead = false, children }: {
  label: string
  at: string
  now: number
  /** It has not happened yet. */
  isAhead?: boolean
  children?: ReactNode
}) {
  const { formatTime } = useTimeFormat()

  return (
    <li className="relative">
      <span aria-hidden="true" className={cn("absolute top-1.5 -left-5 size-2 rounded-full ring-4 ring-card", isAhead ? "border-[1.5px] border-muted-foreground bg-card" : "bg-muted-foreground")} />
      <p className="flex flex-wrap items-baseline justify-between gap-x-3">
        <span className="font-medium">{label}</span>
        <time dateTime={at} className="text-muted-foreground tabular-nums">{formatTime(at, now)}</time>
      </p>
      {children}
    </li>
  )
}

function Report({ mitigation }: { mitigation: Mitigation }) {
  if (addedByHand(mitigation)) return null

  const id = mitigation.triggering_event_id

  return <p className="text-muted-foreground">For the report <Link href={`/events?id=${encodeURIComponent(id)}`} className="rounded-sm font-mono text-xs underline underline-offset-4">{id.slice(0, 8)}</Link></p>
}

/** Who did what and why, from one audit entry; absent fields are left out rather than guessed. */
function EntryDetails({ entry, now }: { entry: AuditEntry; now: number }) {
  const { formatTime } = useTimeFormat()
  const { operation_id: operation, previous_expires_at: previous } = entry.details
  const next = entry.details.expires_at ?? entry.details.ended_at
  const reason = cleanupNote(entry) ?? reasonOf(entry)
  const requested = entry.details.requested_at
  const delayed = (entry.action === "withdraw" || entry.action === "expire") && requested &&
    Date.parse(entry.details.ended_at ?? entry.timestamp) - Date.parse(requested) >= 5_000
  const actor = <ActorBadge type={entry.actor_type} name={entry.actor_id || "prefixd"} />
  const times = [previous, next].filter((value) => value !== undefined && value !== null)

  return (
    <div className="space-y-0.5 text-muted-foreground wrap-anywhere">
      {delayed ? (
        <p className="flex flex-wrap items-center gap-x-1">
          Requested <time dateTime={requested} className="tabular-nums">{formatTime(requested, now)}</time> by {actor}
        </p>
      ) : actor}
      {reason ? <p className="text-pretty text-foreground">{reason}</p> : null}
      {times.length > 0 ? (
        <p>End {times.map((value, index) => <Fragment key={value}>{index > 0 ? <><span aria-hidden="true"> → </span><span className="sr-only"> moved to </span></> : null}<time dateTime={value} className="inline-block tabular-nums">{formatTime(value, now)}</time></Fragment>)}</p>
      ) : null}
      {operation ? <p>Operation <span className="font-mono text-xs">{operation}</span></p> : null}
    </div>
  )
}

/** What happened to a rule: audit entries for whoever may read them, else the times of the record itself. */
export function RuleTimeline({ mitigation, now, level }: { mitigation: Mitigation; now: number; level?: "h2" }) {
  const permissions = usePermissions()
  const canReadAudit = permissions.settled && permissions.isOperator

  const { data, error, isLoading, mutate } = useAuditLog(
    canReadAudit ? { target_type: "mitigation", target_id: mitigation.mitigation_id, limit: AUDIT_LIMIT } : null,
  )

  // The API orders by the full-precision (timestamp, audit_id) tuple, newest first; Date.parse would drop microseconds.
  const entries = [...(data?.entries ?? [])].reverse()
  const expired = Date.parse(mitigation.expires_at) <= now

  // The record's own steps fill in whatever the audit does not cover, including entries older than the page.
  const hasCreate = entries.some((entry) => entry.action === "create")
  // Only a completed withdrawal operation carries an operation ID; a later orphan cleanup does not end the lifetime.
  const hasEnd = entries.some((entry) => (entry.action === "withdraw" || entry.action === "expire") && Boolean(entry.details.operation_id))

  const ended = actionName(mitigation.status === "expired" ? "expire" : "withdraw")
  const retry = () => { void mutate() }

  return (
    <section aria-label="What happened" className="space-y-3">
      <Heading level={level}>What happened</Heading>
      {error ? data
        ? <StaleState title="The changes could not be read again." readAt={null} onRetry={retry} />
        : <ErrorState title="The changes could not be loaded" detail={apiErrorMessage(error, "The times below are from the rule itself.")} onRetry={retry} /> : null}
      {canReadAudit && isLoading && !error ? <p role="status" className="text-muted-foreground">Loading who changed it…</p> : null}
      {permissions.settled && !permissions.isOperator ? <p className="text-pretty text-muted-foreground">Who changed it and why needs the operator role.</p> : null}
      <ol className="relative ml-1 space-y-4 border-l pl-4">
        {hasCreate ? null : <Step label={actionName("create")} at={mitigation.created_at} now={now}><Report mitigation={mitigation} /></Step>}
        {entries.map((entry) => (
          <Step key={entry.audit_id} label={changeName(entry)} at={entry.timestamp} now={now}>
            <EntryDetails entry={entry} now={now} />
            {entry.action === "create" ? <Report mitigation={mitigation} /> : null}
          </Step>
        ))}
        {mitigation.withdrawn_at
          ? !hasEnd && <Step label={ended} at={mitigation.withdrawn_at} now={now} />
          : <Step label={expired ? "Its time was up" : "Ends"} at={mitigation.expires_at} now={now} isAhead={!expired} />}
      </ol>
      {data?.has_more ? <p className="text-muted-foreground">These are the latest {AUDIT_LIMIT.toLocaleString("en-US")} changes. There are older ones.</p> : null}
    </section>
  )
}
