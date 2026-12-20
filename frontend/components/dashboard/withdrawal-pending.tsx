import { RefreshCw } from "lucide-react"
import type { WithdrawalPending } from "@/lib/api"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Field, FieldList } from "@/components/dashboard/field"
import { useTimeFormat } from "@/components/time-zone-provider"
import { StatusPill } from "./status-pill"

/** The recorded requester and reason, for a hover title. */
export function withdrawalPendingDetail(pending: WithdrawalPending): string {
  return `Requested by ${pending.actor}: ${pending.reason}`
}

/**
 * A still-pending durable withdrawal. The row's stored status is not the whole
 * story: an expired rule keeps this state until the speaker confirms the delete.
 * `null` means the controller checked and nothing is pending; an absent field
 * means the controller did not report the withdrawal state.
 */
export function WithdrawalPendingPill({ pending, now }: { pending?: WithdrawalPending | null; now: number }) {
  const { formatTime } = useTimeFormat()

  if (pending === undefined) {
    return (
      <StatusPill tone="neutral" className="whitespace-normal text-left">
        <span title="The controller response did not include whether a withdrawal is pending">
          Withdrawal state unknown
        </span>
      </StatusPill>
    )
  }

  if (pending === null) return null

  return (
    <StatusPill
      tone="warning"
      icon={<RefreshCw aria-hidden="true" />}
      className="whitespace-normal text-left"
    >
      <span title={withdrawalPendingDetail(pending)}>
        Withdrawal retrying since <time dateTime={pending.requested_at}>{formatTime(pending.requested_at, now)}</time>
      </span>
    </StatusPill>
  )
}

/** Detail-page card for a pending withdrawal, with the immutable request metadata. */
export function WithdrawalPendingCard({ pending, now }: { pending?: WithdrawalPending | null; now: number }) {
  const { formatTime } = useTimeFormat()

  if (!pending) return null

  return (
    <Card data-testid="withdrawal-pending-card">
      <CardHeader>
        <CardTitle>Withdrawal retrying</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground text-pretty">
          Withdrawal retrying since{" "}
          <time dateTime={pending.requested_at} className="font-medium text-foreground">
            {formatTime(pending.requested_at, now)}
          </time>
          . The controller retries the recorded deletion against the original speaker; this row stays until the deletion is confirmed.
        </p>
        <FieldList className="sm:grid-cols-1">
          <Field label="Requested by">
            <span className="break-all">{pending.actor}</span>
          </Field>
          <Field label="Reason">
            <span className="text-pretty">{pending.reason}</span>
          </Field>
          <Field label="Operation">
            <span className="break-all font-mono text-xs">{pending.operation_id}</span>
          </Field>
        </FieldList>
      </CardContent>
    </Card>
  )
}
