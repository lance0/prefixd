import { RefreshCw } from "lucide-react"
import type { WithdrawalPending } from "@/lib/api"
import { useTimeFormat } from "@/components/time-zone-provider"
import { StatusPill } from "./status-pill"

/** The recorded requester and reason, for a hover title; absent below Operator. */
export function withdrawalPendingDetail(pending: WithdrawalPending): string {
  const { actor, reason } = pending

  if (!actor || !reason) return "Requester details require the operator role"

  // Operator withdrawal reasons already start with "<actor>: ".
  return reason.startsWith(`${actor}: `) ? reason : `${actor}: ${reason}`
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
        Withdrawal pending since <time dateTime={pending.requested_at}>{formatTime(pending.requested_at, now)}</time>
      </span>
    </StatusPill>
  )
}
