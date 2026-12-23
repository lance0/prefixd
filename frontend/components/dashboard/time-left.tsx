import { useTimeFormat } from "@/components/time-zone-provider"
import { useEverySecond } from "@/hooks/use-controller-now"
import type { RuleState } from "@/lib/rule-state"
import { timeLeftWords } from "@/lib/rule-words"

const NBSP = "\u00a0"

/** States whose end is shown as a time: a countdown would claim that nothing changed since, or that the rule ends then. */
const ABSOLUTE = new Set<RuleState["id"]>(["stale", "ended", "withdrawing", "removal_overdue", "still_in_speaker", "not_active"])

/** The last cell of a rule: a countdown while the end is ahead and the data is current, else what is known. */
export function TimeLeft({ state, expiresAt }: { state: RuleState; expiresAt: string }) {
  const { formatTime, formatTick, dateKey } = useTimeFormat()
  const end = Date.parse(expiresAt)
  const absolute = ABSOLUTE.has(state.id)

  const shown = useEverySecond((now) => {
    if (state.id === "still_in_speaker" && end <= now) {
      const minutes = Math.floor((now - end) / 60_000)

      return minutes < 90 ? `${minutes}${NBSP}min late` : `${Math.floor(minutes / 60)}${NBSP}h late`
    }

    return absolute ? formatTick(expiresAt, dateKey(expiresAt) !== dateKey(now)) : timeLeftWords(expiresAt, now)
  })

  if (!Number.isFinite(end)) return <strong className="font-medium text-warning">Unknown</strong>
  const time = <time dateTime={expiresAt} title={formatTime(expiresAt)}>{shown}</time>

  if (shown.endsWith(" late")) return <strong className="font-medium text-destructive">{time}</strong>

  return absolute ? time : <span role="timer" className="tabular-nums">{time}</span>
}
