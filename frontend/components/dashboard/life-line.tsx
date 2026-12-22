import type { CSSProperties } from "react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useEverySecond } from "@/hooks/use-controller-now"
import { axisLabels, lineWidth, type Scale } from "@/lib/rule-scale"
import type { RuleState } from "@/lib/rule-state"
import { timeLeftWords } from "@/lib/rule-words"
import { cn } from "@/lib/utils"
import styles from "./life-line.module.css"

interface LifeProps {
  state: RuleState
  expiresAt: string
}

/** The time left as a line, in steps of a thousandth. Decoration: `TimeLeft` says the same in words. */
export function LifeLine({ state, expiresAt, scale }: LifeProps & { scale: Scale }) {
  const end = Date.parse(expiresAt)

  const thousandths = useEverySecond((now) => {
    const width = state.line === "none" ? null : lineWidth(end, now, scale)

    // One more than full stands for a rule that outlasts the scale.
    return width && (width.over ? 1001 : Math.ceil(width.percent * 10))
  })

  if (!thousandths || state.line === "none") return null

  return (
    <i
      aria-hidden="true"
      data-slot="life-line"
      data-line={state.line}
      className={cn(styles.line, styles[state.line], thousandths > 1000 && styles.over)}
      // SAFETY: CSSProperties has no index for custom properties; the stylesheet reads --left.
      style={{ "--left": `${Math.min(thousandths, 1000) / 10}%` } as CSSProperties}
    />
  )
}

/** Once under the last group that has lines. */
export function LifeAxis({ scale }: { scale: Scale }) {
  return (
    <div aria-hidden="true" data-slot="life-axis" className={styles.axis}>
      {axisLabels(scale).map((label) => <span key={label}>{label}</span>)}
    </div>
  )
}

const NBSP = "\u00a0"

/** States whose end is shown as a time: a countdown would claim that nothing changed since, or that the rule ends then. */
const ABSOLUTE = new Set<RuleState["id"]>(["stale", "ended", "withdrawing", "removal_overdue", "still_in_speaker", "not_active"])

/** The last cell of a rule: a countdown while the end is ahead and the data is current, else what is known. */
export function TimeLeft({ state, expiresAt }: LifeProps) {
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

  if (!Number.isFinite(end)) return <strong className="font-semibold text-wait">Unknown</strong>
  const time = <time dateTime={expiresAt} title={formatTime(expiresAt)}>{shown}</time>

  if (shown.endsWith(" late")) return <strong className="font-semibold text-act">{time}</strong>

  return absolute ? time : <strong role="timer" className="font-semibold">{time}</strong>
}
