import type { CSSProperties } from "react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { axisLabels, lineWidth, type Scale } from "@/lib/rule-scale"
import type { RuleState } from "@/lib/rule-state"
import { timeLeftWords } from "@/lib/rule-words"
import { cn } from "@/lib/utils"
import styles from "./life-line.module.css"

interface LifeProps {
  state: RuleState
  expiresAt: string
  now: number
}

/** The time left as a line. Decoration: `TimeLeft` says the same in words. */
export function LifeLine({ state, expiresAt, now, scale }: LifeProps & { scale: Scale }) {
  const width = state.line === "none" ? null : lineWidth(Date.parse(expiresAt), now, scale)

  if (!width || state.line === "none") return null

  return (
    <i
      aria-hidden="true"
      data-slot="life-line"
      data-line={state.line}
      className={cn(styles.line, styles[state.line], width.over && styles.over)}
      // SAFETY: CSSProperties has no index for custom properties; the stylesheet reads --left.
      style={{ "--left": `${width.percent}%` } as CSSProperties}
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

/** The last cell of a rule: a countdown while the end is ahead and the data is current, else what is known. */
export function TimeLeft({ state, expiresAt, now }: LifeProps) {
  const { formatTime, formatTick } = useTimeFormat()
  const end = Date.parse(expiresAt)

  if (!Number.isFinite(end)) return <strong className="font-semibold text-wait">Unknown</strong>
  const title = formatTime(expiresAt, now)

  if (state.id === "still_in_speaker" && end <= now) {
    const minutes = Math.floor((now - end) / 60_000)

    return <strong className="font-semibold text-act" title={title}>{minutes < 90 ? `${minutes}\u00a0min` : `${Math.floor(minutes / 60)}\u00a0h`} late</strong>
  }

  // A countdown would claim that nothing changed since, or that the rule ends then.
  if (["stale", "ended", "withdrawing", "removal_overdue", "still_in_speaker", "not_active"].includes(state.id)) {
    return <time dateTime={expiresAt} title={title}>{formatTick(expiresAt)}</time>
  }

  return (
    <strong role="timer" className="font-semibold">
      <time dateTime={expiresAt} title={title}>{timeLeftWords(expiresAt, now)}</time>
    </strong>
  )
}
