import type { ReactNode } from "react"
import Link from "next/link"
import type { RuleState } from "@/lib/rule-state"
import { cn } from "@/lib/utils"
import styles from "./row.module.css"

type Span = 1 | 2 | 3 | 4 | 5 | 6 | 7

export interface Column {
  label: string
  span: Span
  /** For the last column. */
  end?: boolean
}

function spanStyle(span: Span) {
  // SAFETY: CSSProperties has no index for custom properties; the stylesheet reads --span.
  return { "--span": span } as React.CSSProperties
}

/**
 * One group of rows. `label` is the group's heading. Only the first table of a
 * page shows its column header; the others keep theirs for screen readers.
 */
export function RowTable({ label, columns, hideHeader = false, children }: {
  label: string
  columns: Column[]
  hideHeader?: boolean
  children: ReactNode
}) {
  return (
    <div role="table" aria-label={label}>
      <div role="row" data-slot="columns" className={hideHeader ? "sr-only" : styles.columns}>
        {columns.map((column) => (
          <span key={column.label} role="columnheader" className={cn(styles.cell, column.end && "text-right")} style={spanStyle(column.span)}>
            {column.label}
          </span>
        ))}
      </div>
      {children}
    </div>
  )
}

/**
 * `live` is a rule with a report, two lines on a phone; `waiting` an attack
 * without a rule; `ended` a rule that is over. Other lists leave it out.
 */
export function Row({ kind, children }: { kind?: "live" | "waiting" | "ended"; children: ReactNode }) {
  return <div role="row" data-slot="row" className={cn(styles.row, kind && styles[kind])}>{children}</div>
}

/** Cells with a `slot` have a fixed place when the row stacks; the others follow each other. */
export function Cell({ span, slot, title, children }: {
  span: Span
  slot?: "rule" | "attack" | "service" | "time" | "action"
  title?: string
  children: ReactNode
}) {
  return (
    <span role="cell" data-slot="cell" data-cell={slot} title={title} className={cn(styles.cell, slot && styles[slot])} style={spanStyle(span)}>
      {children}
    </span>
  )
}

/** The longest IPv4 prefix has 18 characters; anything longer gets its own line. */
const LONGEST_SHORT_ADDRESS = 18

/** The address, and the row's only link. In selection mode the whole row is a checkbox instead. */
export function AddressCell({ address, href, selection }: {
  address: string
  href: string
  selection?: { checked: boolean; label: string; onChange: (checked: boolean) => void }
}) {
  const className = cn(styles.hit, address.length > LONGEST_SHORT_ADDRESS && styles.long)

  return (
    <span role="cell" data-slot="cell" data-cell="address" className={cn(styles.cell, styles.address)} style={spanStyle(2)}>
      {selection ? (
        <label className={className}>
          <input
            type="checkbox"
            className="m-0 size-4 shrink-0 accent-ink"
            aria-label={selection.label}
            checked={selection.checked}
            onChange={(event) => selection.onChange(event.target.checked)}
          />
          {address}
        </label>
      ) : (
        <Link href={href} className={className}>{address}</Link>
      )}
    </span>
  )
}

/** Size and age of a report. The caller words an unknown size; it is never 0. */
export function ReportCell({ size, age }: { size: ReactNode; age?: ReactNode }) {
  return (
    <span role="cell" data-slot="cell" data-cell="report" className={cn(styles.cell, styles.report)} style={spanStyle(2)}>
      <span className={styles.size}>{size}</span>
      {age ? <span className={cn(styles.age, "text-muted-foreground")}>{age}</span> : null}
    </span>
  )
}

/** The second line: the state in bold, then what to know or do. */
export function WhyCell({ problem, tone, children }: { problem?: string | null; tone: "act" | "wait"; children?: ReactNode }) {
  return (
    <span role="cell" data-slot="cell" data-cell="why" className={cn(styles.cell, styles.why)}>
      {problem ? <strong className={cn("font-semibold", tone === "act" ? "text-act" : "text-wait")}>{problem}</strong> : null}
      {problem && children ? " " : null}
      {children}
    </span>
  )
}

/** The second line of a rule, or nothing for a rule that has nothing to say. */
export function RuleWhyCell({ state }: { state: RuleState }) {
  if (!state.problem && !state.detail) return null

  return <WhyCell problem={state.problem} tone={state.group === "needs_you" ? "act" : "wait"}>{state.detail}</WhyCell>
}
