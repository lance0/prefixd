import type { ReactNode } from "react"
import { TriangleAlert } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { useTimeFormat } from "@/components/time-zone-provider"
import { cn } from "@/lib/utils"

// Shared list states. A failed read must never look like an empty list, so
// "no data", "could not load" and "loaded earlier" are separate components.

/** Inside a card or a box with a border there is room at the sides too. */
const BLOCK = "py-6 in-[.border]:px-4 in-data-[slot=card]:px-4"

interface EmptyStateProps {
  title: string
  /** What will appear here, or how to widen a filtered view. */
  description?: string
  /** One next step, e.g. a link or button. */
  action?: ReactNode
}

export function EmptyState({ title, description, action }: EmptyStateProps) {
  return (
    <div className={BLOCK}>
      <p className="font-medium">{title}</p>
      {description ? <p className="max-w-[68ch] mt-0.5 text-pretty text-muted-foreground">{description}</p> : null}
      {action ? <div className="pt-4">{action}</div> : null}
    </div>
  )
}

interface ErrorStateProps {
  /** What failed, e.g. "The rules could not be loaded". */
  title: string
  /** What it means and what to do; never imply that no data exists. */
  detail?: string
  onRetry?: () => void
}

/** Nothing was ever loaded. Once something was, keep it on screen under a `StaleState`. */
export function ErrorState({ title, detail, onRetry }: ErrorStateProps) {
  return (
    <div role="alert" className={cn(BLOCK, "flex gap-3")}>
      <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="min-w-0">
        <p className="font-medium">{title}</p>
        {detail ? <p className="max-w-[68ch] mt-0.5 text-pretty text-muted-foreground first-letter:uppercase">{detail}</p> : null}
        {onRetry ? <Button variant="outline" size="sm" onClick={onRetry} className="mt-4">Retry</Button> : null}
      </div>
    </div>
  )
}

interface StaleStateProps {
  /** What could not be read again, e.g. "The reports could not be read again." */
  title: string
  /** When the content below was read; null when that is not known. */
  readAt: string | null
  onRetry: () => void
}

/** Stands above content that was loaded earlier, after a refresh failed. */
export function StaleState({ title, readAt, onRetry }: StaleStateProps) {
  const { formatMoment } = useTimeFormat()

  return (
    <div role="status" className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3">
      <p className="text-pretty">
        <strong className="font-medium text-warning">{title}</strong>{" "}
        {readAt === null ? "What you see is from an earlier read." : <>What you see was read at <time dateTime={readAt}>{formatMoment(readAt)}</time>.</>}
      </p>
      <Button variant="outline" size="sm" onClick={onRetry}>Retry</Button>
    </div>
  )
}

/** Rows as high as the ones they stand for. They appear after 300 ms, so a quick answer does not flash. */
export function LoadingRows({ label, rows = 3 }: { label: string; rows?: number }) {
  return (
    <div role="status" aria-label={label} className="[animation:appear_0s_300ms_both] in-data-[slot=card]:px-4">
      {Array.from({ length: rows }, (_, row) => (
        <div key={row} className="flex h-12 items-center gap-6 border-b last:border-0">
          <Skeleton className="h-5 w-1/6" />
          <Skeleton className="h-5 flex-1" />
          <Skeleton className="h-5 w-16" />
        </div>
      ))}
    </div>
  )
}
