import type { ReactNode } from "react"

/**
 * The bar at the bottom of the window, for selected rules or for unsaved
 * changes. Show one at a time. On a phone it sits on top of the menu bar.
 */
export function ActionBar({ label, message, children }: { label: string; message: ReactNode; children: ReactNode }) {
  return (
    <div
      role="region"
      aria-label={label}
      data-slot="action-bar"
      className="fixed inset-x-0 bottom-0 z-30 border-t border-track bg-raised phone:bottom-[calc(57px+env(safe-area-inset-bottom))]"
    >
      <div className="page-width flex min-h-18 items-center justify-between gap-4 phone:grid phone:justify-stretch phone:gap-2 phone:py-3">
        <p className="min-w-0">{message}</p>
        <div className="flex shrink-0 gap-2 phone:*:flex-1">{children}</div>
      </div>
    </div>
  )
}
