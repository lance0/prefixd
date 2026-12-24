import type { ReactNode } from "react"
import { Card } from "@/components/ui/card"

/** One card of a page that has several: its name, what is in it, and what adds to it. */
export function Block({ title, note, action, children }: { title: string; note?: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <Card role="region" aria-label={title} className="gap-0 py-0">
      <div className="flex min-h-13 flex-wrap items-center gap-x-3 border-b px-4 py-2">
        <div className="min-w-0 flex-1 basis-28 sm:flex sm:flex-wrap sm:gap-x-3">
          <h2 className="font-medium">{title}</h2>
          {note ? <p className="text-pretty text-muted-foreground">{note}</p> : null}
        </div>
        {action}
      </div>
      {children}
    </Card>
  )
}
