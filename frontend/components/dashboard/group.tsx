import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

/** A heading and what belongs to it. Give a table inside the same label as `title`. */
export function Group({ title, note, noteTone, action, children }: {
  title: string
  /** What is known about all of it, said once. */
  note?: ReactNode
  noteTone?: "wait"
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <section data-slot="group">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 pt-8 pb-2 phone:pt-6 [[data-slot=page-header]+*>&]:pt-0">
        <h2 className="text-[19px]/6 font-semibold">{title}</h2>
        {note ? <p className={cn("text-sm phone:order-3 phone:basis-full", noteTone === "wait" ? "font-semibold text-wait" : "text-muted-foreground")}>{note}</p> : null}
        {action ? <div className="ml-auto">{action}</div> : null}
      </div>
      {children}
    </section>
  )
}
