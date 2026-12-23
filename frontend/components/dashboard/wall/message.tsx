"use client"

import type { ReactNode } from "react"
import { waitText } from "@/components/dashboard/controller-strip"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useEverySecond } from "@/hooks/use-controller-now"
import { controllerNow } from "@/lib/controller-clock"
import { cn } from "@/lib/utils"

/** "Last good data: 14:20:05 UTC, 3 minutes ago". `at` is in the controller's time. */
export function LastGood({ at }: { at: number | null }) {
  const { formatMoment } = useTimeFormat()
  const age = useEverySecond((now) => (at === null ? "" : `, ${waitText(Math.max(0, now - at))} ago`))

  if (at === null) return <p>No data received yet</p>

  // A screen reader hears the time once, and not its age every second.
  return <p>Last good data: <span className="font-semibold whitespace-nowrap tabular-nums">{formatMoment(at, controllerNow())}</span><span aria-hidden="true" className="whitespace-nowrap tabular-nums">{age}</span></p>
}

interface MessageProps {
  title: string
  children?: ReactNode
  action?: ReactNode
  /** Nothing is wrong. */
  isCalm?: boolean
  /** Lies across the screen, with what was there before behind it. */
  isBand?: boolean
}

/** Words in place of the attacks, as large as the screen allows. */
export function Message({ title, children, action, isCalm = false, isBand = false }: MessageProps) {
  const Title = isBand ? "h2" : "h1"

  const band = (
    <div className={cn("flex w-full flex-col items-center gap-5 px-6 py-8 text-center text-balance", isBand && "absolute inset-x-0 top-1/2 z-10 -translate-y-1/2", !isCalm && "bg-destructive text-destructive-foreground")}>
      <div role={isCalm ? "status" : "alert"} className="grid gap-4 text-[1.75rem] leading-tight">
        <Title className="text-7xl leading-none font-semibold tracking-tight portrait:text-6xl">{title}</Title>
        {children}
      </div>
      {action}
    </div>
  )

  return isBand ? band : <main className="flex size-full items-center">{band}</main>
}
