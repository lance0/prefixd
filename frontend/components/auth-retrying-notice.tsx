"use client"

import { RefreshCw } from "lucide-react"
import { cn } from "@/lib/utils"

export const AUTH_RETRYING_MESSAGE = "Can't reach the controller. Retrying automatically."

/** The session check cannot reach the controller; keep the session and retry without a redirect. */
export function AuthRetryingNotice({ className }: { className?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      tabIndex={0}
      className={cn(
        "flex items-center gap-2 border-warning/60 bg-warning/10 px-4 py-2 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-ring focus-visible:outline-offset-2",
        className,
      )}
    >
      <RefreshCw className="size-4 shrink-0 text-warning motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
      <span>{AUTH_RETRYING_MESSAGE}</span>
    </div>
  )
}
