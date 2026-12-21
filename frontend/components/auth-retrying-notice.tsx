"use client"

import { RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

export const AUTH_RETRYING_MESSAGE = "Can't confirm your session with the controller. Retrying automatically."

interface AuthRetryingNoticeProps {
  retrying?: boolean
  onRetry?: () => void
  className?: string
}

/** Keeps the status container mounted and changes only its content while the session check retries. */
export function AuthRetryingNotice({ retrying = true, onRetry, className }: AuthRetryingNoticeProps) {
  return (
    <div
      role="status"
      className={cn(
        retrying && "flex flex-wrap items-center gap-2 border-warning/60 bg-warning/10 px-4 py-2 text-sm text-foreground",
        retrying && className,
      )}
    >
      {retrying ? (
        <>
          <RefreshCw className="size-4 shrink-0 text-warning motion-safe:animate-spin motion-reduce:animate-none" aria-hidden="true" />
          <span>{AUTH_RETRYING_MESSAGE}</span>
          {onRetry ? (
            <Button variant="outline" size="sm" onClick={onRetry}>
              Retry now
            </Button>
          ) : null}
        </>
      ) : null}
    </div>
  )
}
