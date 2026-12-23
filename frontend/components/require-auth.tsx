"use client"

import { Fragment, useEffect } from "react"
import { useRouter } from "next/navigation"
import { useAuth } from "@/hooks/use-auth"
import { usePermissions } from "@/hooks/use-permissions"
import { Loader2 } from "lucide-react"
import { AuthRetryingNotice } from "@/components/auth-retrying-notice"

interface RequireAuthProps {
  children: React.ReactNode
}

export function RequireAuth({ children }: RequireAuthProps) {
  const { operator, isAuthenticated, isLoading, isRetrying, retryNow } = useAuth()
  const { settled, authDisabled, apiOnly } = usePermissions()
  const canEnter = authDisabled || (isAuthenticated && !apiOnly)
  const router = useRouter()
  const retrying = isRetrying && !canEnter
  const waiting = isLoading || !settled

  useEffect(() => {
    // A controller outage keeps the current session and must not redirect to /login.
    if (settled && !canEnter && !isRetrying) {
      router.push("/login")
    }
  }, [settled, canEnter, isRetrying, router])

  // Keep the live region mounted across loading and retrying; only its content changes.
  if (waiting || retrying) {
    return (
      <div className="min-h-dvh flex items-center justify-center bg-background p-4">
        {waiting ? (
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground motion-reduce:animate-none" aria-hidden="true" />
        ) : null}
        <AuthRetryingNotice
          retrying={retrying}
          waiting={waiting}
          onRetry={() => { void retryNow() }}
          className="w-full max-w-md rounded-md border"
        />
      </div>
    )
  }

  // A different person or role starts from a clean page, so nobody saves someone else's draft.
  return canEnter ? <Fragment key={`${operator?.id}:${operator?.role}`}>{children}</Fragment> : null
}
