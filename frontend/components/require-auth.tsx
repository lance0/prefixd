"use client"

import { useEffect } from "react"
import { useRouter } from "next/navigation"
import { useAuth } from "@/hooks/use-auth"
import { usePermissions } from "@/hooks/use-permissions"
import { Loader2 } from "lucide-react"
import { AuthRetryingNotice } from "@/components/auth-retrying-notice"

interface RequireAuthProps {
  children: React.ReactNode
}

export function RequireAuth({ children }: RequireAuthProps) {
  const { isAuthenticated, isLoading, isRetrying, retryNow } = useAuth()
  const { settled, authDisabled } = usePermissions()
  const router = useRouter()
  const retrying = isRetrying && !isAuthenticated && !authDisabled
  const waiting = isLoading || !settled

  useEffect(() => {
    // A controller outage keeps the current session and must not redirect to /login.
    if (settled && !authDisabled && !isAuthenticated && !isRetrying) {
      router.push("/login")
    }
  }, [settled, authDisabled, isAuthenticated, isRetrying, router])

  // Keep the live region mounted across loading and retrying; only its content changes.
  if (waiting || retrying) {
    return (
      <div className="min-h-dvh flex items-center justify-center bg-background p-4">
        {waiting ? (
          <Loader2 className="h-8 w-8 animate-spin text-muted-foreground motion-reduce:animate-none" />
        ) : null}
        <AuthRetryingNotice
          retrying={retrying}
          onRetry={() => { void retryNow() }}
          className="w-full max-w-md rounded-md border"
        />
      </div>
    )
  }

  // Auth disabled (auth: none) -- allow through
  if (authDisabled) {
    return <>{children}</>
  }

  if (!isAuthenticated) {
    return null
  }

  return <>{children}</>
}
