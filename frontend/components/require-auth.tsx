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
  const { isAuthenticated, isLoading, isRetrying } = useAuth()
  const { settled, authDisabled } = usePermissions()
  const router = useRouter()

  useEffect(() => {
    // A controller outage keeps the current session and must not redirect to /login.
    if (settled && !authDisabled && !isAuthenticated && !isRetrying) {
      router.push("/login")
    }
  }, [settled, authDisabled, isAuthenticated, isRetrying, router])

  if (isLoading) {
    return (
      <div className="min-h-dvh flex items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground motion-reduce:animate-none" />
      </div>
    )
  }

  if (isRetrying && !isAuthenticated && !authDisabled) {
    return (
      <div className="min-h-dvh flex items-center justify-center bg-background p-4">
        <AuthRetryingNotice className="w-full max-w-md rounded-md border" />
      </div>
    )
  }

  // Still resolving auth or health state
  if (!settled) {
    return (
      <div className="min-h-dvh flex items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground motion-reduce:animate-none" />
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

  return (
    <>
      {isRetrying ? <AuthRetryingNotice className="border-b" /> : null}
      {children}
    </>
  )
}
