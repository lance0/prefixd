"use client"

import { useEffect, useRef, useState } from "react"
import { useRouter } from "next/navigation"
import { toast } from "sonner"
import { useAuth } from "@/hooks/use-auth"
import { useHealth } from "@/hooks/use-api"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from "@/components/ui/dialog"
import { User, LogOut, Shield, Loader2, Settings } from "lucide-react"
import { NotificationPreferencesPanel } from "@/components/dashboard/notification-preferences"
import { DisplayPreferencesPanel } from "@/components/dashboard/display-preferences"

const LOGOUT_FAILED_TOAST = "logout-failed"

export function UserMenu() {
  const { operator, logout, isLoading: authLoading } = useAuth()
  const { data: health, isLoading: healthLoading, error: healthError } = useHealth()
  const router = useRouter()
  const [isLoggingOut, setIsLoggingOut] = useState(false)
  const [showPrefs, setShowPrefs] = useState(false)
  const preferencesTrigger = useRef<HTMLButtonElement | null>(null)
  // One sign-out at a time, so a late failure cannot raise the error after a success.
  const loggingOut = useRef(false)
  // Bumped when the operator changes or the menu unmounts. A sign-out failure or Retry from an
  // older generation would act on whoever holds the cookie now, so it does nothing.
  const generation = useRef(0)
  const operatorId = operator?.id ?? null

  useEffect(() => () => {
    generation.current += 1
    toast.dismiss(LOGOUT_FAILED_TOAST)
  }, [operatorId])

  // Account menus, notification preferences and sign-out need a signed-in
  // session. mTLS certificate clients and none mode have browser preferences only.
  const namedOperator = !authLoading && !healthLoading && health && health.auth_mode === "credentials" ? operator : null

  const handleLogout = async () => {
    if (loggingOut.current) return
    const attempt = generation.current
    loggingOut.current = true
    setIsLoggingOut(true)

    try {
      await logout()
      toast.dismiss(LOGOUT_FAILED_TOAST)
      router.push("/login")
    } catch {
      if (attempt !== generation.current) return
      // The server session may still be valid, so stay signed in on screen.
      toast.error("Sign-out did not finish", {
        id: LOGOUT_FAILED_TOAST,
        description: "You are still signed in. Retry before you leave this console.",
        duration: Infinity,
        action: {
          label: "Retry",
          onClick: (event) => {
            // Sonner removes the toast after an action unless prevented; a fast failure reuses this id.
            event.preventDefault()

            if (attempt === generation.current) void handleLogout()
          },
        },
        cancel: { label: "Dismiss", onClick: () => {} },
      })
    } finally {
      loggingOut.current = false
      setIsLoggingOut(false)
    }
  }

  if (authLoading || (healthLoading && !healthError)) {
    return <Skeleton role="status" aria-label="Loading operator menu" className="size-11 sm:size-9" />
  }

  return (
    <>
      {namedOperator ? <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button ref={preferencesTrigger} variant="ghost" size="sm" className="h-11 gap-2 sm:h-8" aria-label={`Operator menu for ${namedOperator.displayName ?? namedOperator.username}`}>
            <User className="h-4 w-4" />
            <span className="hidden max-w-32 truncate sm:inline"><bdi>{namedOperator.displayName ?? namedOperator.username}</bdi></span>
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          <DropdownMenuLabel className="font-normal">
            <div className="flex flex-col space-y-1">
              {namedOperator.displayName && <p className="text-sm font-medium"><bdi>{namedOperator.displayName}</bdi></p>}
              <p className={namedOperator.displayName ? "break-all font-mono text-xs text-muted-foreground" : "text-sm font-medium"}>{namedOperator.username}</p>
              <p className="text-xs text-muted-foreground flex items-center gap-1">
                <Shield className="h-3 w-3" />
                {namedOperator.role}
              </p>
            </div>
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={() => setShowPrefs(true)}>
            <Settings className="mr-2 h-4 w-4" />
            Preferences
          </DropdownMenuItem>
          <DropdownMenuItem onClick={handleLogout} disabled={isLoggingOut}>
            {isLoggingOut ? (
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
            ) : (
              <LogOut className="mr-2 h-4 w-4" />
            )}
            Sign out
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu> : <Button ref={preferencesTrigger} variant="ghost" className="size-11 p-0 sm:size-9" aria-label="Preferences" onClick={() => setShowPrefs(true)}>
        <Settings className="size-4" aria-hidden="true" />
      </Button>}
      <Dialog open={showPrefs} onOpenChange={setShowPrefs}>
        <DialogContent className="max-h-[85dvh] overflow-y-auto sm:max-w-lg" onCloseAutoFocus={(event) => {
          event.preventDefault()
          preferencesTrigger.current?.focus()
        }}>
          <DialogHeader>
            <DialogTitle className="text-sm">Preferences</DialogTitle>
            <DialogDescription>
              Display settings stay in this browser.{namedOperator ? " Notifications are saved to your account." : ""}
            </DialogDescription>
          </DialogHeader>
          <DisplayPreferencesPanel />
          {namedOperator && <NotificationPreferencesPanel />}
        </DialogContent>
      </Dialog>
    </>
  )
}
