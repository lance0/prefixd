"use client"

import { useEffect, useRef, useState } from "react"
import { useRouter } from "next/navigation"
import { useTheme } from "next-themes"
import { toast } from "@/components/ui/toast"
import { useAuth } from "@/hooks/use-auth"
import { useHealth } from "@/hooks/use-api"
import { Skeleton } from "@/components/ui/skeleton"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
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
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { NotificationPreferencesPanel } from "@/components/dashboard/notification-preferences"
import { DisplayPreferencesPanel } from "@/components/dashboard/display-preferences"

const LOGOUT_FAILED_TOAST = "logout-failed"

interface UserMenuProps {
  onShortcuts: () => void
}

/** Theme, preferences and shortcuts for everyone; name, role and Sign out for a signed-in operator. */
export function UserMenu({ onShortcuts }: UserMenuProps) {
  const { operator, logout, isLoading: authLoading } = useAuth()
  const { data: health, isLoading: healthLoading, error: healthError } = useHealth()
  const router = useRouter()
  const [isLoggingOut, setIsLoggingOut] = useState(false)
  const [showPrefs, setShowPrefs] = useState(false)
  const { theme, setTheme } = useTheme()
  const trigger = useRef<HTMLButtonElement | null>(null)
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

  const namedOperator = !authLoading && !healthLoading && health && health.auth_mode !== "none" ? operator : null

  const handleLogout = async () => {
    if (loggingOut.current || !confirmLeave()) return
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
        subject: LOGOUT_FAILED_TOAST,
        description: "You are still signed in. Retry before you leave this console.",
        action: {
          label: "Retry",
          // A fast second failure reports in the same message.
          stays: true,
          onClick: () => {
            if (attempt === generation.current) void handleLogout()
          },
        },
      })
    } finally {
      loggingOut.current = false
      setIsLoggingOut(false)
    }
  }

  if (authLoading || (healthLoading && !healthError)) {
    return <Skeleton role="status" aria-label="Loading operator menu" className="h-6 w-16" />
  }

  const name = namedOperator ? namedOperator.displayName ?? namedOperator.username : null

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger
          ref={trigger}
          aria-label={name ? `Operator menu for ${name}` : undefined}
          className="min-h-10 max-w-40 truncate rounded-sm text-muted-foreground hover:text-ink phone:min-h-11 phone:max-w-24"
        >
          {name ? <bdi>{name}</bdi> : "Menu"}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {namedOperator ? (
            <DropdownMenuGroup>
              <DropdownMenuLabel className="font-normal wrap-anywhere">
                {namedOperator.displayName ? <p className="font-semibold"><bdi>{namedOperator.displayName}</bdi></p> : null}
                <p className={namedOperator.displayName ? "text-sm text-muted-foreground" : "font-semibold"}>{namedOperator.username}</p>
                <p className="text-sm text-muted-foreground">{namedOperator.role}</p>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
            </DropdownMenuGroup>
          ) : null}
          <DropdownMenuRadioGroup value={theme} onValueChange={setTheme}>
            <DropdownMenuLabel className="text-sm font-normal text-muted-foreground">Theme</DropdownMenuLabel>
            <DropdownMenuRadioItem value="system">System</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="light">Light</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="dark">Dark</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={() => setShowPrefs(true)}>Preferences</DropdownMenuItem>
          <DropdownMenuItem onClick={onShortcuts}>Keyboard shortcuts</DropdownMenuItem>
          {namedOperator ? <DropdownMenuItem onClick={handleLogout} disabled={isLoggingOut}>{isLoggingOut ? "Signing out…" : "Sign out"}</DropdownMenuItem> : null}
        </DropdownMenuContent>
      </DropdownMenu>
      <Dialog open={showPrefs} onOpenChange={setShowPrefs}>
        <DialogContent finalFocus={trigger}>
          <DialogHeader>
            <DialogTitle>Preferences</DialogTitle>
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
