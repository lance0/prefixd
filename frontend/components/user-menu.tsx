"use client"

import { useEffect, useRef, useState } from "react"
import { useRouter } from "next/navigation"
import { useTheme } from "next-themes"
import { ChevronsUpDown, CircleUser, Keyboard, LogOut, SlidersHorizontal } from "lucide-react"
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
import { cn } from "@/lib/utils"

const LOGOUT_FAILED_TOAST = "logout-failed"

interface UserMenuProps {
  /** Shows only the initials. */
  collapsed?: boolean
  onShortcuts: () => void
}

/** Theme, preferences and shortcuts for everyone; name, role and Sign out for a signed-in operator. */
export function UserMenu({ collapsed = false, onShortcuts }: UserMenuProps) {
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
    return <Skeleton role="status" aria-label="Loading operator menu" className={cn("h-11 rounded-lg", collapsed ? "w-9" : "w-full")} />
  }

  const name = namedOperator ? namedOperator.displayName ?? namedOperator.username : null

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger
          ref={trigger}
          className={cn("flex h-11 w-full items-center gap-2.5 rounded-lg px-1 text-left hover:bg-sidebar-accent data-popup-open:bg-sidebar-accent", !collapsed && "px-1.5")}
        >
          <span aria-hidden="true" className="flex size-7 shrink-0 items-center justify-center rounded-md bg-foreground/10 text-xs font-medium uppercase">{name ? name.slice(0, 2) : <CircleUser className="size-4" />}</span>
          <span className={cn("grid min-w-0 flex-1 leading-tight", collapsed && "sr-only")}>
            {name ? <span className="sr-only">{`Operator menu for ${name}`}</span> : null}
            <span aria-hidden={name ? true : undefined} className="truncate">{name ? <bdi>{name}</bdi> : "Menu"}</span>
            {name ? <span aria-hidden="true" className="text-xs text-muted-foreground capitalize">{namedOperator?.role}</span> : null}
          </span>
          {collapsed ? null : <ChevronsUpDown aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" side="top" className="w-54">
          {namedOperator ? (
            <DropdownMenuGroup>
              <DropdownMenuLabel className="font-normal wrap-anywhere">
                {namedOperator.displayName ? <p className="font-medium text-foreground"><bdi>{namedOperator.displayName}</bdi></p> : null}
                <p className={namedOperator.displayName ? "text-xs text-muted-foreground" : "font-medium text-foreground"}>{namedOperator.username}</p>
                <p className="text-xs text-muted-foreground capitalize">{namedOperator.role}</p>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
            </DropdownMenuGroup>
          ) : null}
          <DropdownMenuRadioGroup value={theme} onValueChange={setTheme}>
            <DropdownMenuLabel >Theme</DropdownMenuLabel>
            <DropdownMenuRadioItem value="system">System</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="light">Light</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="dark">Dark</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={() => setShowPrefs(true)}><SlidersHorizontal />Preferences</DropdownMenuItem>
          <DropdownMenuItem onClick={onShortcuts}><Keyboard />Keyboard shortcuts</DropdownMenuItem>
          {namedOperator ? <DropdownMenuItem onClick={handleLogout} disabled={isLoggingOut}><LogOut />{isLoggingOut ? "Signing out…" : "Sign out"}</DropdownMenuItem> : null}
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
