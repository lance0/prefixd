"use client"

import { useEffect, useCallback, useRef } from "react"
import { usePathname, useRouter } from "next/navigation"
import { requestMitigateNow } from "@/lib/mitigate-now"

interface KeyboardShortcutsOptions {
  onCommandPalette?: () => void
  onToggleSidebar?: () => void
  onToggleHelp?: () => void
  /** Whether `n` opens Mitigate now; viewers cannot create mitigations. */
  canMitigate?: boolean
}

export function useKeyboardShortcuts({ onCommandPalette, onToggleSidebar, onToggleHelp, canMitigate = false }: KeyboardShortcutsOptions = {}) {
  const router = useRouter()
  const pathname = usePathname()
  const gPressedRef = useRef(false)
  const gTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const handleKeyDown = useCallback(
    (e: KeyboardEvent) => {
      // Ignore if typing in input/textarea
      const target = e.target

      if (
        target instanceof HTMLElement &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return
      }

      // The modal owns keyboard interaction, including when a child control
      // moves focus into a portal. The palette must not stack a second form.
      if (document.querySelector(':is([role="dialog"], [role="alertdialog"])[data-state="open"]')) return

      // Cmd/Ctrl + K for command palette
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault()
        onCommandPalette?.()

        return
      }

      // Cmd/Ctrl + B for sidebar toggle
      if ((e.metaKey || e.ctrlKey) && e.key === "b") {
        e.preventDefault()
        onToggleSidebar?.()

        return
      }

      if (e.key === "?" && !e.metaKey && !e.ctrlKey) {
        e.preventDefault()
        onToggleHelp?.()

        return
      }

      // n for Mitigate Now, for roles that can create a mitigation
      if (canMitigate && e.key === "n" && !e.metaKey && !e.ctrlKey) {
        e.preventDefault()
        requestMitigateNow(pathname, router)

        return
      }

      // Two-key navigation: g + letter
      if (e.key === "g" && !e.metaKey && !e.ctrlKey) {
        gPressedRef.current = true

        if (gTimeoutRef.current) {
          clearTimeout(gTimeoutRef.current)
        }

        gTimeoutRef.current = setTimeout(() => {
          gPressedRef.current = false
          gTimeoutRef.current = null
        }, 1000)

        return
      }

      if (gPressedRef.current) {
        gPressedRef.current = false

        if (gTimeoutRef.current) {
          clearTimeout(gTimeoutRef.current)
          gTimeoutRef.current = null
        }

        switch (e.key) {
          case "o":
            e.preventDefault()
            router.push("/")
            break
          case "m":
            e.preventDefault()
            router.push("/mitigations")
            break
          case "e":
            e.preventDefault()
            router.push("/events")
            break
          case "r":
            e.preventDefault()
            router.push("/correlation")
            break
          case "a":
            e.preventDefault()
            router.push("/audit-log")
            break
          case "i":
            e.preventDefault()
            router.push("/inventory")
            break
          case "c":
            e.preventDefault()
            router.push("/config")
            break
          case "h":
            e.preventDefault()
            router.push("/ip-history")
            break
        }
      }
    },
    [router, pathname, onCommandPalette, onToggleSidebar, onToggleHelp, canMitigate],
  )

  useEffect(() => {
    window.addEventListener("keydown", handleKeyDown)

    return () => {
      window.removeEventListener("keydown", handleKeyDown)

      if (gTimeoutRef.current) {
        clearTimeout(gTimeoutRef.current)
      }
    }
  }, [handleKeyDown])
}
