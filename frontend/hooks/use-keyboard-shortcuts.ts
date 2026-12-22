"use client"

import { useEffect, useCallback, useRef } from "react"
import { useRouter } from "next/navigation"
import { openAddRule } from "@/lib/add-rule"
import { ALL_PAGES } from "@/lib/navigation"
import { confirmLeave } from "@/hooks/use-unsaved-changes"

/** Pages opened by `g` and a letter. */
const GO_TO = new Map(ALL_PAGES.flatMap(({ key, href }) => (key ? [[key, href] as const] : [])))

interface KeyboardShortcutsOptions {
  onSearch?: () => void
  onToggleHelp?: () => void
  /** Whether `n` opens Add rule; viewers cannot add rules. */
  canAddRule?: boolean
}

export function useKeyboardShortcuts({ onSearch, onToggleHelp, canAddRule = false }: KeyboardShortcutsOptions = {}) {
  const router = useRouter()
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
      // moves focus into a portal. Search must not stack a second form.
      if (document.querySelector(':is([role="dialog"], [role="alertdialog"], [role="menu"])[data-open]')) {
        gPressedRef.current = false

        return
      }

      if (((e.metaKey || e.ctrlKey) && e.key === "k") || (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey)) {
        e.preventDefault()
        onSearch?.()

        return
      }

      if (e.key === "?" && !e.metaKey && !e.ctrlKey) {
        e.preventDefault()
        onToggleHelp?.()

        return
      }

      if (canAddRule && e.key === "n" && !e.metaKey && !e.ctrlKey) {
        e.preventDefault()
        openAddRule()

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

        const href = GO_TO.get(e.key)

        if (href) {
          e.preventDefault()

          if (confirmLeave(href)) router.push(href)
        }
      }
    },
    [router, onSearch, onToggleHelp, canAddRule],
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
