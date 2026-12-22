"use client"

import { useEffect } from "react"

const unsaved = new Set<object>()

/** Asks before unsaved changes are dropped by an editor's own Cancel or close. */
export const confirmDiscard = () => window.confirm("Discard your unsaved changes?")

/** Asks before leaving this page with unsaved changes. A link to the same page needs no answer. */
export function confirmLeave(href?: string): boolean {
  if (unsaved.size === 0) return true

  if (href !== undefined && new URL(href, window.location.href).pathname === window.location.pathname) return true

  return window.confirm("Leave this page? Your unsaved configuration changes will be lost.")
}

function onBeforeUnload(event: BeforeUnloadEvent) {
  event.preventDefault()
}

// Runs before the router's own click handler, so a refused link never starts to navigate.
function onLinkClick(event: MouseEvent) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
  const link = event.target instanceof Element ? event.target.closest("a") : null

  if (!link?.href || link.target === "_blank" || link.origin !== window.location.origin || confirmLeave(link.href)) return
  event.preventDefault()
  event.stopPropagation()
}

/**
 * Protects an editor's draft while it has unsaved changes: closing the tab and following the
 * dashboard's links ask first. Code that navigates itself calls `confirmLeave`. The browser's
 * Back button is not covered; the router gives no way to stop it.
 */
export function useUnsavedChanges(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return
    const draft = {}
    unsaved.add(draft)
    window.addEventListener("beforeunload", onBeforeUnload)
    document.addEventListener("click", onLinkClick, true)

    return () => {
      unsaved.delete(draft)

      if (unsaved.size > 0) return
      window.removeEventListener("beforeunload", onBeforeUnload)
      document.removeEventListener("click", onLinkClick, true)
    }
  }, [dirty])
}
