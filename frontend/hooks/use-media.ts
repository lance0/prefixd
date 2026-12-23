"use client"

import { useCallback, useSyncExternalStore } from "react"

/** Whether a media query matches, for what CSS alone cannot do. */
export function useMedia(query: string): boolean {
  const subscribe = useCallback((listener: () => void) => {
    const list = window.matchMedia?.(query)
    list?.addEventListener("change", listener)

    return () => list?.removeEventListener("change", listener)
  }, [query])

  return useSyncExternalStore(subscribe, () => window.matchMedia?.(query).matches ?? false, () => false)
}
