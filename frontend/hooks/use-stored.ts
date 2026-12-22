"use client"

import { useSyncExternalStore } from "react"

const listeners = new Set<() => void>()

/** A choice that the browser refused to store. It holds for this visit, also over an older one that is stored. */
const kept = new Map<string, string>()

function subscribe(listener: () => void) {
  listeners.add(listener)
  window.addEventListener("storage", listener)

  return () => {
    listeners.delete(listener)
    window.removeEventListener("storage", listener)
  }
}

function read(key: string): string | null {
  const choice = kept.get(key)

  if (choice !== undefined) return choice

  try {
    return window.localStorage.getItem(key)
  } catch {
    return null
  }
}

/** A choice that this browser remembers, or null when nobody has made it. */
export function useStored(key: string): [string | null, (value: string) => void] {
  const value = useSyncExternalStore(subscribe, () => read(key), () => null)

  const store = (next: string) => {
    try {
      window.localStorage.setItem(key, next)
      // Stored, so that a change in another tab counts again.
      kept.delete(key)
    } catch {
      kept.set(key, next)
    }

    listeners.forEach((listener) => listener())
  }

  return [value, store]
}
