"use client"

import { useSyncExternalStore } from "react"

const listeners = new Set<() => void>()

/** Holds a choice for this visit when the browser refuses to store it. */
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
  try {
    return window.localStorage.getItem(key) ?? kept.get(key) ?? null
  } catch {
    return kept.get(key) ?? null
  }
}

/** A choice that this browser remembers, or null when nobody has made it. */
export function useStored(key: string): [string | null, (value: string) => void] {
  const value = useSyncExternalStore(subscribe, () => read(key), () => null)

  const store = (next: string) => {
    kept.set(key, next)

    try {
      window.localStorage.setItem(key, next)
    } catch {
      // A private window can refuse; the choice then lasts as long as the page.
    }

    listeners.forEach((listener) => listener())
  }

  return [value, store]
}
