"use client"

import { useSyncExternalStore } from "react"
import { controllerNow } from "@/lib/controller-clock"

const listeners = new Set<() => void>()
let timer: ReturnType<typeof setInterval> | undefined
let second = 0

function readSecond() {
  second = Math.floor(controllerNow() / 1000) * 1000
}

function subscribe(listener: () => void) {
  if (listeners.size === 0) {
    timer = setInterval(() => {
      readSecond()
      listeners.forEach((notify) => notify())
    }, 1000)
  }

  listeners.add(listener)

  return () => {
    listeners.delete(listener)

    if (listeners.size === 0) clearInterval(timer)
  }
}

/**
 * Something that depends on the controller's time, read once a second. All
 * users share one timer, and a component renders only when its own value
 * changes, so return text or a number and not a new object.
 */
export function useEverySecond<T extends string | number | null>(read: (now: number) => T): T {
  const snapshot = () => {
    if (listeners.size === 0) readSecond()

    return read(second)
  }

  return useSyncExternalStore(subscribe, snapshot, snapshot)
}
