"use client"

import { useEffect } from "react"

/** Keeps the screen on while the component is there. Browsers allow it only over HTTPS and on localhost, and can refuse it. */
export function useWakeLock() {
  useEffect(() => {
    if (!("wakeLock" in navigator)) return
    let lock: WakeLockSentinel | null = null
    let isOver = false
    let isAsking = false

    // The browser gives the lock back whenever the page is hidden, and also when power is low. So it is asked for
    // again when the page is shown, and once a minute.
    const ask = async () => {
      if (isAsking || document.visibilityState !== "visible" || (lock && !lock.released)) return
      isAsking = true

      try {
        lock = await navigator.wakeLock.request("screen")

        if (isOver) void lock.release()
      } catch {
        // The settings of the computer then decide when the screen goes dark.
      } finally {
        isAsking = false
      }
    }

    const keep = () => { void ask() }

    keep()
    document.addEventListener("visibilitychange", keep)
    const timer = setInterval(keep, 60_000)

    return () => {
      isOver = true
      document.removeEventListener("visibilitychange", keep)
      clearInterval(timer)
      void lock?.release()
    }
  }, [])
}
