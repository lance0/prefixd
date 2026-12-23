"use client"

import { useEffect, useRef } from "react"
import { useHealth } from "@/hooks/use-api"
import { reloadWhenUp } from "@/lib/reload"

const KEY = "prefixd-reloaded-for"

/** The new version has to stay this long. The dashboard is often replaced a little after the controller. */
const SETTLED_MS = 60_000

function reloadedFor(): string | null {
  try {
    return window.sessionStorage.getItem(KEY)
  } catch {
    return null
  }
}

/** Loads the page again after an upgrade of prefixd, once for each change. A way back to an earlier version is a change too. */
export function useReloadOnUpgrade() {
  const version = useHealth().data?.version
  const first = useRef<string>(undefined)

  useEffect(() => {
    if (!version) return
    first.current ??= version

    if (version === first.current || version === reloadedFor()) return

    const left = new AbortController()

    // Only a load that happens counts, so that a failed attempt does not rule out the next one.
    const remember = () => {
      try {
        window.sessionStorage.setItem(KEY, version)
      } catch {
        // Without it, the first answer after the load still has the new version.
      }
    }

    const timer = setInterval(async () => {
      if (await reloadWhenUp(left.signal, remember)) clearInterval(timer)
    }, SETTLED_MS)

    return () => {
      left.abort()
      clearInterval(timer)
    }
  }, [version])
}
