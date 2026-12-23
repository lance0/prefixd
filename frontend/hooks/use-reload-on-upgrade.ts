"use client"

import { useEffect, useRef } from "react"
import { useHealth } from "@/hooks/use-api"
import { reloadWhenUp } from "@/lib/reload"

/** The new version has to stay this long. The dashboard is often replaced a little after the controller. */
const SETTLED_MS = 60_000

/** A page younger than this waits. Two servers behind one address can keep answering with different versions in turn. */
const YOUNG_MS = 60 * 60_000

/** Loads the page again after an upgrade of prefixd, or a way back to an earlier version, at most once an hour. */
export function useReloadOnUpgrade() {
  const version = useHealth().data?.version
  const first = useRef<string>(undefined)

  useEffect(() => {
    if (!version) return
    first.current ??= version

    if (version === first.current) return

    const left = new AbortController()

    // `performance.now()` is the age of the page, so nothing has to be remembered over the load.
    const attempt = async () => {
      if (performance.now() > YOUNG_MS && await reloadWhenUp(left.signal)) clearInterval(timer)
    }

    const timer = setInterval(() => { void attempt() }, SETTLED_MS)

    return () => {
      left.abort()
      clearInterval(timer)
    }
  }, [version])
}
