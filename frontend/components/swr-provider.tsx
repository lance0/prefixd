"use client"

import { useEffect, useState } from "react"
import { SWRConfig, useSWRConfig, type Cache, type ScopedMutator } from "swr"
import { SWRGlobalState } from "swr/_internal"
import { isAuthenticationFailure, isPermanentFailure } from "@/lib/api"

const RETRY_BASE_MS = 5000
const RETRY_CAP_MS = 30_000

/** Exponential up to the cap, over the upper half of each delay so panels don't retry in step. */
function retryDelay(failures: number): number {
  return Math.min(RETRY_CAP_MS, RETRY_BASE_MS * 2 ** failures) * (0.5 + Math.random() / 2)
}

interface Retry {
  failures: number
  timer: ReturnType<typeof setTimeout>
}

/**
 * One retry sequence per SWR key, from its first failure until a success, a permanent answer or
 * its last component unmounting. Keys, not hooks, own it: SWR's own retry depends on the options
 * of whichever component subscribed first, and skips a failure in a hidden tab.
 */
function createRetries(cache: Cache, mutate: ScopedMutator) {
  const retries = new Map<string, Retry>()

  // SWR's subscribers per key; it still reports a failure that lands after the last one left.
  const subscribed = (key: string) => Boolean(SWRGlobalState.get(cache)?.[0][key]?.length)

  const clear = (key: string) => {
    clearTimeout(retries.get(key)?.timer)
    retries.delete(key)
  }

  const read = (key: string) => {
    // `resume` reads the key when the tab is shown.
    if (document.visibilityState === "hidden") return

    if (!subscribed(key)) clear(key)
    // A read already in flight answers for this one: its result clears or reschedules the retry.
    else if (!cache.get(key)?.isValidating) void mutate(key)
  }

  return {
    clear,
    failed(key: string, error: Error) {
      const failures = (retries.get(key)?.failures ?? 0) + 1
      clear(key)

      // A coded 401 also ends here; auth-expired handles the redirect.
      if (isPermanentFailure(error) || !subscribed(key)) return
      retries.set(key, { failures, timer: setTimeout(() => read(key), retryDelay(failures)) })
    },
    // Deferred like SWR's own focus refresh, which goes first: a key it already read has no retry
    // left or a new one.
    resume: () => {
      const waiting = [...retries]
      setTimeout(() => {
        for (const [key, retry] of waiting) if (retries.get(key) === retry) read(key)
      })
    },
    clearAll() {
      for (const key of retries.keys()) clear(key)
    },
  }
}

export function SWRProvider({ children }: { children: React.ReactNode }) {
  const { cache, mutate } = useSWRConfig()
  const [retries] = useState(() => createRetries(cache, mutate))

  useEffect(() => {
    document.addEventListener("visibilitychange", retries.resume)

    return () => {
      document.removeEventListener("visibilitychange", retries.resume)
      retries.clearAll()
    }
  }, [retries])

  return (
    <SWRConfig
      value={{
        revalidateOnFocus: true,
        revalidateOnReconnect: true,
        dedupingInterval: 2000,
        // SWR's interval polling skips a key while it holds an error, so `retries` is what brings
        // a panel back.
        shouldRetryOnError: false,
        onSuccess: (_data, key) => { retries.clear(key) },
        onError: (error: Error, key) => {
          retries.failed(key, error)

          if (!isAuthenticationFailure(error)) {
            console.error("SWR Error:", error)
          }
        },
      }}
    >
      {children}
    </SWRConfig>
  )
}
