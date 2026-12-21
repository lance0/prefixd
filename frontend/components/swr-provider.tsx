"use client"

import { useEffect, useState } from "react"
import { SWRConfig } from "swr"
import { isAuthenticationFailure, isPermanentFailure } from "@/lib/api"

const RETRY_BASE_MS = 5000
const RETRY_CAP_MS = 30_000

/** Exponential up to the cap, over the upper half of each delay so panels don't retry in step. */
function retryDelay(retryCount: number): number {
  return Math.min(RETRY_CAP_MS, RETRY_BASE_MS * 2 ** retryCount) * (0.5 + Math.random() / 2)
}

const isHidden = () => document.visibilityState === "hidden"

interface PendingRetry {
  timer: ReturnType<typeof setTimeout>
  /** Came due while the tab was hidden; runs when it is shown. */
  due: boolean
  run: () => void
}

/** At most one pending retry per SWR key, however many components or refreshes hit the error. */
function createRetries() {
  const pending = new Map<string, PendingRetry>()

  const cancel = (key: string) => {
    clearTimeout(pending.get(key)?.timer)
    pending.delete(key)
  }

  const fire = (key: string, retry: PendingRetry) => {
    if (isHidden()) {
      retry.due = true

      return
    }

    pending.delete(key)
    retry.run()
  }

  return {
    cancel,
    schedule(key: string, delay: number, run: () => void) {
      cancel(key)
      const retry: PendingRetry = { due: false, run, timer: setTimeout(() => fire(key, retry), delay) }
      pending.set(key, retry)
    },
    runDue() {
      if (isHidden()) return

      for (const [key, retry] of pending) if (retry.due) fire(key, retry)
    },
    cancelAll() {
      for (const key of pending.keys()) cancel(key)
    },
  }
}

export function SWRProvider({ children }: { children: React.ReactNode }) {
  const [retries] = useState(createRetries)

  useEffect(() => {
    document.addEventListener("visibilitychange", retries.runDue)

    return () => {
      document.removeEventListener("visibilitychange", retries.runDue)
      retries.cancelAll()
    }
  }, [retries])

  return (
    <SWRConfig
      value={{
        revalidateOnFocus: true,
        revalidateOnReconnect: true,
        dedupingInterval: 2000,
        // SWR schedules no retry for a failure in a hidden tab, so showing the tab must always
        // refresh. Throttled, a quick hide and show would leave the key without any retry.
        focusThrottleInterval: 0,
        // SWR's interval polling skips a key while it holds an error, so these retries are what
        // brings a panel back: they continue until a success or a permanent answer.
        onErrorRetry: (error, key, _config, revalidate, options) => {
          // A coded 401 also ends here; auth-expired handles the redirect.
          if (isPermanentFailure(error)) {
            retries.cancel(key)

            return
          }

          retries.schedule(key, retryDelay(options.retryCount), () => { void revalidate(options) })
        },
        onSuccess: (_data, key) => { retries.cancel(key) },
        onError: (error) => {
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
