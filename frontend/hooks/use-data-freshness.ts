"use client"

import { useEffect, useState, useSyncExternalStore } from "react"
import type { ConnectionState } from "@/hooks/use-websocket-types"
import { useEverySecond } from "@/hooks/use-controller-now"
import { dataFreshness, getApiReceipt, subscribeApiReceipt, type DataFreshness, type FreshnessState } from "@/lib/freshness"

/** Freshness of on-screen data, re-evaluated every second so age and staleness never freeze. */
export function useDataFreshness(connection: ConnectionState): DataFreshness {
  const receipt = useSyncExternalStore(subscribeApiReceipt, getApiReceipt, getApiReceipt)
  const [startedAt] = useState(() => performance.now())
  const [now, setNow] = useState(startedAt)

  useEffect(() => {
    const timer = setInterval(() => setNow(performance.now()), 1000)

    return () => clearInterval(timer)
  }, [])

  return dataFreshness(connection, receipt, now, startedAt)
}

/** Only the state, for a view that must not render again every second for the age. */
export function useFreshnessState(connection: ConnectionState): FreshnessState {
  const [startedAt] = useState(() => performance.now())

  return useEverySecond(() => dataFreshness(connection, getApiReceipt(), performance.now(), startedAt).state)
}
