"use client"

import { useMemo } from "react"
import { useCorroboratorActivity, useDayOfReports, useNewestReports } from "@/hooks/use-api"
import type { CorrelationConfig, Event } from "@/lib/api"
import { activityOf, detectorsOf, isConfirming, type Activity, type Detector } from "@/lib/detectors"

export interface DetectorRow extends Detector { activity: Activity }

export interface Detectors {
  rows: DetectorRow[]
  /** The newest reports of the last 24 hours, or undefined when they are not known. */
  reports: Event[] | undefined
  /** Only the newest 1,000 of the day are there. */
  isCut: boolean
  /** The first answer is on its way. */
  isLoading: boolean
  /** One of the reads failed or takes too long. */
  isOld: boolean
  retry: () => void
}

const NONE: string[] = []

/** The detectors, with what each of them reported. An answer that could not be read again is no answer. */
export function useDetectors(config: CorrelationConfig): Detectors {
  const day = useDayOfReports()
  const confirming = useCorroboratorActivity()
  const today = day.isOld ? undefined : day.data
  const signals = confirming.isOld ? undefined : confirming.data

  const detectors = useMemo(
    () => detectorsOf(config, [...(today?.events ?? []).map(({ source }) => source), ...(signals ?? []).map(({ source }) => source)]),
    [config, today, signals],
  )

  const seen = new Set(today?.events.map(({ source }) => source))
  const silent = today ? detectors.filter((detector) => !isConfirming(detector) && !seen.has(detector.name)).map(({ name }) => name) : NONE
  const newest = useNewestReports(silent.length > 0 ? silent : null)
  // Without the day an earlier answer is still there, and nothing says how old it is.
  const reads = { day: today, confirming: signals, newest: today && !newest.error ? newest.data : undefined }

  return {
    rows: detectors.map((detector) => ({ ...detector, activity: activityOf(detector, reads, today?.start ?? 0) })),
    reports: today?.events,
    isCut: today?.has_more ?? false,
    isLoading: day.isLoading || confirming.isLoading || newest.isLoading,
    isOld: day.isOld || confirming.isOld || newest.error !== undefined,
    retry: () => { void Promise.all([day.mutate(), confirming.mutate(), newest.mutate()]) },
  }
}
