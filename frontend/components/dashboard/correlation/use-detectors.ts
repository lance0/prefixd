"use client"

import { useMemo } from "react"
import { useCorroboratorActivity, useDayOfReports, useHealthDetail, useNewestReports } from "@/hooks/use-api"
import type { CorrelationConfig, Event } from "@/lib/api"
import { activityOf, detectorsOf, heartbeatOf, isConfirming, watchEvidenceOf, type Activity, type Detector, type Heartbeat } from "@/lib/detectors"

export interface DetectorRow extends Detector {
  activity: Activity
  heartbeat: Heartbeat | null
}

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

/** The detectors, with what each of them reported and when it last called in. */
export function useDetectors(config: CorrelationConfig): Detectors {
  const day = useDayOfReports()
  const confirming = useCorroboratorActivity()
  // One shared health read for every row: the page adds no request per detector.
  const health = useHealthDetail()
  const today = day.isOld ? undefined : day.data
  const signals = confirming.isOld ? undefined : confirming.data
  const isHealthCurrent = health.data !== undefined && !health.error && !health.isStale
  const loading = health.data === undefined && !health.error
  const evidence = useMemo(() => watchEvidenceOf(health.data, isHealthCurrent, loading), [health.data, isHealthCurrent, loading])

  const { detectors, showHeartbeats } = useMemo(() => {
    const watched = health.data && Array.isArray(health.data.detector_watches)
      ? health.data.detector_watches.flatMap((watch) => (typeof watch?.source === "string" ? [watch.source] : []))
      : []
    const reporting = [...(today?.events ?? []).map(({ source }) => source), ...(signals ?? []).map(({ source }) => source)]

    const detectors = detectorsOf(config, reporting, watched)
    const showHeartbeats = watched.length > 0 || detectors.some(({ settings }) => settings?.heartbeat_interval_seconds != null)

    return { detectors, showHeartbeats }
  }, [config, today, signals, health.data])

  const seen = new Set(today?.events.map(({ source }) => source))
  const silent = today ? detectors.filter((detector) => !isConfirming(detector) && !seen.has(detector.name)).map(({ name }) => name) : NONE
  const newest = useNewestReports(silent.length > 0 ? silent : null)
  // Without the day nobody asks for the newest reports, and an earlier answer is still there.
  const reads = { day: today, confirming: signals, newest: today && !newest.isOld ? newest.data : undefined }

  return {
    rows: detectors.map((detector) => ({
      ...detector,
      activity: activityOf(detector, reads, today?.start ?? 0),
      heartbeat: showHeartbeats ? heartbeatOf(detector, evidence) : null,
    })),
    reports: today?.events,
    isCut: today?.has_more ?? false,
    isLoading: day.isLoading || confirming.isLoading || newest.isLoading,
    isOld: day.isOld || confirming.isOld || newest.isOld,
    retry: () => { void Promise.all([day.mutate(), confirming.mutate(), newest.mutate(), health.mutate()]) },
  }
}
