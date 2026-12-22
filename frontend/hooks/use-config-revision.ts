"use client"

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import type { KeyedMutator } from "swr"
import { conflictReasonOf, type ConflictReason } from "@/lib/config-revision"

interface Revisioned {
  revision: string
}

export interface ConfigConflict {
  reason: ConflictReason
  refusedRevision: string
}

interface BaseState<T, S> {
  revision: string
  snapshot: S
  data: T
}

export interface UseConfigRevisionOptions<T extends Revisioned, S> {
  server: T | undefined
  error: Error | undefined
  mutate: KeyedMutator<T>
  extract: (data: T) => S
  equals: (a: S, b: S) => boolean
  draft: S | null
  onFollow?: (snapshot: S) => void
  forceDirty?: boolean
}

export interface UseConfigRevisionResult<T, S> {
  baseRevision: string | null
  baseSnapshot: S | null
  latest: T | undefined
  latestSnapshot: S | null
  dirty: boolean
  hasNewer: boolean
  conflict: ConfigConflict | null
  conflictKind: ConflictReason | null
  saveBlocked: boolean
  reviewOpen: boolean
  setReviewOpen: (open: boolean) => void
  syncError: Error | null
  refreshing: boolean
  refresh: () => Promise<T | null>
  reportConflict: (error: Error) => Promise<boolean>
  rebaseDraft: () => void
  discardDraft: () => Promise<T | null>
  commitSave: (response: T) => Promise<void>
  clearConflict: () => void
}

/**
 * Keeps a draft tied to the revision it started from while following newer
 * server versions only when the draft is clean. Refetches cannot replace a
 * dirty draft or move a clean editor backward to a revision a save superseded.
 */
export function useConfigRevision<T extends Revisioned, S>({
  server,
  error,
  mutate,
  extract,
  equals,
  draft,
  onFollow,
  forceDirty = false,
}: UseConfigRevisionOptions<T, S>): UseConfigRevisionResult<T, S> {
  const [latest, setLatest] = useState<T | undefined>(server)
  const latestRef = useRef<T | undefined>(server)
  const superseded = useRef(new Set<string>())
  const [syncError, setSyncError] = useState<Error | null>(null)
  const [refreshing, setRefreshing] = useState(false)

  const [base, setBaseState] = useState<BaseState<T, S> | null>(null)
  const baseRef = useRef<BaseState<T, S> | null>(null)
  const draftRef = useRef(draft)
  draftRef.current = draft
  const extractRef = useRef(extract)
  extractRef.current = extract
  const equalsRef = useRef(equals)
  equalsRef.current = equals
  const onFollowRef = useRef(onFollow)
  onFollowRef.current = onFollow

  const [conflict, setConflict] = useState<ConfigConflict | null>(null)
  const [reviewOpen, setReviewOpen] = useState(false)

  const setBase = useCallback((next: BaseState<T, S> | null) => {
    baseRef.current = next
    setBaseState(next)
  }, [])

  useEffect(() => {
    if (!server || superseded.current.has(server.revision)) return

    latestRef.current = server
    setLatest(server)
  }, [server])

  useEffect(() => {
    if (error) setSyncError(error)
    else if (server && !superseded.current.has(server.revision)) setSyncError(null)
  }, [error, server])

  const fetchLatest = useCallback(async (): Promise<T | null> => {
    setRefreshing(true)

    try {
      const fresh = await mutate()

      if (!fresh) {
        setSyncError(new Error("The latest configuration could not be read."))

        return null
      }

      if (!superseded.current.has(fresh.revision)) {
        latestRef.current = fresh
        setLatest(fresh)
      }

      setSyncError(null)

      return latestRef.current ?? fresh
    } catch (cause) {
      setSyncError(cause instanceof Error ? cause : new Error(String(cause)))

      return null
    } finally {
      setRefreshing(false)
    }
  }, [mutate])

  const accept = useCallback(
    async (next: T, supersedeRevisions: string[]) => {
      for (const revision of supersedeRevisions) {
        if (revision && revision !== next.revision) superseded.current.add(revision)
      }

      latestRef.current = next
      setLatest(next)
      setSyncError(null)

      try {
        await mutate(next, { revalidate: false })
      } catch {
        // The local response and revision remain authoritative for this editor.
      }
    },
    [mutate],
  )

  const dirty = Boolean(
    forceDirty || (draft !== null && (base === null || !equals(draft, base.snapshot))),
  )

  const latestSnapshot = useMemo(
    () => (latest ? extract(latest) : null),
    [latest, extract],
  )

  const baseSnapshot = base?.snapshot ?? null
  const baseRevision = base?.revision ?? null
  const hasNewer = Boolean(dirty && latest && base && latest.revision !== base.revision)

  useEffect(() => {
    if (conflict && latest && base && latest.revision !== base.revision) {
      setConflict(null)
    }
  }, [conflict, latest, base])

  useEffect(() => {
    if (!latest) return

    const nextSnapshot = extractRef.current(latest)
    const currentBase = baseRef.current

    if (!currentBase) {
      setBase({ revision: latest.revision, snapshot: nextSnapshot, data: latest })

      return
    }

    const currentDraft = draftRef.current

    const currentDirty = forceDirty || (
      currentDraft !== null && !equalsRef.current(currentDraft, currentBase.snapshot)
    )

    if (currentDirty || currentBase.revision === latest.revision) return

    setBase({ revision: latest.revision, snapshot: nextSnapshot, data: latest })

    if (currentDraft !== null) {
      if (onFollowRef.current) onFollowRef.current(nextSnapshot)
      else draftRef.current = nextSnapshot
    }

    setConflict(null)
    setReviewOpen(false)
  }, [forceDirty, latest, base, draft, setBase])

  const conflictKind: ConflictReason | null = conflict
    ? conflict.reason
    : hasNewer
      ? "version_changed"
      : null

  const reportConflict = useCallback(
    async (cause: Error): Promise<boolean> => {
      const reason = conflictReasonOf(cause)

      if (!reason) return false

      setConflict({
        reason,
        refusedRevision: baseRef.current?.revision ?? "",
      })
      setReviewOpen(false)
      await fetchLatest()

      return true
    },
    [fetchLatest],
  )

  const rebaseDraft = useCallback(() => {
    const candidate = latestRef.current
    const currentBase = baseRef.current

    if (!candidate || !currentBase) return

    if (currentBase.revision !== candidate.revision) {
      superseded.current.add(currentBase.revision)
    }

    setBase({
      revision: candidate.revision,
      snapshot: extractRef.current(candidate),
      data: candidate,
    })
    setConflict(null)
    setReviewOpen(false)
  }, [setBase])

  const discardDraft = useCallback(async (): Promise<T | null> => {
    const fresh = await fetchLatest()

    if (!fresh) return null

    const currentBase = baseRef.current

    if (currentBase && currentBase.revision !== fresh.revision) {
      superseded.current.add(currentBase.revision)
    }

    setBase({
      revision: fresh.revision,
      snapshot: extractRef.current(fresh),
      data: fresh,
    })
    setConflict(null)
    setReviewOpen(false)

    return fresh
  }, [fetchLatest, setBase])

  const commitSave = useCallback(
    async (response: T) => {
      const currentBase = baseRef.current

      await accept(
        response,
        currentBase && currentBase.revision !== response.revision
          ? [currentBase.revision]
          : [],
      )
      setBase({
        revision: response.revision,
        snapshot: extractRef.current(response),
        data: response,
      })
      setConflict(null)
      setReviewOpen(false)
    },
    [accept, setBase],
  )

  const clearConflict = useCallback(() => {
    setConflict(null)
    setReviewOpen(false)
  }, [])

  return {
    baseRevision,
    baseSnapshot,
    latest,
    latestSnapshot,
    dirty,
    hasNewer,
    conflict,
    conflictKind,
    saveBlocked: dirty && (conflict !== null || hasNewer),
    reviewOpen,
    setReviewOpen,
    syncError,
    refreshing,
    refresh: fetchLatest,
    reportConflict,
    rebaseDraft,
    discardDraft,
    commitSave,
    clearConflict,
  }
}

/** Browser warning while a configuration draft has unsaved changes. */
export function useUnsavedChangesWarning(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return

    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ""
    }

    window.addEventListener("beforeunload", warn)

    return () => window.removeEventListener("beforeunload", warn)
  }, [dirty])
}
