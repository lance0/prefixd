"use client"

import { useCallback, useEffect, useRef, useState } from "react"
import { useSWRConfig, type SWRResponse } from "swr"
import { toast } from "sonner"
import { useAuth } from "@/hooks/use-auth"
import { refreshConfiguration } from "@/hooks/use-api"
import { reloadConfig, reloadStatus, requestOutcomeUnknown } from "@/lib/api"
import { conflictReasonOf, type ConflictReason } from "@/lib/config-revision"

export interface ConfigDraft<T> {
  /** The version the open draft started from; null while nothing is being edited. */
  base: T | null
  /** The version on the controller, once it differs from `base`. */
  newer: T | null
  conflict: ConflictReason | null
  /** The controller sends no revision, so nothing can be saved safely. */
  unsupported: boolean
  saveBlocked: boolean
  /** A save, reload or read is running; the editor stays locked. */
  busy: boolean
  /** The latest version could not be read. */
  problem: Error | null
  /** The last save landed, but the version after it could not be read. */
  savedUnread: boolean
  /** A save got no clear answer, so `newer` may be that save. */
  maybeOwn: boolean
  /** Starts a draft from the version on screen, or starts again from a newer one. */
  start: () => void
  end: () => void
  /** True once saved, false when refused by a conflict; throws any other failure. */
  save: (put: (revision: string) => Promise<T>) => Promise<boolean>
  retry: () => Promise<void>
  /** Loads the file from disk on the controller, then reads the result. */
  reload: () => Promise<void>
}

function asError<E>(cause: E): Error {
  return cause instanceof Error ? cause : new Error(String(cause))
}

/**
 * Ties a draft to the version it started from. The editor owns the draft itself.
 *
 * Every read goes through SWR's mutate, which drops the answers of reads that overlap it, so
 * replies are ordered by request. Revisions come from content and can come back; they never
 * decide which reply is newer.
 *
 * `section` is this document's key in a reload result.
 */
export function useConfigDraft<T extends { revision: string }>(
  section: "playbooks" | "alerting" | "correlation",
  { data, error, mutate }: SWRResponse<T, Error>,
  read: () => Promise<T>,
): ConfigDraft<T> {
  const { operator, refresh } = useAuth()
  const { mutate: mutateAll } = useSWRConfig()
  const [base, setBase] = useState<T | null>(null)
  const [refused, setRefused] = useState<ConflictReason | null>(null)
  const [problem, setProblem] = useState<Error | null>(null)
  const [savedUnread, setSavedUnread] = useState(false)
  const [maybeOwn, setMaybeOwn] = useState(false)
  const [saving, setSaving] = useState(false)
  const [reading, setReading] = useState(false)

  const mounted = useRef(false)

  useEffect(() => {
    mounted.current = true

    return () => { mounted.current = false }
  }, [])

  const newer = base && data && !saving && data.revision !== base.revision ? data : null
  const conflict = newer ? "version_changed" : refused
  const unsupported = Boolean(data && !data.revision)
  const saveBlocked = conflict !== null || unsupported

  const reset = (next: T | null) => {
    setBase(next)
    setRefused(null)
    setProblem(null)
    setMaybeOwn(false)
  }

  const start = useCallback(() => { if (data) reset(data) }, [data])
  const end = useCallback(() => reset(null), [])

  /** Reads the controller's version, never a cached copy. Returns whether it answered. */
  const latest = async () => {
    setReading(true)

    try {
      const next = await mutate(() => read(), { revalidate: false })
      setProblem(null)
      setSavedUnread(false)
      // An unchanged revision says nothing about the file on disk or a pending restart.
      setRefused((reason) => reason === "version_changed" || next?.revision !== base?.revision ? null : reason)

      return true
    } catch (cause) {
      setProblem(asError(cause))

      return false
    } finally {
      setReading(false)
    }
  }

  const save = async (put: (revision: string) => Promise<T>) => {
    if (!base?.revision || saveBlocked || saving || reading) return false
    setSaving(true)

    try {
      const session = await refresh()

      // The page went away while the check ran, perhaps because someone else signed in.
      if (!mounted.current) return false

      if (session === undefined) throw new Error("Your session could not be checked, so nothing was saved. Retry.")

      // RequireAuth drops the previous person's drafts with the page.
      if (session?.id !== operator?.id || session?.role !== operator?.role) return false

      let unread = false

      await mutate(async () => {
        const saved = await put(base.revision)

        // Someone else may have saved since, so the reply is not the latest version.
        return read().catch(() => {
          unread = true

          return saved
        })
      }, { revalidate: false })
      end()
      setSavedUnread(unread)

      return true
    } catch (cause) {
      const failure = asError(cause)
      const reason = conflictReasonOf(failure)

      const unknown = requestOutcomeUnknown(failure)

      if (reason) setRefused(reason)

      if (unknown) setMaybeOwn(true)

      if (reason || unknown) await latest()

      if (!reason) throw failure

      return false
    } finally {
      setSaving(false)
    }
  }

  const reload = async () => {
    setReading(true)
    let restart = false

    try {
      const outcome = await reloadConfig()
      const status = reloadStatus(outcome)
      restart = outcome.restart_required.some((key) => key.split(".")[0] === section)

      if (status.tone !== "ok") toast.warning(status.text)
      await refreshConfiguration(mutateAll)
    } catch (cause) {
      setProblem(new Error(reloadStatus(asError(cause)).text))
      setReading(false)

      return
    }

    if (await latest()) setRefused(restart ? "restart_required" : null)
  }

  return {
    base,
    newer,
    conflict,
    unsupported,
    saveBlocked,
    busy: saving || reading,
    problem: problem ?? (data ? error ?? null : null),
    savedUnread,
    maybeOwn,
    start,
    end,
    save,
    retry: async () => { await latest() },
    reload,
  }
}

/** Closes a delete confirmation once the configuration it was opened on is no longer the latest. */
export function useStaleConfirmation<T>(draft: ConfigDraft<T>, name: string | null, close: () => void) {
  const stale = name !== null && draft.newer !== null && !draft.busy

  useEffect(() => {
    if (!stale) return
    toast.warning(draft.maybeOwn
      ? `The controller did not confirm the removal, but the configuration changed. Check whether "${name}" is still there.`
      : `The configuration changed while you were confirming. Check "${name}" before you remove it.`)
    close()
  })
}
