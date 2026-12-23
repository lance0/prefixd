"use client"

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react"
import { useSWRConfig, type ScopedMutator, type SWRResponse } from "swr"
import { toast } from "@/components/ui/toast"
import { RELOAD_ALTERNATIVE, useProtectionLossConfirmation } from "@/components/dashboard/protection-loss-dialog"
import { useAuth } from "@/hooks/use-auth"
import { refreshConfiguration } from "@/hooks/use-api"
import { protectionLossSamplesText, reloadConfig, reloadStatus, requestOutcomeUnknown, type ReloadResponse } from "@/lib/api"
import { conflictReasonOf, type ConflictReason } from "@/lib/config-revision"

export interface SaveFailure<T> {
  reason: ConflictReason | null
  latest: T | null
}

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
  save: (
    put: (revision: string) => Promise<T>,
    from?: T,
    onFailure?: (failure: SaveFailure<T>) => void,
  ) => Promise<boolean>
  /** Records a conflict or unknown result from a check-only request that wrote nothing; true when refused by a conflict. */
  refuse: (cause: unknown) => Promise<boolean>
  retry: () => Promise<void>
  /** Loads the file from disk on the controller, then reads the result. */
  reload: () => Promise<void>
  /** Confirmation dialog for a reload refused by protection loss; render once with the draft. */
  protectionDialog: ReactNode
}

function asError<E>(cause: E): Error {
  return cause instanceof Error ? cause : new Error(String(cause))
}

/** Brings each mounted draft up to date after a reload. */
const drafts = new Set<(outcome: ReloadResponse) => Promise<void>>()

const reloadListeners = new Set<() => void>()

/** Runs when a reload starts and again when it ends, even if it fails. */
export function useReloadBoundary(run: () => void) {
  useEffect(() => {
    reloadListeners.add(run)

    return () => { reloadListeners.delete(run) }
  })
}

/** Reloads the files on the controller, then rereads every section and settles the open drafts. */
export async function reloadConfiguration(mutate: ScopedMutator, confirmProtectionLoss?: string): Promise<ReloadResponse> {
  const announce = () => reloadListeners.forEach((run) => run())
  announce()

  try {
    const outcome = await reloadConfig(confirmProtectionLoss !== undefined ? { confirmProtectionLoss } : undefined)
    await refreshConfiguration(mutate)
    await Promise.all([...drafts].map((settle) => settle(outcome)))

    return outcome
  } finally {
    announce()
  }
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
  const protection = useProtectionLossConfirmation()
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

  /** Reads the controller's version, never a cached copy. */
  const latest = async (): Promise<T | null> => {
    setReading(true)

    try {
      const next = await mutate(() => read(), { revalidate: false })
      setProblem(null)
      setSavedUnread(false)
      // An unchanged revision says nothing about the file on disk or a pending restart.
      setRefused((reason) => reason === "version_changed" || next?.revision !== base?.revision ? null : reason)

      return next ?? null
    } catch (error_) {
      setProblem(asError(error_))

      return null
    } finally {
      setReading(false)
    }
  }

  const recordFailure = async (cause: unknown, wrote: boolean): Promise<SaveFailure<T>> => {
    const failure = asError(cause)
    const reason = conflictReasonOf(failure)
    const unknown = requestOutcomeUnknown(failure)

    if (reason) setRefused(reason)

    if (unknown && wrote) setMaybeOwn(true)

    const latestVersion = reason || unknown ? await latest() : null

    return { reason, latest: latestVersion }
  }

  const save = async (
    put: (revision: string) => Promise<T>,
    from?: T,
    onFailure?: (failure: SaveFailure<T>) => void,
  ) => {
    const source = from ?? base

    if (!source?.revision || saveBlocked || saving || reading) return false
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
        const saved = await put(source.revision)

        // Someone else may have saved since, so the reply is not the latest version.
        return read().catch(() => {
          unread = true

          return saved
        })
      }, { revalidate: false })
      end()
      setSavedUnread(unread)

      return true
    } catch (error_) {
      const failure = asError(error_)
      const result = await recordFailure(failure, true)

      onFailure?.(result)

      if (!result.reason) throw failure

      return false
    } finally {
      setSaving(false)
    }
  }

  const settle = async (outcome: ReloadResponse) => {
    // A save reads the result itself.
    if (!base || saving || (await latest()) === null) return
    setRefused(outcome.restart_required.some((key) => key.split(".")[0] === section) ? "restart_required" : null)
  }

  // Runs after every render, so a reload never settles a draft from an older one.
  useEffect(() => {
    drafts.add(settle)

    return () => { drafts.delete(settle) }
  })

  const reload = async () => {
    setReading(true)

    try {
      await protection.run({
        action: (confirmProtectionLoss) => reloadConfiguration(mutateAll, confirmProtectionLoss),
        confirmLabel: "Confirm reload",
        alternative: RELOAD_ALTERNATIVE,
        onResult: (outcome) => {
          const status = reloadStatus(outcome)
          const description = status.protection ? protectionLossSamplesText(status.protection) : null
          const options = description ? { description } : undefined

          if (status.tone !== "ok") toast.warning(status.text, options)
          else if (status.protection) toast.success(status.text, options)
        },
        onError: (error) => {
          setProblem(new Error(reloadStatus(error).text))
        },
      })
    } finally {
      setReading(false)
    }
  }

  return {
    base,
    newer,
    conflict,
    unsupported,
    saveBlocked,
    busy: saving || reading || protection.busy,
    problem: problem ?? (data ? error ?? null : null),
    savedUnread,
    maybeOwn,
    start,
    end,
    save,
    refuse: async (cause: unknown) => (await recordFailure(cause, false)).reason !== null,
    retry: async () => { await latest() },
    reload,
    protectionDialog: protection.dialog,
  }
}
