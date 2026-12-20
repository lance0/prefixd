"use client"

import { useEffect, useEffectEvent, useRef, useState } from "react"
import { useWithdrawalCache } from "@/hooks/use-api"
import { checkWithdrawalById, withdrawalTargetState, withdrawMitigation, type Mitigation } from "@/lib/api"

export const WITHDRAWAL_PENDING_NOTE = "Cleanup may still be pending; a pending request retains its original recorded reason."

interface Options {
  target: Mitigation | null
  live: Mitigation | undefined
  onAuditRefresh?: () => void
  onRecovered: (fresh: Mitigation) => void
}

type Failure = { kind: "not_saved" | "checking" | "unknown" | "retryable"; message: string }

/** A page change is not a withdrawal receipt. Only a fresh lookup of this ID can settle an unknown answer. */
export function useSingleWithdrawal({ target, live, onAuditRefresh, onRecovered }: Options) {
  const patch = useWithdrawalCache()
  const [failure, setFailure] = useState<Failure | null>(null)
  const session = useRef(0)
  const id = target?.mitigation_id
  const checking = failure?.kind === "checking" || failure?.kind === "unknown"
  const targetState = withdrawalTargetState(live)

  function reset() {
    session.current++
    setFailure(null)
  }

  const settle = useEffectEvent(async (row: Mitigation, kind: "retryable" | "withdrawn" | "pending" | "inactive", attempt: number) => {
    await patch(new Map([[row.mitigation_id, () => row]]), false)

    if (attempt !== session.current) return

    if (kind === "retryable") {
      setFailure({ kind, message: "The mitigation is still active and no withdrawal is pending. Retry the withdrawal if needed." })
    } else {
      reset()
      onRecovered(row)
    }
  })

  useEffect(() => {
    if (!id || !checking) return
    const attempt = session.current
    let timer: number | undefined
    let cancelled = false

    async function check(targetId: string) {
      const read = await checkWithdrawalById(targetId)

      if (cancelled || attempt !== session.current) return

      if (read.kind === "fresh" && read.result.kind !== "unknown") {
        await settle(read.result.row, read.result.kind, attempt)

        return
      }

      const cause = read.kind === "unreadable" ? "the controller could not be read" : "the controller did not report whether a withdrawal is pending"
      setFailure({ kind: "unknown", message: `Withdrawal state unknown: ${cause}. Refresh before retrying.` })
      timer = window.setTimeout(() => { void check(targetId) }, 5000)
    }

    void check(id)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [checking, id])

  async function withdraw(reason: string) {
    if (!id || checking || targetState !== "actionable") return false
    const attempt = session.current
    setFailure(null)
    const result = await withdrawMitigation(id, reason)

    if (attempt !== session.current) return false

    if (result.outcome === "not_saved") {
      setFailure({ kind: "not_saved", message: result.error })

      return false
    }

    onAuditRefresh?.()

    if (result.outcome === "unknown") {
      void patch(new Map([[id, (row) => ({ ...row, withdrawal_pending: undefined })]]), false)
      setFailure({ kind: "checking", message: result.error })

      return false
    }

    const update = result.outcome === "pending"
      ? { status: result.status, withdrawal_pending: result.pending }
      : { ...result.mitigation, withdrawal_pending: null }

    void patch(new Map([[id, (row) => ({ ...row, ...update })]]), true)

    return true
  }

  const blocked = !checking && targetState !== "actionable"

  const stateError = targetState === "pending"
    ? "A withdrawal is already pending for this mitigation."
    : targetState === "unknown" ? "Withdrawal state unknown; refresh before withdrawing." : "This mitigation is no longer active."

  const errorDetail = blocked ? WITHDRAWAL_PENDING_NOTE
    : failure?.kind === "not_saved" ? "This attempt saved no withdrawal and sent no delete. An earlier request may still be pending."
      : failure?.kind === "checking" ? "Checking the current withdrawal state; retry is disabled until the fresh read decides."
        : undefined

  return { targetState, confirmDisabled: checking || blocked, error: blocked ? stateError : failure?.message ?? null, errorDetail, withdraw, reset }
}
