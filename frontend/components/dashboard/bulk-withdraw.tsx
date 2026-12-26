"use client"

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { X } from "lucide-react"
import { elementOf, mainContent } from "@/components/dashboard/details"
import type { Picking } from "@/components/dashboard/list"
import { RuleAction } from "@/components/dashboard/rule-parts"
import { AddedAgain, WithdrawConfirmDialog } from "@/components/dashboard/withdraw-confirm-dialog"
import { WithdrawalPendingPill } from "@/components/dashboard/withdrawal-pending"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { useWithdrawalCache } from "@/hooks/use-api"
import { WITHDRAWAL_PENDING_NOTE } from "@/hooks/use-withdrawal"
import {
  bulkWithdrawMitigations, checkWithdrawalById, formatRoutingScope, liveMitigationStatus, withdrawalState, withdrawalTargetState,
  type BulkWithdrawResult, type Mitigation, type WithdrawalPending, type WithdrawalRead,
} from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { formatTimeRemaining } from "@/lib/format"
import { actionWords } from "@/lib/rule-row"

/** The controller takes no more in one request. */
const MOST_PICKED = 100

type BulkWithdrawOutcome =
  | { kind: "withdrawn" }
  | { kind: "pending"; pending: WithdrawalPending; mitigationStatus: "active" | "escalated" }
  | { kind: "inactive" }
  | { kind: "failed"; error: string }
  | { kind: "unknown"; checked: boolean; error?: string }

function applyBulkResults(
  previous: Map<string, BulkWithdrawOutcome>,
  results: BulkWithdrawResult[],
  ids: string[],
): Map<string, BulkWithdrawOutcome> {
  const next = new Map(previous)
  const byId = new Map(results.map((result) => [result.mitigation_id, result]))

  for (const id of ids) {
    const result = byId.get(id)

    if (!result) {
      next.set(id, { kind: "unknown", checked: false })
      continue
    }

    switch (result.status) {
      case "withdrawn":
        next.set(id, { kind: "withdrawn" })
        break
      case "pending":
        next.set(id, {
          kind: "pending",
          pending: result.pending,
          mitigationStatus: result.mitigation_status,
        })
        break
      case "not_saved":
        next.set(id, result.code === "mitigation_not_active" ? { kind: "inactive" } : { kind: "failed", error: result.error })
        break
      case "unknown":
        next.set(id, { kind: "unknown", checked: false, error: result.error })
        break
    }
  }

  return next
}

function markBulkUnknown(
  previous: Map<string, BulkWithdrawOutcome>,
  ids: string[],
  error?: string,
): Map<string, BulkWithdrawOutcome> {
  const next = new Map(previous)

  for (const id of ids) next.set(id, { kind: "unknown", checked: false, error })

  return next
}

function reconcileBulkUnknown(
  previous: Map<string, BulkWithdrawOutcome>,
  reads: Map<string, WithdrawalRead>,
  ids: string[],
): Map<string, BulkWithdrawOutcome> {
  const next = new Map(previous)

  for (const id of ids) {
    const current = next.get(id)

    if (!current || current.kind !== "unknown" || current.checked) continue

    const read = reads.get(id)

    if (!read || read.kind === "unreadable") continue

    const result = read.result

    if (result.kind === "withdrawn") next.set(id, { kind: "withdrawn" })
    else if (result.kind === "inactive") next.set(id, { kind: "inactive" })
    else if (result.kind === "pending") {
      next.set(id, { kind: "pending", pending: result.pending, mitigationStatus: result.status })
    } else if (result.kind === "retryable") {
      next.set(id, { kind: "unknown", checked: true })
    }
  }

  return next
}

function countBulkOutcomes(outcomes: Map<string, BulkWithdrawOutcome>) {
  const counts = { withdrawn: 0, pending: 0, inactive: 0, failed: 0, unknownChecked: 0, unknownUnchecked: 0 }

  for (const outcome of outcomes.values()) {
    if (outcome.kind === "withdrawn") counts.withdrawn++
    else if (outcome.kind === "pending") counts.pending++
    else if (outcome.kind === "inactive") counts.inactive++
    else if (outcome.kind === "failed") counts.failed++
    else if (outcome.checked) counts.unknownChecked++
    else counts.unknownUnchecked++
  }

  return counts
}

function bulkTargetLabel(mitigation: Mitigation): string {
  const target = mitigation.dst_prefix || mitigation.victim_ip

  return mitigation.src_prefix ? `${target} from ${mitigation.src_prefix}` : target
}

function bulkTargetChange(
  snapshot: Mitigation,
  live: Mitigation | undefined,
  now: number,
  formatTime: (value: string | number | Date, now?: number) => string,
): string | null {
  if (!live) return "Not in the list any more; the controller checks its current state on withdrawal."

  if (!liveMitigationStatus(live.status)) {
    return `Ended while this dialog was open: status is now ${live.status}.`
  }

  const changes: string[] = []

  if (live.status !== snapshot.status) changes.push(`status is now ${live.status}`)
  const withdrawal = withdrawalState(live)

  if (withdrawal === "pending") changes.push("a withdrawal is pending")
  else if (withdrawal === "unknown") changes.push("withdrawal state is unknown")
  const liveScope = formatRoutingScope(live.vpn_scope)

  if (liveScope !== formatRoutingScope(snapshot.vpn_scope)) changes.push(`scope is now ${liveScope}`)

  if (live.action_type !== snapshot.action_type || live.rate_bps !== snapshot.rate_bps || live.dscp !== snapshot.dscp) {
    const liveAction = actionWords(live)

    if (live.rate_bps != null && snapshot.rate_bps != null && liveAction === actionWords(snapshot)) {
      changes.push(`rate changed from ${snapshot.rate_bps.toLocaleString("en-US")} bps to ${live.rate_bps.toLocaleString("en-US")} bps`)
    } else {
      changes.push(`action is now ${liveAction}`)
    }
  }

  if (live.expires_at !== snapshot.expires_at) changes.push(`expiry is now ${formatTime(live.expires_at, now)}`)

  return changes.length > 0 ? `Changed while this dialog was open: ${changes.join("; ")}.` : null
}

/** A rule that an operator can still withdraw. */
const canPick = (rule: Mitigation) => liveMitigationStatus(rule.status) && withdrawalState(rule) === "none"
const label = (rule: Mitigation) => `Select the rule for ${rule.victim_ip === "any" ? `traffic from ${rule.src_prefix}` : rule.victim_ip}`

/**
 * The withdrawal of several rules of a list: the boxes for its rows, and what stands above it.
 * `rows` is undefined while the list does not belong to its filters. `of` names the filters and the
 * order: what was picked in one list is not picked in the next, where it can be out of sight. The
 * confirmation closes with its list, unless a request was sent and its results are to be seen.
 */
export function useBulkWithdraw(rows: Mitigation[] | undefined, of: string): { picking: Picking<Mitigation>; above: ReactNode } {
  const { formatTime } = useTimeFormat()
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(new Set())
  const [pickedOf, setPickedOf] = useState(of)
  const [bulkWithdrawOpen, setBulkWithdrawOpen] = useState(false)
  const [bulkSent, setBulkSent] = useState(false)
  const [bulkWithdrawError, setBulkWithdrawError] = useState<string | null>(null)
  const [bulkSummary, setBulkSummary] = useState("")
  const [bulkTargets, setBulkTargets] = useState<Mitigation[]>([])
  const [bulkOutcomes, setBulkOutcomes] = useState<Map<string, BulkWithdrawOutcome>>(() => new Map())
  const [bulkChecking, setBulkChecking] = useState(false)

  if (pickedOf !== of) {
    setPickedOf(of)
    setSelectedIds(new Set())

    if (!bulkSent) {
      setBulkWithdrawOpen(false)
      setBulkTargets([])
    }
  }
  const bulkOutcomesRef = useRef<Map<string, BulkWithdrawOutcome>>(new Map())
  const bulkListIsGone = useRef(false)
  const bulkSession = useRef(0)
  const bulkRecheckAttempt = useRef(0)
  const bulkRecoveryTimer = useRef<number | null>(null)
  const bulkWithdrawTrigger = useRef<HTMLButtonElement | null>(null)
  const patchCachedMitigations = useWithdrawalCache()

  // Read by a request that began before the change.
  useEffect(() => { bulkListIsGone.current = true }, [of])

  const applyBulkOutcomes = (next: Map<string, BulkWithdrawOutcome>) => {
    bulkOutcomesRef.current = next
    setBulkOutcomes(next)
  }

  const clearBulkRecoveryTimer = () => {
    if (bulkRecoveryTimer.current !== null) {
      clearTimeout(bulkRecoveryTimer.current)
      bulkRecoveryTimer.current = null
    }
  }

  const closeBulkDialog = (summary?: string) => {
    bulkSession.current++
    bulkRecheckAttempt.current++
    clearBulkRecoveryTimer()
    setBulkWithdrawOpen(false)
    setBulkSent(false)
    setBulkWithdrawError(null)
    setBulkTargets([])
    applyBulkOutcomes(new Map())
    setBulkChecking(false)

    if (summary !== undefined) setBulkSummary(summary)
  }
  const selectableIds = useMemo(() => new Set((rows ?? []).filter(canPick).map((rule) => rule.mitigation_id)), [rows])

  useEffect(() => {
    if (bulkWithdrawOpen || !rows) return
    setSelectedIds((previous) => {
      const retained = [...previous].filter((id) => selectableIds.has(id))

      return retained.length === previous.size ? previous : new Set(retained)
    })
  }, [bulkWithdrawOpen, rows, selectableIds])

  const onPick = useCallback((ids: string[], isPicked: boolean) => {
    setSelectedIds((previous) => new Set(isPicked ? [...new Set([...previous, ...ids])].slice(0, MOST_PICKED) : [...previous].filter((id) => !ids.includes(id))))
  }, [])

  const finishBulk = (outcomes: Map<string, BulkWithdrawOutcome>, mode: "checking" | "final", checkingDetail?: string) => {
    const counts = countBulkOutcomes(outcomes)

    const failedIds = bulkTargets
      .filter((target) => outcomes.get(target.mitigation_id)?.kind === "failed")
      .map((target) => target.mitigation_id)

    const checkedUnknownIds = bulkTargets
      .filter((target) => {
        const outcome = outcomes.get(target.mitigation_id)

        return outcome?.kind === "unknown" && outcome.checked
      })
      .map((target) => target.mitigation_id)

    const retryIds = failedIds.length > 0 ? failedIds : checkedUnknownIds

    // The dialog still offers the retry, but the rules can be missing from the list that is there now.
    if (!bulkListIsGone.current) setSelectedIds(new Set(retryIds))

    if (mode === "final" && counts.failed === 0 && counts.unknownChecked === 0 && counts.unknownUnchecked === 0) {
      const summary = `${counts.withdrawn} completed locally${counts.pending ? `, ${counts.pending} pending` : ""}${counts.inactive ? `, ${counts.inactive} no longer active` : ""}.`
      closeBulkDialog(summary)

      return
    }

    const totalUnknown = counts.unknownChecked + counts.unknownUnchecked

    if (mode === "checking") {
      setBulkWithdrawError(
        checkingDetail
          ? `${checkingDetail} Checking the current state before retrying.`
          : `Withdrawal outcome is unknown for ${totalUnknown} target${totalUnknown === 1 ? "" : "s"} in this attempt. Checking the current state before retrying.`,
      )

      return
    }

    const parts: string[] = []

    if (counts.withdrawn > 0) parts.push(`${counts.withdrawn} completed locally`)

    if (counts.pending > 0) parts.push(`${counts.pending} pending`)

    if (counts.inactive > 0) parts.push(`${counts.inactive} no longer active`)

    if (counts.failed > 0) parts.push(`${counts.failed} not saved`)
    const summary = parts.join(", ")
    const prefix = summary ? `${summary}. ` : ""

    if (counts.unknownUnchecked > 0) {
      setBulkWithdrawError(`${prefix}Withdrawal state unknown for ${counts.unknownUnchecked} target${counts.unknownUnchecked === 1 ? "" : "s"}; refresh before retrying.`)
    } else if (counts.unknownChecked > 0) {
      setBulkWithdrawError(`${prefix}${counts.unknownChecked} target${counts.unknownChecked === 1 ? " is" : "s are"} still active with no withdrawal pending; retry unknown to withdraw again.`)
    } else if (counts.failed > 0) {
      setBulkWithdrawError(`${prefix}Retry the rules that were not saved.`)
    } else {
      setBulkWithdrawError(prefix)
    }
  }

  function scheduleBulkRecovery(outcomes: Map<string, BulkWithdrawOutcome>, session: number) {
    clearBulkRecoveryTimer()

    const unresolved: string[] = []

    for (const target of bulkTargets) {
      const outcome = outcomes.get(target.mitigation_id)

      if (outcome?.kind === "unknown" && !outcome.checked) unresolved.push(target.mitigation_id)
    }

    if (unresolved.length === 0) return

    bulkRecoveryTimer.current = window.setTimeout(() => {
      bulkRecoveryTimer.current = null

      if (session !== bulkSession.current) return

      startBulkRecheck(unresolved, session)
    }, 5000)
  }

  const startBulkRecheck = (ids: string[], session: number) => {
    clearBulkRecoveryTimer()
    const attempt = ++bulkRecheckAttempt.current
    setBulkChecking(true)

    void (async () => {
      try {
        const results = await Promise.all(ids.map(async (id) => [id, await checkWithdrawalById(id)] as const))

        if (session !== bulkSession.current || attempt !== bulkRecheckAttempt.current) return

        const reads = new Map<string, WithdrawalRead>()
        const patches = new Map<string, (mitigation: Mitigation) => Mitigation>()

        for (const [id, read] of results) {
          reads.set(id, read)

          if (read.kind === "fresh") patches.set(id, () => read.result.row)
        }

        if (patches.size > 0) await patchCachedMitigations(patches, false)

        if (session !== bulkSession.current || attempt !== bulkRecheckAttempt.current) return

        const next = reconcileBulkUnknown(bulkOutcomesRef.current, reads, ids)
        applyBulkOutcomes(next)
        setBulkChecking(false)
        finishBulk(next, "final")
        scheduleBulkRecovery(next, session)
      } catch {
        if (session !== bulkSession.current || attempt !== bulkRecheckAttempt.current) return

        setBulkChecking(false)
        finishBulk(bulkOutcomesRef.current, "final")
        scheduleBulkRecovery(bulkOutcomesRef.current, session)
      }
    })()
  }

  const handleBulkWithdraw = async (reason: string) => {
    if (bulkTargets.length === 0) return false
    setBulkSent(true)
    clearBulkRecoveryTimer()
    setBulkWithdrawError(null)
    const session = bulkSession.current
    const liveRows = new Map((rows ?? []).map((mitigation) => [mitigation.mitigation_id, mitigation]))
    const current = bulkOutcomesRef.current

    const failedIds = bulkTargets
      .filter((target) => current.get(target.mitigation_id)?.kind === "failed")
      .map((target) => target.mitigation_id)

    const checkedUnknownIds = bulkTargets
      .filter((target) => {
        const outcome = current.get(target.mitigation_id)

        return outcome?.kind === "unknown" && outcome.checked
      })
      .map((target) => target.mitigation_id)

    const requested = failedIds.length > 0
      ? failedIds
      : current.size === 0 ? bulkTargets.map((target) => target.mitigation_id) : checkedUnknownIds

    if (requested.length === 0) {
      scheduleBulkRecovery(current, session)

      return false
    }

    const nextCurrent = new Map(current)

    const idsToSend = requested.filter((id) => {
      const row = liveRows.get(id)
      const state = withdrawalTargetState(row)

      if (state === "actionable") return true

      if (state === "inactive") {
        nextCurrent.set(id, { kind: "inactive" })
      } else if (state === "pending" && row && liveMitigationStatus(row.status) && row.withdrawal_pending) {
        nextCurrent.set(id, { kind: "pending", pending: row.withdrawal_pending, mitigationStatus: row.status })
      } else {
        nextCurrent.set(id, { kind: "unknown", checked: false })
      }

      return false
    })

    if (idsToSend.length !== requested.length) {
      applyBulkOutcomes(nextCurrent)

      if (idsToSend.length === 0) {
        finishBulk(nextCurrent, "final")
        scheduleBulkRecovery(nextCurrent, session)

        return false
      }
    }

    const result = await bulkWithdrawMitigations(idsToSend, reason)

    if (session !== bulkSession.current) return false

    if (result.outcome === "not_saved") {
      if (nextCurrent.size > 0) {
        const next = new Map(nextCurrent)

        for (const id of idsToSend) next.set(id, { kind: "failed", error: result.error })

        applyBulkOutcomes(next)
        finishBulk(next, "final")
      } else {
        setBulkWithdrawError(result.error)
      }

      scheduleBulkRecovery(bulkOutcomesRef.current, session)

      return false
    }

    if (result.outcome === "unknown") {
      const next = markBulkUnknown(nextCurrent, idsToSend, result.error)
      applyBulkOutcomes(next)
      const unknownPatches = new Map<string, (mitigation: Mitigation) => Mitigation>()

      for (const id of idsToSend) {
        unknownPatches.set(id, (mitigation) => ({ ...mitigation, withdrawal_pending: undefined }))
      }

      void patchCachedMitigations(unknownPatches, false)
      finishBulk(next, "checking", result.error)
      startBulkRecheck(idsToSend, session)

      return false
    }

    const next = applyBulkResults(nextCurrent, result.response.results, idsToSend)
    applyBulkOutcomes(next)
    const unknownIds = idsToSend.filter((id) => next.get(id)?.kind === "unknown")
    const patches = new Map<string, (mitigation: Mitigation) => Mitigation>()

    for (const id of idsToSend) {
      const outcome = next.get(id)

      if (outcome?.kind === "pending") {
        const { mitigationStatus, pending } = outcome
        patches.set(id, (mitigation) => ({
          ...mitigation,
          status: mitigationStatus,
          withdrawal_pending: pending,
        }))
      } else if (outcome?.kind === "unknown" || outcome?.kind === "inactive") {
        // mitigation_not_active doesn't distinguish expiry from withdrawal. Wait for read-back.
        patches.set(id, (mitigation) => ({ ...mitigation, withdrawal_pending: undefined }))
      } else if (outcome?.kind === "withdrawn") {
        patches.set(id, (mitigation) => ({ ...mitigation, status: "withdrawn", withdrawal_pending: null }))
      }
    }

    if (unknownIds.length > 0) {
      void patchCachedMitigations(patches, false)
      finishBulk(next, "checking")
      startBulkRecheck(unknownIds, session)

      return false
    }

    void patchCachedMitigations(patches, true)
    finishBulk(next, "final")
    scheduleBulkRecovery(next, session)

    return false
  }

  useEffect(() => () => {
    bulkSession.current++
    bulkRecheckAttempt.current++
    clearTimeout(bulkRecoveryTimer.current ?? undefined)
  }, [])

  const now = controllerNow()
  const liveById = rows ? new Map(rows.map((mitigation) => [mitigation.mitigation_id, mitigation])) : null
  const bulkFailedIds = bulkTargets.filter((target) => bulkOutcomes.get(target.mitigation_id)?.kind === "failed").map((target) => target.mitigation_id)
  const bulkUnknownIds = bulkTargets.filter((target) => bulkOutcomes.get(target.mitigation_id)?.kind === "unknown").map((target) => target.mitigation_id)

  const bulkCheckedUnknownIds = bulkTargets.filter((target) => {
    const outcome = bulkOutcomes.get(target.mitigation_id)

    return outcome?.kind === "unknown" && outcome.checked
  }).map((target) => target.mitigation_id)

  const bulkRetryIds = bulkFailedIds.length > 0 ? bulkFailedIds : bulkCheckedUnknownIds
  const bulkUnknownLabelCount = bulkCheckedUnknownIds.length > 0 ? bulkCheckedUnknownIds.length : bulkUnknownIds.length

  const bulkActionableRetryIds = bulkRetryIds.filter((id) =>
    withdrawalTargetState(liveById?.get(id)) === "actionable"
  )

  const bulkActionableCount = bulkTargets.reduce((count, target) =>
    withdrawalTargetState(liveById?.get(target.mitigation_id)) === "actionable" ? count + 1 : count, 0)

  const bulkOutcomeRows = bulkTargets.flatMap((target) => {
    const outcome = bulkOutcomes.get(target.mitigation_id)

    return outcome ? [{ target, outcome }] : []
  })

  const bulkSubmitLabel = bulkFailedIds.length > 0
    ? `Retry failed (${bulkFailedIds.length})`
    : bulkUnknownIds.length > 0
      ? `Retry unknown (${bulkUnknownLabelCount})`
      : `Withdraw ${bulkActionableCount}`

  const above = (
    <>
      <p role="status" aria-label="Bulk withdrawal summary" className="text-muted-foreground empty:sr-only">{bulkSummary}</p>
      {selectedIds.size > 0 ? (
        <div className="sticky top-[calc(var(--bar)+0.5rem)] z-10 flex min-h-12 flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border bg-card py-2 pr-2 pl-4 shadow-sm">
          <span className="mr-auto tabular-nums">{selectedIds.size} selected{selectedIds.size === MOST_PICKED ? <span className="text-muted-foreground">, the most at once</span> : null}</span>
          <Button
            variant="ghost" size="sm" className="text-muted-foreground"
            onClick={() => {
              const first = elementOf([...selectedIds][0])
              setSelectedIds(new Set())

              if (first) first.focus()
              else mainContent()?.focus()
            }}
          >
            <X aria-hidden="true" className="sm:hidden" /><span className="max-sm:sr-only">Clear selection</span>
          </Button>
          <Button
            variant="outline" size="sm" className="text-destructive hover:text-destructive" disabled={!rows}
            onClick={(event) => {
              bulkWithdrawTrigger.current = event.currentTarget
              bulkListIsGone.current = false
              bulkSession.current++
              bulkRecheckAttempt.current++
              clearBulkRecoveryTimer()
              setBulkSummary("")
              setBulkTargets((rows ?? []).filter((rule) => selectedIds.has(rule.mitigation_id)))
              applyBulkOutcomes(new Map())
              setBulkChecking(false)
              setBulkWithdrawError(null)
              setBulkWithdrawOpen(true)
            }}
          >
            Withdraw selected ({selectedIds.size})
          </Button>
        </div>
      ) : null}
      <WithdrawConfirmDialog
        open={bulkWithdrawOpen}
        onClose={() => closeBulkDialog()}
        title={bulkTargets.length === 1 ? "Withdraw the selected rule?" : `Withdraw ${bulkTargets.length} rules?`}
        keepLabel={bulkOutcomes.size > 0 ? "Close" : "Keep rules"}
        description={
          <>
            <p>
              prefixd stops asking routers to apply {bulkActionableCount === 1 ? "one rule" : `${bulkActionableCount} rules`}.
              Rules may still be active on the router until each deletion is confirmed. Router convergence and traffic filtering are not verified here.
            </p>
            <AddedAgain rules={bulkTargets} />
          </>
        }
        reasonPlaceholder="For example: false positives, the attack is over"
        submitLabel={bulkSubmitLabel}
        pendingStatus="Waiting for local withdrawal completion…"
        confirmDisabled={bulkChecking || (bulkOutcomes.size > 0 ? bulkActionableRetryIds.length === 0 : bulkActionableCount === 0)}
        onConfirm={handleBulkWithdraw}
        reasonReadOnly={bulkOutcomes.size > 0}
        error={bulkWithdrawError}
        errorDetail={bulkChecking ? "Checking the current withdrawal state before allowing a retry." : WITHDRAWAL_PENDING_NOTE}
        trigger={bulkWithdrawTrigger}
      >
        <div className={bulkOutcomeRows.length > 0 ? "mt-3" : undefined} aria-live="polite" aria-atomic="true">
          {bulkOutcomeRows.length > 0 && (
            <>
              <p className="mb-1 text-sm font-medium">Withdrawal results</p>
              <ul aria-label="Withdrawal results" className="max-h-48 space-y-1.5 overflow-y-auto text-sm">
                {bulkOutcomeRows.map(({ target, outcome }) => (
                  <li key={target.mitigation_id} className="rounded-md border border-border bg-muted/30 px-2.5 py-2">
                    <span className="block break-all font-mono font-medium">{bulkTargetLabel(target)}</span>
                    <span className="block break-all font-mono text-xs text-muted-foreground">{target.mitigation_id}</span>
                    <span className="mt-1 block">
                      {outcome.kind === "withdrawn"
                        ? "Completed locally"
                        : outcome.kind === "pending"
                          ? "Saved; withdrawal pending. The controller retries until completion."
                          : outcome.kind === "inactive"
                            ? "No longer active"
                            : outcome.kind === "failed"
                              ? `Not saved: ${outcome.error}`
                              : bulkChecking
                                ? "Outcome unknown — checking current state."
                                : outcome.checked
                                  ? "Outcome unknown — the rule is still active and no withdrawal is pending."
                                  : "Outcome unknown — withdrawal state unknown."}
                    </span>
                    {outcome.kind === "pending" && (
                      <div className="mt-1 space-y-1">
                        <WithdrawalPendingPill pending={outcome.pending} now={now} />
                        <span className="block break-all font-mono text-xs text-muted-foreground">
                          Operation {outcome.pending.operation_id}
                        </span>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
        {bulkTargets.length > 0 && (
          <section className="mt-4">
            <div className="mb-1 flex items-center justify-between gap-2">
              <h3 className="font-semibold">Selected rules</h3>
              <span className="text-xs tabular-nums text-muted-foreground">{bulkTargets.length} selected</span>
            </div>
            <ul
              aria-label="Selected rules"
              tabIndex={0}
              className="max-h-56 space-y-2 overflow-y-auto rounded-md border border-border bg-muted/20 p-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {bulkTargets.map((target) => {
                const live = liveById?.get(target.mitigation_id)
                const outcome = bulkOutcomes.get(target.mitigation_id)

                const settled = outcome?.kind === "withdrawn" || outcome?.kind === "inactive"
                const change = liveById && !settled ? bulkTargetChange(target, live, now, formatTime) : null

                return (
                  <li
                    key={target.mitigation_id}
                    data-mitigation-id={target.mitigation_id}
                    className="rounded-md border border-border bg-background/80 p-2.5 text-sm"
                  >
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0">
                        <p className="break-all font-mono font-medium">{bulkTargetLabel(target)}</p>
                        <p className="mt-0.5 break-words text-xs text-muted-foreground">
                          Scope: {formatRoutingScope(target.vpn_scope)}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 sm:justify-end">
                        <span className="text-xs text-muted-foreground">Action</span>
                        <RuleAction rule={target} />
                        <span className="text-xs tabular-nums text-muted-foreground">
                          Expires {formatTimeRemaining(target.expires_at, now)}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 text-xs tabular-nums text-muted-foreground">
                      <time dateTime={target.expires_at}>{formatTime(target.expires_at, now)}</time>
                    </p>
                    {change && (
                      <p role="status" className="mt-1.5 text-xs text-warning">{change}</p>
                    )}
                  </li>
                )
              })}
            </ul>
          </section>
        )}
      </WithdrawConfirmDialog>
    </>
  )

  // The same object until a box changes, so that the rows are not drawn again each second.
  const picking = useMemo(() => ({ picked: selectedIds, canPick, onPick, label, allLabel: "Select all active rules in the list" }), [selectedIds, onPick])

  return { above, picking }
}
