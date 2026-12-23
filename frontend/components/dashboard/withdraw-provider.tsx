"use client"

import { createContext, useContext, useRef, useState, type ReactNode } from "react"
import { useSWRConfig } from "swr"
import { WithdrawConfirmDialog, WithdrawnRule, withdrawTitle } from "@/components/dashboard/withdraw-confirm-dialog"
import { useMitigation } from "@/hooks/use-api"
import { useSingleWithdrawal } from "@/hooks/use-withdrawal"
import { invalidateMitigationRequestCache, liveMitigationStatus, type Mitigation } from "@/lib/api"

type OpenWithdraw = (rule: Mitigation, trigger: HTMLElement | null) => void

const WithdrawContext = createContext<OpenWithdraw>(() => {})

/** Opens the confirmation for one rule. The focus goes back to `trigger` if nothing was withdrawn. */
export const useWithdraw = () => useContext(WithdrawContext)

interface WithdrawProviderProps {
  /** Gets the focus once the rule, and its button, are gone. */
  fallback: () => HTMLElement | null
  /** The rule of this page, which reads it already. Any other is read when the dialog opens. */
  rule?: Mitigation
  children: ReactNode
}

/** The withdrawal of one rule, for a page and everything on it. */
export function WithdrawProvider({ fallback, rule, children }: WithdrawProviderProps) {
  const [target, setTarget] = useState<Mitigation | null>(null)
  const trigger = useRef<HTMLElement | null>(null)
  const after = useRef<HTMLElement | null>(null)
  const { mutate } = useSWRConfig()
  const { data: fresh = rule } = useMitigation(rule ? null : target?.mitigation_id ?? null)

  /** The audit entry has the actor and the reason, so it is read again with the lists. */
  const refresh = (...resources: string[]) => {
    // A list that is still on its way can be from before the withdrawal.
    invalidateMitigationRequestCache()
    void mutate((key) => resources.includes(String(Array.isArray(key) ? key[0] : key)))
  }

  const withdrawal = useSingleWithdrawal({
    target,
    live: fresh ?? target ?? undefined,
    onAuditRefresh: () => refresh("audit", "live-rules"),
    onRecovered: (row) => {
      if (!liveMitigationStatus(row.status)) refresh("audit", "live-rules", "mitigations")
      setTarget(null)
    },
  })

  function open(rule: Mitigation, from: HTMLElement | null) {
    withdrawal.reset()
    trigger.current = from
    after.current = fallback()
    setTarget(rule)
  }

  return (
    <WithdrawContext.Provider value={open}>
      {children}
      <WithdrawConfirmDialog
        open={target !== null}
        onClose={() => {
          withdrawal.reset()
          setTarget(null)
        }}
        title={withdrawTitle(target)}
        description={target ? <WithdrawnRule rule={target} /> : null}
        reasonPlaceholder="For example: false positive, the attack is over"
        pendingStatus="Waiting for local withdrawal completion…"
        confirmDisabled={withdrawal.confirmDisabled}
        onConfirm={withdrawal.withdraw}
        error={withdrawal.error}
        errorDetail={withdrawal.errorDetail}
        trigger={trigger}
        fallback={after}
      />
    </WithdrawContext.Provider>
  )
}
