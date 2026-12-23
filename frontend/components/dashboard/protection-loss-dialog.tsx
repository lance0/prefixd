"use client"

import { useEffect, useRef, useState, type ReactNode } from "react"
import { Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { ApiError, type ProtectionLossDelta, type ProtectionLossImpact, type ProtectionLossRefusal } from "@/lib/api"

const STALE_NOTICE = "The proposal or baseline changed since the last review. The reason and counts below are current."
export const RELOAD_ALTERNATIVE = "To apply the other edited files, restore inventory.yaml and reload again."

function reviewReason(reason: string): string {
  switch (reason) {
    case "empty_inventory": return "The new inventory is empty. No customer addresses will be eligible for new rules."
    case "whole_prefix": return "This exemption covers a default route, a whole customer prefix or all customer assets in one address family."
    case "coverage_loss": return "At least 10% of eligible addresses or customers in one address family would lose protection."
    case "customer_loss": return "At least one customer would lose the last eligible address in one address family."
    case "change_no_longer_risky": return "This change now falls below the review thresholds."
    default: return reason
  }
}

/** Address and customer counts for one change, rendered as text from validated fields. */
export function ProtectionLossImpactView({ impact }: { impact: ProtectionLossImpact }) {
  const families = [
    ["ipv4", "IPv4", impact.ipv4],
    ["ipv6", "IPv6", impact.ipv6],
  ] as const

  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {families.map(([family, label, delta]) => (
        <FamilyImpact key={family} label={label} delta={delta} />
      ))}
    </div>
  )
}

function FamilyImpact({ label, delta }: { label: string; delta: ProtectionLossDelta }) {
  return (
    <section aria-label={`${label} protection change`} className="rounded-md border p-2.5 text-xs">
      <h4 className="mb-1.5 font-medium">{label}</h4>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2 gap-y-0.5 [overflow-wrap:anywhere]">
        <dt className="text-muted-foreground">Addresses added</dt>
        <dd className="text-right tabular-nums">{delta.addresses_added}</dd>
        <dt className="text-muted-foreground">Addresses removed</dt>
        <dd className="text-right tabular-nums">{delta.addresses_removed}</dd>
        <dt className="text-muted-foreground">Customers added</dt>
        <dd className="text-right tabular-nums">{delta.customers_added}</dd>
        <dt className="text-muted-foreground">Customers removed</dt>
        <dd className="text-right tabular-nums">{delta.customers_removed}</dd>
      </dl>
    </section>
  )
}

/** The bounded affected-customer sample from the controller, always as escaped React text. */
export function ProtectionLossSamples({ impact }: { impact: ProtectionLossImpact }) {
  if (impact.customers.length === 0 && impact.omitted === 0) return null

  return (
    <div className="min-w-0 max-w-full space-y-1 text-xs">
      {impact.customers.length > 0 ? (
        <>
          <p className="font-medium">Affected customers</p>
          <ul className="min-w-0 max-h-40 space-y-1 overflow-y-auto">
            {impact.customers.map((customer, index) => (
              <li key={`${customer.id}-${index}`} className="min-w-0 rounded-sm bg-muted/40 px-2 py-1 [overflow-wrap:anywhere]">
                <span className="font-mono">{customer.id}</span>
                {customer.name ? <span className="text-muted-foreground"> {customer.name}</span> : null}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {impact.omitted > 0 ? (
        <p className="text-muted-foreground">
          {impact.omitted} more affected {impact.omitted === 1 ? "customer" : "customers"} not shown.
        </p>
      ) : null}
    </div>
  )
}

export function ProtectionLossDialog({
  details,
  alternative,
  busy,
  confirmLabel = "Confirm protection loss",
  onCancel,
  onConfirm,
}: {
  details: ProtectionLossRefusal
  alternative?: string
  busy: boolean
  confirmLabel?: string
  onCancel: () => void
  onConfirm: () => void
}) {
  return (
    <Dialog open onOpenChange={(next, dialog) => { if (busy) dialog.cancel(); else if (!next) onCancel() }}>
      <DialogContent showCloseButton={false} className="max-h-[90dvh] max-w-xl overflow-y-auto">
        <DialogHeader className="text-left">
          <DialogTitle>Confirm protection loss</DialogTitle>
          <DialogDescription className="text-pretty">
            {reviewReason(details.reason)}
          </DialogDescription>
        </DialogHeader>
        {details.stale ? (
          <p role="status" className="rounded-md border border-warning/40 bg-warning/10 p-3 text-xs text-foreground">
            {STALE_NOTICE}
          </p>
        ) : null}
        {alternative ? (
          <p className="rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
            {alternative}
          </p>
        ) : null}
        <div role="region" aria-label="Protection loss impact" tabIndex={0} className="min-w-0 space-y-3 outline-none focus-visible:ring-2 focus-visible:ring-ring">
          <p className="text-sm">Nothing has changed yet. Confirmation applies only to this proposal.</p>
          <ProtectionLossImpactView impact={details.impact} />
          <ProtectionLossSamples impact={details.impact} />
        </div>
        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={onCancel} disabled={busy}>Cancel</Button>
          <Button type="button" size="sm" onClick={onConfirm} disabled={busy}>
            {busy ? <Loader2 className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}
            {busy ? "Confirming…" : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export interface ProtectionLossRunOptions<T> {
  /** Sends the change, with the reviewed digest once the operator has confirmed. */
  action: (confirmProtectionLoss?: string) => Promise<T>
  onResult: (result: T) => void | Promise<void>
  onError: (error: Error) => void | Promise<void>
  confirmLabel?: string
  /** Another way to get the outcome without this change. */
  alternative?: string
}

export interface ProtectionLossConfirmation {
  /** Sends once; a protection-loss refusal opens the dialog instead of an error. */
  run: <T>(options: ProtectionLossRunOptions<T>) => Promise<void>
  dialog: ReactNode
  busy: boolean
  open: boolean
}

interface PendingConfirmation {
  details: ProtectionLossRefusal
  alternative?: string
  confirmLabel?: string
  confirm: () => void
  cancel: () => void
}

/**
 * One confirmation for a change that removes protection. A stale digest opens a
 * new preview and waits for another click; it is never retried automatically.
 */
export function useProtectionLossConfirmation(): ProtectionLossConfirmation {
  const [pending, setPending] = useState<PendingConfirmation | null>(null)
  const [busy, setBusy] = useState(false)
  const busyRef = useRef(false)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true

    return () => { mounted.current = false }
  }, [])

  const attempt = <T,>(options: ProtectionLossRunOptions<T>, digest?: string): Promise<void> => {
    let request: Promise<T>

    try {
      request = options.action(digest)
    } catch (error_) {
      request = Promise.reject(error_)
    }

    return request.then(
      async (result) => {
        if (mounted.current) setPending(null)
        try {
          await options.onResult(result)
        } catch (error_) {
          // The write succeeded. A refresh failure must not reopen the review.
          await options.onError(error_ instanceof Error ? error_ : new Error(String(error_)))
        }
      },
      async (error_: unknown) => {
        const error = error_ instanceof Error ? error_ : new Error(String(error_))
        const refusal = error instanceof ApiError ? error.protectionLoss : null

        if (!refusal) {
          if (mounted.current) setPending(null)
          await options.onError(error)

          return
        }

        if (!mounted.current) return

        setPending({
          details: refusal,
          alternative: options.alternative,
          confirmLabel: options.confirmLabel,
          confirm: () => {
            if (busyRef.current) return
            busyRef.current = true
            setBusy(true)
            void attempt(options, refusal.digest).finally(() => {
              busyRef.current = false
              if (mounted.current) setBusy(false)
            })
          },
          cancel: () => {
            if (!busyRef.current && mounted.current) setPending(null)
          },
        })
      },
    )
  }

  const run = async <T,>(options: ProtectionLossRunOptions<T>) => {
    await attempt(options)
  }

  const dialog = pending ? (
    <ProtectionLossDialog
      details={pending.details}
      alternative={pending.alternative}
      busy={busy}
      confirmLabel={pending.confirmLabel}
      onCancel={pending.cancel}
      onConfirm={pending.confirm}
    />
  ) : null

  return { run, dialog, busy, open: pending !== null }
}
