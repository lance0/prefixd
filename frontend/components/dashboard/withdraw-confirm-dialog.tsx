"use client"

import { useEffect, useId, useRef, useState, type ReactNode, type RefObject } from "react"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { detailsOrTitle } from "@/components/dashboard/details"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useEvents, useHealthDetail, useSafelist } from "@/hooks/use-api"
import { formatRoutingScope, type Mitigation } from "@/lib/api"
import { reportOf } from "@/lib/attacks"
import { controllerNow } from "@/lib/controller-clock"
import { parseNetwork } from "@/lib/destination"
import { formatBps, formatPps } from "@/lib/format"
import { durationWords, ruleWords, timeLeftWords } from "@/lib/rule-words"
import { protectionOf } from "@/lib/safelist"

interface WithdrawConfirmDialogProps {
  open: boolean
  /** Called on Cancel, Escape or completion; never while a request is in flight. */
  onClose: () => void
  title: string
  description: ReactNode
  reasonLabel?: string
  reasonPlaceholder: string
  reasonReadOnly?: boolean
  submitLabel?: string
  /** On the button while the request runs. */
  busyLabel?: string
  /** False for what takes no protection away. */
  destructive?: boolean
  /** Leaves everything as it is. */
  keepLabel?: string
  pendingStatus: string
  /** Disable submission while the current state is unknown and a fresh read is required. */
  confirmDisabled?: boolean
  /** Sends the request. Resolve true when it completed and the dialog should close. */
  onConfirm: (reason: string) => Promise<boolean>
  error?: string | null
  errorDetail?: string
  /** The control that opened the dialog; focus returns here after Cancel or Escape. */
  trigger: RefObject<HTMLElement | null>
  /** Gets the focus when the trigger is gone, instead of the details or the title of the page. */
  fallback?: RefObject<HTMLElement | null>
  children?: ReactNode
}

/** The API's reason limit counts UTF-8 bytes, not characters. */
const MAX_REASON_BYTES = 1024
const encoder = new TextEncoder()

/** The one confirmation with a reason, for withdrawals and for automation: a request in flight cannot be repeated or dismissed. */
export function WithdrawConfirmDialog({
  open, onClose, title, description, reasonLabel = "Withdrawal reason", reasonPlaceholder, submitLabel = "Withdraw rule", busyLabel = "Withdrawing…",
  destructive = true, keepLabel = "Keep rule", pendingStatus, confirmDisabled, onConfirm, reasonReadOnly, error, errorDetail, trigger, fallback, children,
}: WithdrawConfirmDialogProps) {
  const reasonId = useId()
  const [reason, setReason] = useState("")
  const [busy, setBusy] = useState(false)
  const reasonInput = useRef<HTMLInputElement>(null)
  const submitButton = useRef<HTMLButtonElement>(null)
  const inFlight = useRef(false)
  const completed = useRef(false)
  // Count what is sent: the trimmed reason.
  const reasonBytes = encoder.encode(reason.trim()).length
  const overLimit = reasonBytes > MAX_REASON_BYTES

  // A parent can close a completed batch without calling the dialog's close handler.
  if (!open && reason) setReason("")

  const isBlocked = open && !busy && confirmDisabled === true

  // A button that can no longer be used loses the focus, and a keyboard would be outside of the dialog.
  useEffect(() => {
    if (isBlocked && document.activeElement === submitButton.current) reasonInput.current?.focus()
  }, [isBlocked])

  const confirm = async () => {
    const trimmed = reason.trim()

    if (inFlight.current || confirmDisabled || !trimmed || overLimit) return
    inFlight.current = true
    setBusy(true)
    let done = false

    try {
      done = await onConfirm(trimmed)
    } catch {
      // A rejected request did not complete; keep the dialog open for a retry.
      done = false
    } finally {
      inFlight.current = false
      setBusy(false)
    }

    if (done) {
      completed.current = true
      onClose()
    }
  }

  return (
    <AlertDialog open={open} onOpenChange={(next, details) => {
      if (inFlight.current) details.cancel()
      else if (!next) onClose()
    }}>
      <AlertDialogContent
        initialFocus={reasonInput}
        finalFocus={() => {
          const opener = trigger.current
          const usable = !completed.current && opener?.isConnected && !(opener instanceof HTMLButtonElement && opener.disabled)
          const target = usable ? opener : fallback?.current ?? detailsOrTitle()
          completed.current = false

          return target
        }}
      >
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription render={<div className="grid gap-4" />}>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <div>
          <Label htmlFor={reasonId}>{reasonLabel}</Label>
          <Input
            ref={reasonInput}
            id={reasonId}
            className="mt-1"
            required
            aria-describedby={`${reasonId}-count`}
            aria-invalid={overLimit || undefined}
            placeholder={reasonPlaceholder}
            value={reason}
            disabled={busy}
            readOnly={reasonReadOnly}
            onChange={reasonReadOnly ? undefined : (event) => setReason(event.target.value)}
          />
          <p id={`${reasonId}-count`} className={overLimit ? "mt-1 text-sm text-destructive" : "mt-1 text-sm text-muted-foreground"}>
            Saved with your name. <span>{reasonBytes} / {MAX_REASON_BYTES} bytes{overLimit ? " (over limit)" : ""}</span>
          </p>
          {error && (
            <div role="alert" className="mt-2 text-destructive">
              <p>{error}</p>
              {errorDetail && <p>{errorDetail}</p>}
            </div>
          )}
          <p role="status" className="mt-2 text-muted-foreground empty:hidden">{busy ? pendingStatus : ""}</p>
          {children}
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{keepLabel}</AlertDialogCancel>
          {/* Keeps the focus while the request runs. */}
          <Button ref={submitButton} type="button" variant={destructive ? "destructive" : "default"} focusableWhenDisabled={busy} onClick={confirm} disabled={busy || confirmDisabled || !reason.trim() || overLimit}>
            {busy ? busyLabel : submitLabel}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

export function withdrawTitle(rule: Mitigation | null | undefined): string {
  if (!rule) return "Withdraw the rule?"

  return `Withdraw the rule for ${rule.victim_ip === "any" ? `traffic from ${rule.src_prefix}` : rule.victim_ip}?`
}

/**
 * A withdrawal doesn't stop the next report, whoever added the rule: a new report gets what its playbook says
 * (`admit_ban` in src/api/handlers.rs). It gets nothing during a pause, for a protected address or for one that no
 * customer has, and says nothing about a rule without a destination. What can't be read now is not claimed.
 */
export function AddedAgain({ rules }: { rules: Mitigation[] }) {
  const { data: health, error, isStale } = useHealthDetail()
  const { data: safelist, isOld } = useSafelist()

  if (!health || error || isStale || health.automation?.state !== "active" || !safelist || isOld) return null

  const open = rules.filter((rule) => {
    const network = parseNetwork(rule.dst_prefix || rule.victim_ip)

    return network && rule.pop === health.pop && rule.customer_id !== null && protectionOf(safelist, network).kind !== "all"
  })

  if (open.length === 0) return null
  const [these, protect] = rules.length > 1 ? ["these addresses", "the addresses"] : open[0].victim_ip.includes("/") ? ["this network", "the network"] : ["this address", "the address"]

  return (
    <p className="text-pretty">
      A new report can add a rule for {open.length < rules.length ? "some of " : ""}{these} again. To prevent that, an admin can first protect {protect} or pause automation.
    </p>
  )
}

/** What stops when one rule is withdrawn, and what is not known about it. */
export function WithdrawnRule({ rule }: { rule: Mitigation }) {
  const { data } = useEvents({ limit: 100 })
  const now = controllerNow()
  const report = reportOf(rule, data?.events)
  const size = report?.bps != null ? formatBps(report.bps) : report?.pps != null ? formatPps(report.pps) : null
  const left = Date.parse(rule.expires_at) - now

  return (
    <>
      <p className="text-foreground">
        prefixd stops asking routers to do this: {ruleWords(rule)}.{" "}
        {report
          ? `The attack was last reported ${durationWords(now - Date.parse(report.ingested_at))} ago${size ? ` at ${size}` : ""}, so expect that traffic again.`
          : "If the attack goes on, expect that traffic again."}
      </p>
      <AddedAgain rules={[rule]} />
      {rule.upstreams && rule.origin_mode !== "dry-run" ? <p>prefixd confirms the withdrawal only at its own speaker. An edge router or a provider can keep the route longer, so test the address itself.</p> : null}
      {rule.vpn_scope ? <p className="wrap-anywhere">{formatRoutingScope(rule.vpn_scope)}</p> : null}
      <p>
        The rule may still be active on the router until the deletion is confirmed. Router convergence and traffic filtering are not verified here.
        {left > 0 ? ` Left alone, it ends in ${timeLeftWords(rule.expires_at, now)}.` : ""}
      </p>
    </>
  )
}
