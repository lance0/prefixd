"use client"

import { useId, useRef, useState, type ReactNode, type RefObject } from "react"
import { Loader2 } from "lucide-react"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"

interface WithdrawConfirmDialogProps {
  open: boolean
  /** Called on Cancel, Escape or completion; never while a request is in flight. */
  onClose: () => void
  onCompletedClose?: () => void
  title: string
  description: ReactNode
  reasonPlaceholder: string
  reasonReadOnly?: boolean
  submitLabel?: string
  pendingStatus: string
  /** Disable submission while the current state is unknown and a fresh read is required. */
  confirmDisabled?: boolean
  /** Sends the withdrawal. Resolve true when it completed and the dialog should close. */
  onConfirm: (reason: string) => Promise<boolean>
  error?: string | null
  errorDetail?: string
  /** The control that opened the dialog; focus returns here after Cancel or Escape. */
  trigger: RefObject<HTMLElement | null>
  /** A control that outlives the row; focus lands here after completion or when the trigger is gone. */
  fallback: RefObject<HTMLElement | null>
  children?: ReactNode
}

/** The API's reason limit counts UTF-8 bytes, not characters. */
const MAX_REASON_BYTES = 1024
const encoder = new TextEncoder()

/** The one withdrawal confirmation: a request in flight cannot be repeated or dismissed. */
export function WithdrawConfirmDialog({
  open, onClose, title, description, reasonPlaceholder, submitLabel = "Withdraw", pendingStatus,
  confirmDisabled, onConfirm, onCompletedClose, reasonReadOnly, error, errorDetail, trigger, fallback, children,
}: WithdrawConfirmDialogProps) {
  const reasonId = useId()
  const [reason, setReason] = useState("")
  const [busy, setBusy] = useState(false)
  const inFlight = useRef(false)
  const completed = useRef(false)
  // Count what is sent: the trimmed reason.
  const reasonBytes = encoder.encode(reason.trim()).length
  const overLimit = reasonBytes > MAX_REASON_BYTES

  const close = () => {
    setReason("")
    onClose()
  }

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
      close()
    }
  }

  return (
    <AlertDialog open={open} onOpenChange={(next) => { if (!next && !inFlight.current) close() }}>
      <AlertDialogContent
        className="flex max-h-[calc(100dvh-2rem)] flex-col overflow-hidden"
        onOpenAutoFocus={() => {
          completed.current = false
          setReason("")
        }}
        onCloseAutoFocus={(event) => {
          event.preventDefault()
          const opener = trigger.current
          const usable = !completed.current && opener?.isConnected && !(opener instanceof HTMLButtonElement && opener.disabled)
          const target = usable ? opener : fallback.current
          target?.focus()

          if (completed.current) onCompletedClose?.()
        }}
      >
        <AlertDialogHeader className="shrink-0">
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <div className="min-h-0 flex-1 overflow-y-auto py-4">
          <Label htmlFor={reasonId}>Withdrawal reason</Label>
          <Input
            id={reasonId}
            className="mt-2"
            required
            aria-describedby={`${reasonId}-count`}
            aria-invalid={overLimit || undefined}
            placeholder={reasonPlaceholder}
            value={reason}
            disabled={busy}
            readOnly={reasonReadOnly}
            onChange={reasonReadOnly ? undefined : (event) => setReason(event.target.value)}
          />
          <p id={`${reasonId}-count`} className={`mt-1 text-xs tabular-nums ${overLimit ? "text-destructive" : "text-muted-foreground"}`}>
            {reasonBytes} / {MAX_REASON_BYTES} bytes{overLimit ? " (over limit)" : ""}
          </p>
          {error && (
            <div role="alert" className="mt-2 text-sm text-destructive">
              <p>{error}</p>
              {errorDetail && <p>{errorDetail}</p>}
            </div>
          )}
          <p role="status" className="mt-2 text-sm text-muted-foreground">{busy ? pendingStatus : ""}</p>
          {children}
        </div>
        <AlertDialogFooter className="shrink-0">
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <Button type="button" variant="destructive" onClick={confirm} disabled={busy || confirmDisabled || !reason.trim() || overLimit}>
            {busy && <Loader2 className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
            {busy ? "Withdrawing…" : submitLabel}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
