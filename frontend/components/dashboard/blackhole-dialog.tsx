"use client"

import { useState, type FormEvent } from "react"
import { useRouter } from "next/navigation"
import { toast } from "@/components/ui/toast"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { apiErrorMessage, createBlackhole, requestOutcomeUnknown, REQUEST_OUTCOME_UNKNOWN_MESSAGE } from "@/lib/api"
import { durationWords } from "@/lib/rule-words"
import { Field, Submitting } from "./form-parts"

// The controller caps blackholes at blackhole.max_ttl_seconds (3600 by default).
const DEFAULT_TTL_SECONDS = "600"

interface BlackholeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

/**
 * Admin-only manual blackhole (ADR 027). The operator types the victim address a
 * second time; submission stays disabled until both entries match exactly, and the
 * controller rejects a mismatch again with 400.
 */
export function BlackholeDialog({ open, onOpenChange }: BlackholeDialogProps) {
  const router = useRouter()
  const [victimIp, setVictimIp] = useState("")
  const [confirmIp, setConfirmIp] = useState("")
  const [ttl, setTtl] = useState(DEFAULT_TTL_SECONDS)
  const [reason, setReason] = useState("")
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const ttlSeconds = Number(ttl)
  const confirmed = victimIp !== "" && confirmIp === victimIp
  const mismatch = confirmIp !== "" && !confirmed
  const isValid = confirmed && reason.trim() !== "" && Number.isInteger(ttlSeconds) && ttlSeconds > 0

  const reset = () => {
    setVictimIp("")
    setConfirmIp("")
    setTtl(DEFAULT_TTL_SECONDS)
    setReason("")
    setError(null)
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()

    if (!isValid || isSubmitting) return
    setIsSubmitting(true)
    setError(null)

    try {
      const mitigation = await createBlackhole({ victim_ip: victimIp, confirm_victim_ip: confirmIp, reason, ttl_seconds: ttlSeconds })

      if (mitigation.announcement_outcome === "unconfirmed") {
        toast.warning("Blackhole intent saved; announcement unconfirmed", {
          description: "It is saved, and the controller keeps trying to send it. The page of the rule shows whether the speaker holds it.",
        })
      } else {
        toast.success("Blackhole created", { description: victimIp })
      }

      reset()
      onOpenChange(false)
      const href = `/mitigations/${mitigation.mitigation_id}`

      // The form can be open over a page with unsaved changes.
      if (confirmLeave(href)) router.push(href)
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error("Failed to create blackhole")
      setError(requestOutcomeUnknown(error) ? REQUEST_OUTCOME_UNKNOWN_MESSAGE : apiErrorMessage(error))
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next, details) => {
        if (isSubmitting) return details.cancel()
        onOpenChange(next)

        if (!next) reset()
      }}
    >
      <DialogContent>
        <form onSubmit={handleSubmit} className="grid gap-5">
          <DialogHeader className="pr-8">
            <DialogTitle>Blackhole an address</DialogTitle>
            <DialogDescription>
              Drops <strong className="font-medium text-foreground">all traffic</strong> to the address, including legitimate traffic,
              until it expires or is withdrawn. It depends on the router&apos;s blackhole policy and is not verified here.
            </DialogDescription>
          </DialogHeader>

          <div className="grid gap-4 sm:grid-cols-[1fr_9rem]">
            <Field id="bh-ip" label="Victim IP">
              <Input id="bh-ip" required placeholder="203.0.113.10" value={victimIp} onChange={(e) => setVictimIp(e.target.value)} className="font-mono" spellCheck={false} autoComplete="off" />
            </Field>
            <Field id="bh-ttl" label="TTL (seconds)">
              <Input id="bh-ttl" required type="number" min={1} step={1} value={ttl} onChange={(e) => setTtl(e.target.value)} className="font-mono" />
            </Field>
          </div>
          <Field id="bh-reason" label="Reason">
            <Input id="bh-reason" required placeholder="For example: the attack fills transit" value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <Field
            id="bh-confirm"
            label="Type the victim IP again to confirm"
            help={mismatch ? undefined : "Must match exactly."}
            error={mismatch ? "Does not match the victim IP." : undefined}
          >
            <Input
              id="bh-confirm"
              required
              value={confirmIp}
              onChange={(e) => setConfirmIp(e.target.value)}
              aria-invalid={mismatch}
              aria-describedby={mismatch ? "bh-confirm-error" : "bh-confirm-help"}
              className="font-mono"
              spellCheck={false}
              autoComplete="off"
            />
          </Field>

          <p className="rounded-xl bg-muted/50 p-4 ring-1 ring-foreground/10" aria-live="polite">
            {confirmed && ttlSeconds > 0 && Number.isInteger(ttlSeconds)
              ? <><span className="font-medium">Drop everything to <span className="font-mono">{victimIp}</span></span> for {durationWords(ttlSeconds * 1000)}.</>
              : <span className="text-muted-foreground">Enter the address twice to see what will be added.</span>}
          </p>

          {error ? <div role="alert" className="rounded-lg bg-destructive/10 p-3 text-destructive wrap-anywhere">{error}</div> : null}

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => { reset(); onOpenChange(false) }} disabled={isSubmitting}>Cancel</Button>
            <Button type="submit" variant="destructive" disabled={!isValid || isSubmitting}>
              {isSubmitting ? <Submitting /> : `Blackhole ${confirmed ? victimIp : "address"}`}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
