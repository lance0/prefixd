"use client"

import { useRef, useState, type FormEvent } from "react"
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
import { useConfigSettings } from "@/hooks/use-api"
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { ApiError, apiErrorMessage, apiErrorRefused, createBlackhole, readBlackholeSettings } from "@/lib/api"
import { Field, Submitting } from "./form-parts"
import { Consequence, END_GONE, EndChoice, EndTime, goneOf, goneWords, listWords, OutcomeUnknown, PROVIDER_MAX_SECONDS, ProviderChoice, Refusal, secondsOf, SettingsNotRead, timeWords, untestedOf, UntestedProviders, useSettingsAgain, type End } from "./provider-form"

interface BlackholeDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

const EMPTY = { victim: "", providers: [] as string[], end: null as End, minutes: "", reason: "" }

/**
 * Admin-only manual blackhole, at the own routers (ADR 027) or also at transit providers
 * (ADR 029). The second step says what it does and until when, and the operator types the
 * address again there. The controller compares both entries again.
 */
export function BlackholeDialog({ open, onOpenChange }: BlackholeDialogProps) {
  const router = useRouter()
  const { data: config, error: settingsError, mutate: readSettings } = useConfigSettings()
  const settings = readBlackholeSettings(config?.settings)
  const providers = settings?.upstreams ?? []
  const [form, setForm] = useState(EMPTY)
  const [isConfirming, setIsConfirming] = useState(false)
  const [typed, setTyped] = useState("")
  const [untested, setUntested] = useState<string[]>([])
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [isUnknown, setIsUnknown] = useState(false)
  // A second click comes before the first one is drawn.
  const inFlight = useRef(false)
  const again = useSettingsAgain()

  const victim = form.victim.trim()
  const isSent = form.providers.length > 0
  const most = Math.min(settings?.max_ttl_seconds ?? Infinity, isSent ? PROVIDER_MAX_SECONDS : Infinity)
  const seconds = secondsOf(form.end, form.minutes, 0, most)
  const needsAnswer = untestedOf(form.providers, providers, victim)
  const confirmed = typed === victim
  const mismatch = typed !== "" && !confirmed

  // The configuration can change while the form is open.
  const blocked = settings?.enabled === false
    ? "Blackholes are off in the configuration now."
    : goneWords(goneOf(form.providers, providers)) ?? (isConfirming && seconds === null ? END_GONE : null)

  const refusal = [error, blocked].filter(Boolean).join(" ")
  const isReady = blocked === null && confirmed && seconds !== null && needsAnswer.every((name) => untested.includes(name))

  const change = (values: Partial<typeof EMPTY>) => {
    // What was checked for the confirmation is not what the form says now.
    again.cancel()
    setForm({ ...form, ...values })
  }

  const goTo = (step: "form" | "confirm") => {
    if (step === "form") again.cancel()
    setIsConfirming(step === "confirm")
    setTyped("")
    setUntested([])
    setError(null)
  }

  const reset = () => {
    goTo("form")
    setForm(EMPTY)
    setIsUnknown(false)
  }

  const close = () => {
    reset()
    onOpenChange(false)
  }

  const handleContinue = (event: FormEvent) => {
    event.preventDefault()

    if (blocked || again.isReading) return

    if (victim === "" || form.reason.trim() === "") return setError("Enter the address and a reason.")

    if (seconds === null) return setError("Choose when it ends.")
    void again.read(() => goTo("confirm"))
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()

    if (!isReady || inFlight.current || isUnknown) return
    inFlight.current = true
    setIsSubmitting(true)
    setError(null)

    try {
      const mitigation = await createBlackhole({
        victim_ip: victim, confirm_victim_ip: typed, reason: form.reason.trim(), ttl_seconds: seconds,
        ...(isSent ? { upstreams: form.providers, confirm_untested_providers: needsAnswer } : null),
      })

      if (mitigation.announcement_outcome === "unconfirmed") {
        toast.warning("Blackhole saved, not confirmed yet", {
          description: "The speaker has not confirmed the route. The controller keeps trying. Do not send it again: the page of the rule shows what is known.",
        })
      } else {
        toast.success("Blackhole created", { description: victim })
      }

      close()
      const href = `/mitigations/${mitigation.mitigation_id}`

      // The form can be open over a page with unsaved changes.
      if (confirmLeave(href)) router.push(href)
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error("Failed to create blackhole")

      // Only a refusal of the controller proves that nothing was saved.
      if (!apiErrorRefused(error)) return setIsUnknown(true)
      setError(apiErrorMessage(error))

      // Its list is another one than the one here, so nobody has confirmed the right one yet.
      if (error instanceof ApiError && error.code === "untested_provider_confirmation_required") {
        setUntested([])
        void readSettings()
      }
    } finally {
      inFlight.current = false
      setIsSubmitting(false)
    }
  }

  const address = <span className="font-mono">{victim}</span>

  return (
    <Dialog
      open={open}
      onOpenChange={(next, details) => {
        if (isSubmitting) return details.cancel()

        if (next) onOpenChange(next)
        else close()
      }}
    >
      <DialogContent>
        {!isConfirming ? (
          <form onSubmit={handleContinue} className="grid min-w-0 gap-5">
            <DialogHeader className="pr-8">
              <DialogTitle>Blackhole an address</DialogTitle>
              <DialogDescription>
                Asks routers to drop <strong className="font-medium text-foreground">all traffic</strong> to the address, also good traffic,
                until it ends or is withdrawn.
              </DialogDescription>
            </DialogHeader>
            <Field id="bh-ip" label="Address">
              <Input id="bh-ip" required placeholder="203.0.113.10" value={form.victim} onChange={(e) => change({ victim: e.target.value })} className="font-mono" spellCheck={false} autoComplete="off" autoCapitalize="off" />
            </Field>
            {providers.length > 0 || isSent ? (
              <ProviderChoice
                providers={providers}
                value={form.providers}
                onChange={(names) => change({ providers: names })}
                address={victim}
                help={isSent ? "Your own routers get it too." : "With none, only your own routers drop it, and your links to the providers stay full."}
              />
            ) : settingsError && !config ? (
              <p role="status" className="text-pretty text-warning">The settings could not be read, so transit providers cannot be shown. This form reaches only your own routers.</p>
            ) : null}
            <EndChoice legend="Ends in" value={form.end} minutes={form.minutes} onChange={(end, minutes) => change({ end, minutes })} most={most} help={isSent ? `At most ${timeWords(most)} with a provider. You can move the end later.` : undefined} />
            <Field id="bh-reason" label="Reason">
              <Input id="bh-reason" required placeholder="For example: the attack fills transit" value={form.reason} onChange={(e) => change({ reason: e.target.value })} />
            </Field>
            {refusal ? <Refusal>{refusal}</Refusal> : null}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={close}>Cancel</Button>
              <Button type="submit" focusableWhenDisabled={again.isReading} disabled={blocked !== null || again.isReading}>{again.isReading ? "Checking…" : "Continue"}</Button>
            </DialogFooter>
          </form>
        ) : (
          <form onSubmit={handleSubmit} className="grid min-w-0 gap-5">
            <DialogHeader className="pr-8">
              <DialogTitle>Blackhole <span className="font-mono wrap-anywhere">{victim}</span>?</DialogTitle>
              <DialogDescription className="sr-only">Read what it does, then type the address again.</DialogDescription>
            </DialogHeader>
            {seconds === null ? null : <Consequence>
              <p className="font-medium">
                {isSent
                  ? <>{address} will be unreachable from everywhere for traffic through {listWords(form.providers)}, until <EndTime seconds={seconds} /> ({timeWords(seconds)}).</>
                  : <>Your own routers are asked to drop all traffic to {address}, until <EndTime seconds={seconds} /> ({timeWords(seconds)}).</>}
              </p>
              <p>Good traffic is lost too.{isSent ? " Your own routers get the route as well." : ""}</p>
              {settings?.warning ? <p>{settings.warning}</p> : null}
              <p className="text-muted-foreground">{isSent ? "prefixd sends the route to your edge routers. It cannot see whether a provider drops anything." : "prefixd cannot see whether a router drops anything."}</p>
            </Consequence>}
            {again.hasFailed && !isUnknown ? <SettingsNotRead /> : null}
            {isUnknown ? <OutcomeUnknown address={victim} onLeave={close} /> : (
              <>
                <UntestedProviders names={blocked ? [] : needsAnswer} address={victim} confirmed={untested} onChange={setUntested} />
                <Field
                  id="bh-confirm"
                  label="Type the address again to confirm"
                  error={mismatch ? `This is not ${victim}.` : undefined}
                >
                  <Input
                    id="bh-confirm"
                    required
                    value={typed}
                    onChange={(e) => setTyped(e.target.value)}
                    aria-invalid={mismatch}
                    aria-describedby={mismatch ? "bh-confirm-error" : undefined}
                    className="font-mono"
                    spellCheck={false}
                    autoComplete="off"
                    autoCapitalize="off"
                  />
                </Field>
              </>
            )}
            {refusal && !isUnknown ? <Refusal>{refusal}</Refusal> : null}
            <DialogFooter>
              {isUnknown ? <Button type="button" variant="outline" onClick={close}>Close</Button> : (
                <>
                  <Button type="button" variant="outline" onClick={() => goTo("form")} disabled={isSubmitting}>Back</Button>
                  <Button type="submit" variant="destructive" disabled={!isReady || isSubmitting}>
                    {isSubmitting ? <Submitting /> : "Blackhole it"}
                  </Button>
                </>
              )}
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
