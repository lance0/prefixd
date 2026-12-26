"use client"

import { useRef, useState, type FormEvent } from "react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { toast } from "@/components/ui/toast"
import { useConfigSettings } from "@/hooks/use-api"
import { useEverySecond } from "@/hooks/use-controller-now"
import { usePermissions } from "@/hooks/use-permissions"
import { ApiError, apiErrorMessage, apiErrorRefused, changeUpstreams, getMitigation, readBlackholeSettings, type Mitigation } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { Field, Submitting } from "./form-parts"
import { Consequence, END_GONE, EndChoice, EndTime, goneOf, goneWords, listWords, OutcomeUnknown, PROVIDER_MAX_SECONDS, ProviderChoice, Refusal, secondsOf, SettingsNotRead, timeWords, untestedOf, UntestedProviders, useSettingsAgain, type End } from "./provider-form"

const EMPTY = { added: [] as string[], end: null as End, minutes: "", reason: "" }

const RULE_ENDED = "The rule has ended."

const isLive = (rule: Mitigation, now: number) => rule.status === "active" && !rule.withdrawn_at && !rule.withdrawal_pending && Date.parse(rule.expires_at) > now

/** Adds transit providers to a live blackhole, or gives it another end (ADR 029). Only an Admin sees it. */
export function ChangeBlackholeDialog({ mitigation, onChanged }: { mitigation: Mitigation; onChanged: () => Promise<void> }) {
  const { isAdmin } = usePermissions()
  const { data: config, mutate: readSettings } = useConfigSettings()
  const { formatTick } = useTimeFormat()
  const settings = readBlackholeSettings(config?.settings)
  const providers = settings?.upstreams ?? []
  /** The record that the operator sees and decides on. Null while the dialog is closed. */
  const [rule, setRule] = useState<Mitigation | null>(null)
  const [form, setForm] = useState(EMPTY)
  const [isConfirming, setIsConfirming] = useState(false)
  const [untested, setUntested] = useState<string[]>([])
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [isUnknown, setIsUnknown] = useState(false)
  // A second click comes before the first one is drawn.
  const inFlight = useRef(false)
  const again = useSettingsAgain()
  const shown = rule ?? mitigation
  // As far as the clock moves here, an end is not offered that the controller refuses.
  const left = useEverySecond((now) => Math.max(0, Math.ceil((Date.parse(shown.expires_at) - now) / 1000)))

  // Of both, because the page can know of the end before this form does.
  const hasEnded = useEverySecond((now) => (isLive(mitigation, now) && isLive(shown, now) ? "no" : "yes")) === "yes"

  const isAllowed = config?.settings.mode === "enforced" && mitigation.origin_mode === "enforced" && config.settings.pop === mitigation.pop
    && settings?.enabled === true && settings.leased && (providers.length > 0 || (mitigation.upstreams?.length ?? 0) > 0)

  const canChange = isAdmin && mitigation.action_type === "blackhole" && !hasEnded && isAllowed

  if (!canChange && !rule) return null

  const current = shown.upstreams?.filter(({ selected }) => selected).map(({ name }) => name) ?? []
  const added = form.added.filter((name) => !current.includes(name))
  const all = [...current, ...added]
  // Only the first provider can bring the end forward, and it always sets one.
  const isFirst = current.length === 0 && added.length > 0
  const over = isFirst ? 0 : left
  const most = Math.min(settings?.max_ttl_seconds ?? PROVIDER_MAX_SECONDS, PROVIDER_MAX_SECONDS)
  const seconds = isFirst && form.end === 0 ? null : secondsOf(form.end, form.minutes, over, most)
  const isEarlier = isFirst && seconds !== null && seconds < left
  const needsAnswer = untestedOf(added, providers, shown.victim_ip)

  // The controller keeps the route of such a rule as it is, whatever is added.
  const lost = goneOf(current, providers)

  // Any of it can change while the form is open.
  const blocked = !isAdmin ? "Only an Admin can change a blackhole."
    : hasEnded ? RULE_ENDED
    : !isAllowed ? "The configuration does not allow this change any more."
    : lost.length > 0 ? `This rule cannot be changed: ${listWords(lost)} ${lost.length === 1 ? "is" : "are"} not in the configuration any more. Withdraw the rule instead.`
    : goneWords(goneOf(added, providers)) ?? (isConfirming && seconds === null ? END_GONE : null)

  const refusal = [...new Set([error, blocked])].filter(Boolean).join(" ")
  const isReady = blocked === null && seconds !== null && needsAnswer.every((name) => untested.includes(name))
  const end = formatTick(shown.expires_at)

  const change = (values: Partial<typeof EMPTY>) => {
    // What was checked for the confirmation is not what the form says now.
    again.cancel()
    setForm({ ...form, ...values })
  }

  const goTo = (step: "form" | "confirm") => {
    if (step === "form") again.cancel()
    setIsConfirming(step === "confirm")
    setUntested([])
    setError(null)
  }

  const show = (next: Mitigation | null) => {
    setRule(next)
    setForm(EMPTY)
    setIsUnknown(false)
    goTo("form")
  }

  const handleContinue = (event: FormEvent) => {
    event.preventDefault()

    if (blocked || again.isReading) return

    if (form.reason.trim() === "") return setError("Enter a reason.")

    if (seconds === null) return setError("Choose when it ends.")

    if (seconds === 0 && added.length === 0) return setError("Nothing changes. Choose a provider or a later end.")
    void again.read(() => goTo("confirm"))
  }

  /** The rule is another one than the operator saw. What was typed stays, and nothing is sent until they decide again. */
  const showConflict = async (refusal: ApiError) => {
    let note = "The rule could not be read again. Nothing was changed."

    try {
      const fresh = await getMitigation(shown.mitigation_id, "no-store")

      note = !isLive(fresh, controllerNow()) ? "Nothing was changed."
        : fresh.updated_at !== shown.updated_at ? "The rule was changed since you opened this. Nothing of yours was saved. This is how it is now: check it and continue."
        : `Nothing was changed. ${apiErrorMessage(refusal)}`
      setRule(fresh)
    } catch {
      // The note says it. Another try gets the same refusal, never a change of something else.
    }

    goTo("form")
    setError(note)
  }

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault()

    if (!isReady || inFlight.current || isUnknown) return

    // The clock above moves once a second.
    if (!isLive(shown, controllerNow())) return setError(RULE_ENDED)
    inFlight.current = true
    setIsSubmitting(true)
    setError(null)

    try {
      const saved = await changeUpstreams(shown.mitigation_id, {
        upstreams: added, expected_updated_at: shown.updated_at, reason: form.reason.trim(),
        ...(seconds > 0 ? { ttl_seconds: seconds } : null),
        ...(needsAnswer.length > 0 ? { confirm_untested_providers: needsAnswer } : null),
      })

      await onChanged()

      if (saved.announcement_outcome === "unconfirmed") {
        toast.warning("Change saved, not confirmed yet", { description: "The speaker has not confirmed the route. The controller keeps trying. Do not send it again: the rule shows what is known." })
      } else {
        toast.success("The blackhole was changed", { description: shown.victim_ip })
      }

      show(null)
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error("The blackhole could not be changed")

      // Only a refusal of the controller proves that nothing was saved. A proxy can answer 409 too.
      if (!apiErrorRefused(error)) {
        setIsUnknown(true)
        await onChanged()
      } else if (error instanceof ApiError && error.status === 409) {
        await showConflict(error)
        await onChanged()
      } else {
        setError(apiErrorMessage(error))

        // Its list is another one than the one here, so nobody has confirmed the right one yet.
        if (error instanceof ApiError && error.code === "untested_provider_confirmation_required") {
          setUntested([])
          void readSettings()
        }
      }
    } finally {
      inFlight.current = false
      setIsSubmitting(false)
    }
  }

  const address = <span className="font-mono">{shown.victim_ip}</span>
  const until = seconds ? <><EndTime seconds={seconds} /> ({timeWords(seconds)})</> : end
  const earlier = <>It ends at <EndTime seconds={seconds ?? 0} /> instead of {end}. With a provider a blackhole lasts at most {timeWords(most)}.</>

  return (
    <Dialog
      open={rule !== null}
      onOpenChange={(next, details) => {
        if (isSubmitting) return details.cancel()
        show(next ? mitigation : null)
      }}
    >
      {canChange ? <DialogTrigger render={<Button variant="outline" size="sm">Change</Button>} /> : null}
      <DialogContent>
        {!isConfirming ? (
          <form onSubmit={handleContinue} className="grid min-w-0 gap-5">
            <DialogHeader className="pr-8">
              <DialogTitle>Change the blackhole</DialogTitle>
              <DialogDescription>{address}, ends at {end}.</DialogDescription>
            </DialogHeader>
            <ProviderChoice
              providers={providers}
              fixed={current}
              value={form.added}
              onChange={(names) => change({ added: names })}
              address={shown.victim_ip}
              help={current.length > 0 ? "A provider cannot be taken away. Withdraw the rule and create it again without it." : "A provider cannot be taken away later without a withdrawal."}
            />
            <EndChoice
              legend="End"
              value={isFirst && form.end === 0 ? null : form.end}
              minutes={form.minutes}
              onChange={(value, minutes) => change({ end: value, minutes })}
              over={over}
              most={most}
              keep={isFirst ? undefined : `Keep ${end}`}
              help={isEarlier ? undefined : `Counted from now, at most ${timeWords(most)} with a provider.`}
            />
            {isEarlier ? <p role="status" className="text-pretty text-warning">{earlier}</p> : null}
            <Field id="cb-reason" label="Reason">
              <Input id="cb-reason" required value={form.reason} onChange={(e) => change({ reason: e.target.value })} />
            </Field>
            {refusal ? <Refusal>{refusal}</Refusal> : null}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => show(null)}>Cancel</Button>
              {lost.length > 0 ? null : <Button type="submit" focusableWhenDisabled={again.isReading} disabled={blocked !== null || again.isReading}>{again.isReading ? "Checking…" : "Continue"}</Button>}
            </DialogFooter>
          </form>
        ) : (
          <form onSubmit={handleSubmit} className="grid min-w-0 gap-5">
            <DialogHeader className="pr-8">
              <DialogTitle>Change the blackhole of <span className="font-mono wrap-anywhere">{shown.victim_ip}</span>?</DialogTitle>
              <DialogDescription className="sr-only">Read what it does, then save it.</DialogDescription>
            </DialogHeader>
            {seconds === null ? null : <Consequence>
              <p className="font-medium">
                {all.length > 0
                  ? <>{address} will be unreachable from everywhere for traffic through {listWords(all)}, until {until}.</>
                  : <>Your own routers are asked to drop all traffic to {address}, until {until}.</>}
              </p>
              {isEarlier ? <p className="font-medium text-warning">{earlier}</p> : null}
              <p>Good traffic is lost too.</p>
              <p className="text-muted-foreground">prefixd sends the route to your edge routers. It cannot see whether a provider drops anything.</p>
            </Consequence>}
            {again.hasFailed && !isUnknown ? <SettingsNotRead /> : null}
            {isUnknown ? <OutcomeUnknown address={shown.victim_ip} onLeave={() => show(null)} /> : <UntestedProviders names={blocked ? [] : needsAnswer} address={shown.victim_ip} confirmed={untested} onChange={setUntested} />}
            {refusal && !isUnknown ? <Refusal>{refusal}</Refusal> : null}
            <DialogFooter>
              {isUnknown ? <Button type="button" variant="outline" onClick={() => show(null)}>Close</Button> : (
                <>
                  <Button type="button" variant="outline" onClick={() => goTo("form")} disabled={isSubmitting}>Back</Button>
                  <Button type="submit" variant="destructive" disabled={!isReady || isSubmitting}>{isSubmitting ? <Submitting /> : "Save change"}</Button>
                </>
              )}
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
