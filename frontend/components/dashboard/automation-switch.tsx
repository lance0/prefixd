"use client"

import { useEffect, useEffectEvent, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { useSWRConfig } from "swr"
import { WithdrawConfirmDialog } from "@/components/dashboard/withdraw-confirm-dialog"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { toast } from "@/components/ui/toast"
import { nextOrder, type HealthDetailSnapshot } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useSWR } from "@/hooks/use-swr"
import {
  apiErrorCode, apiErrorMessage, apiErrorRefused, getAutomation, getAutomationReview, pauseAutomation, resumeAutomation,
  type AutomationChangeResponse, type AutomationReview, type AutomationStatus, type HealthResponse,
} from "@/lib/api"
import { mitigationTargetHref } from "@/lib/destination"
import { cn } from "@/lib/utils"

interface Target {
  kind: "pause" | "resume"
  pop: string
  /** The state that the person decided on. */
  seen: AutomationStatus
  /** Every opening reads its own review. */
  opening: number
}

/** `checking`: the request may have been saved, so the state is read until it is known. */
type Failure = { kind: "refused" | "changed" | "checking"; text: string; detail?: string }

const MAY_STILL_ADD = <>A report from before the pause may still add a rule. Check the <Link href="/mitigations" className="underline underline-offset-4">active rules</Link>.</>
const MONO = "font-mono text-[0.8125rem]"

const byWhom = ({ paused_by: by, reason }: AutomationStatus) => `${by ? ` by ${by}` : ""}${reason ? `: ${reason}` : ""}`
const sentence = (text: string) => (/[.!?]$/.test(text) ? text : `${text}.`)

/** Every pause and every resume adds 1 to the revision, which starts at 0. An unknown state has none and is never the newer one. */
const isNewer = (known: AutomationStatus | undefined, than: AutomationStatus): known is AutomationStatus =>
  known?.revision !== undefined && than.revision !== undefined && known.revision > than.revision

/** Why the question on the screen is no longer the right one, or null. An unknown state says nothing. */
function changeOf({ kind, seen }: Target, now: AutomationStatus | undefined): string | null {
  if (!now || now.state === "unknown") return null

  if (kind === "pause") {
    if (now.state === "paused") return sentence(`Automation is paused already${byWhom(now)}`)

    return now.revision === seen.revision ? null : "Automation was paused and resumed again meanwhile. Close this and start again if it still needs a pause."
  }

  if (now.state === "active") return "Automation is on already."

  return now.revision === seen.revision ? null : `${sentence(`Automation was resumed and paused again meanwhile${byWhom(now)}`)} Close this and start again to see what the new pause held back.`
}

/** Pauses and resumes automation: the button for admins, what is left to say after it, and the question before it. */
export function useAutomationSwitch(health: HealthResponse | undefined) {
  const { isAdmin } = usePermissions()
  const { cache, mutate } = useSWRConfig()
  const trigger = useRef<HTMLButtonElement>(null)
  const [target, setTarget] = useState<Target | null>(null)
  const [isSending, setIsSending] = useState(false)
  const [failure, setFailure] = useState<Failure | null>(null)
  const [note, setNote] = useState<{ text: ReactNode; revision?: number } | null>(null)
  const sentReason = useRef("")
  const live = health?.automation

  const review = useSWR(target?.kind === "resume" ? ["automation-review", target.opening] : null, getAutomationReview, { revalidateOnFocus: false })
  const isReviewing = target?.kind === "resume" && !review.data && !review.error

  /** From the cache: a request that waits for its answer still has the `live` from before it. */
  const latest = () => (cache.get("health-detail")?.data as HealthDetailSnapshot | undefined)?.automation

  /**
   * What the controller has just said, on every page at once, unless a newer state is known: a pause is answered some
   * time after it is saved. Health is read again, and an older read of it is dropped. Returns the state that is shown.
   */
  function show(automation: AutomationStatus) {
    const known = latest()
    const shown = isNewer(known, automation) ? known : automation
    void mutate<HealthDetailSnapshot>("health-detail", (old) => old && { ...old, automation: shown })

    return shown
  }

  /** False when the state has changed again since `now`, which is said instead of `text`. */
  function finish(now: AutomationStatus, text: ReactNode) {
    const shown = show(now)
    const isCurrent = shown === now
    const said = isCurrent ? text : "Automation was changed again before the answer arrived. This is the newer state."
    setTarget(null)
    setFailure(null)
    setNote(said ? { text: said, revision: shown.revision } : null)

    return isCurrent
  }

  const settle = useEffectEvent((now: AutomationStatus) => {
    if (!target) return
    const isOn = now.state === "active"

    if (isOn === (target.kind === "resume")) {
      if (isOn) finish(now, "The answer of the controller was lost, but automation is on.")
      else if (now.reason === sentReason.current) finish(now, <>The answer of the controller was lost, but automation is paused. {MAY_STILL_ADD}</>)
      else finish(now, `${sentence(`Automation is paused${byWhom(now)}`)} Your reason was not saved.`)

      return
    }

    show(now)
    const change = changeOf(target, now)
    setFailure(change ? { kind: "changed", text: change } : { kind: "refused", text: `The controller did not confirm the change. Automation is still ${isOn ? "on" : "paused"}. You can try again.` })
  })

  const isChecking = failure?.kind === "checking"

  useEffect(() => {
    if (!isChecking) return
    let timer: number | undefined
    let isOver = false

    async function check() {
      const now = await getAutomation().catch(() => null)

      if (isOver) return

      if (now && now.state !== "unknown") {
        settle(now)

        return
      }

      setFailure({ kind: "checking", text: "Whether automation is paused is not known now.", detail: "The controller could not be read. Trying again every 5 seconds." })
      timer = window.setTimeout(() => { void check() }, 5000)
    }

    void check()

    return () => {
      isOver = true
      clearTimeout(timer)
    }
  }, [isChecking])

  async function fail(error: Error, asked: Target) {
    if (apiErrorCode(error) === "conflict_automation_revision") {
      const now = await getAutomation().catch(() => null)
      const shown = now && now.state !== "unknown" ? show(now) : undefined
      const change = changeOf(asked, shown) ?? changeOf(asked, review.data)

      setFailure({ kind: "changed", text: change ?? "Automation changed since it was read. Close this and start again." })

      return
    }

    if (!apiErrorRefused(error)) {
      show({ state: "unknown" })
      setFailure({ kind: "checking", text: "The controller did not confirm the change.", detail: "It may be saved. Reading the state again…" })

      return
    }

    void mutate("health-detail")
    setFailure({
      kind: "refused",
      text: apiErrorCode(error) === "forbidden" ? "Only an admin of this location can pause and resume automation." : apiErrorMessage(error),
      detail: "Nothing was changed.",
    })
  }

  function done(kind: Target["kind"], answer: AutomationChangeResponse) {
    const isPaused = kind === "pause"

    if (!answer.changed) finish(answer, `${sentence(isPaused ? `Automation was paused already${byWhom(answer)}` : "Automation was on already")} Your reason was not saved.`)
    else if (isPaused && answer.local_drain !== "finished") finish(answer, MAY_STILL_ADD)
    else if (finish(answer, null)) toast.success(isPaused ? "Automation is paused" : "Automation is on again")
  }

  /** False also after success: the dialog is closed here, so that the focus goes back to the button, which stays. */
  async function confirm(reason: string) {
    if (!target) return false
    sentReason.current = reason
    setFailure(null)
    setIsSending(true)

    try {
      if (target.kind === "resume") {
        // A pause that somebody else started meanwhile is looked for right before sending too.
        const now = await getAutomation().catch(() => null)
        // Health may have been read later than this answer.
        const change = now && (changeOf(target, now) ?? changeOf(target, latest()))

        if (!now || now.state === "unknown" || change) {
          void mutate("health-detail")
          setFailure(change ? { kind: "changed", text: change } : { kind: "refused", text: "Whether automation is paused could not be read.", detail: "Nothing was sent. You can try again." })

          return false
        }
      }

      const expected = target.seen.revision
      done(target.kind, await (target.kind === "pause" ? pauseAutomation(reason, expected) : resumeAutomation(reason, expected)))
    } catch (error) {
      await fail(error instanceof Error ? error : new Error("The request failed."), target)
    } finally {
      setIsSending(false)
    }

    return false
  }

  function open(kind: Target["kind"], seen: AutomationStatus, pop: string) {
    setFailure(null)
    setTarget({ kind, seen, pop, opening: nextOrder() })
  }

  // Its own request also changes the state, so nothing is compared before that is settled.
  const change = target && !isSending && (!failure || failure.kind === "refused") ? changeOf(target, live) ?? changeOf(target, review.data) : null
  // The question is not the right one now, or it is not known whether it was answered. Nothing can be kept either.
  const isUnsure = isChecking || failure?.kind === "changed" || change !== null
  const isResume = target?.kind === "resume"
  const canChange = isAdmin && health !== undefined && health.status !== "standby"

  const button = canChange && live && live.state !== "unknown" ? (
    <Button ref={trigger} variant="outline" size="sm" onClick={() => open(live.state === "paused" ? "resume" : "pause", live, health.pop)}>
      {live.state === "paused" ? "Resume automation" : "Pause automation"}
    </Button>
  ) : null

  const dialog = (
    <WithdrawConfirmDialog
      open={target !== null}
      onClose={() => { setTarget(null); setFailure(null) }}
      title={`${isResume ? "Resume" : "Pause"} automation at ${target?.pop ?? "this location"}?`}
      description={isResume ? <Review of={target.seen} data={review.data} isUnread={review.error !== undefined} /> : (
        <>
          <p className="text-pretty text-foreground">Detectors add and extend no rules until an admin resumes. A pause does not end by itself.</p>
          <p className="text-pretty">Everything else goes on. The rules that are active now still end on time, also during an attack. Adding, extending and withdrawing by hand still work.</p>
        </>
      )}
      reasonLabel={isResume ? "Reason to resume" : "Reason to pause"}
      reasonPlaceholder={isResume ? "For example: detector fixed" : "For example: wrong reports"}
      submitLabel={isResume ? "Resume automation" : "Pause automation"}
      busyLabel={isResume ? "Resuming…" : "Pausing…"}
      destructive={!isResume}
      keepLabel={isUnsure ? "Close" : isResume ? "Keep paused" : "Keep it on"}
      pendingStatus={isResume ? "Waiting for the controller…" : "Waiting for the controller. A report that it works on now is finished first."}
      confirmDisabled={isReviewing || isUnsure}
      onConfirm={confirm}
      error={change ?? failure?.text}
      errorDetail={change ? undefined : failure?.detail}
      trigger={trigger}
    />
  )

  const result = note && note.revision === live?.revision ? note.text : null

  return { button, result, dialog }
}

/** What the pause held back and what a resume does not bring back. */
function Review({ of, data, isUnread }: { of: AutomationStatus; data: AutomationReview | undefined; isUnread: boolean }) {
  const { formatMoment } = useTimeFormat()

  return (
    <>
      <p className="wrap-anywhere text-foreground">{sentence(`Paused${of.paused_at ? ` since ${formatMoment(of.paused_at)}` : ""}${byWhom(of)}`)}</p>
      <div role="status">
        {data ? <Numbers review={data} /> : isUnread
          ? <p className="text-pretty text-warning">What the pause held back could not be read, so it is not known. You can still resume.</p>
          : "Reading what the pause held back…"}
      </div>
      <p className="text-pretty">Detectors add and extend rules again. Reports from the pause are not replayed: an attack whose detector keeps the same report ID does not come back by itself. Add a rule for it by hand.</p>
    </>
  )
}

function Numbers({ review }: { review: AutomationReview }) {
  const { paused_events_total: held, expiring_soon: { length: ending }, unprotected_attacks_total: lost } = review
  const addresses = [...new Set(review.unprotected_attacks.map(({ victim_ip: address }) => address))]

  const rows = [
    { value: held, label: held === 1 ? "report held back" : "reports held back" },
    { value: ending, label: `${ending === 1 ? "rule ends" : "rules end"} within 15 minutes` },
    { value: lost, label: `${lost === 1 ? "rule" : "rules"} of open attacks ended` },
  ]

  return (
    <ul aria-label="Since the pause" className="grid gap-1 rounded-lg border px-3 py-2.5">
      {rows.map(({ value, label }) => (
        <li key={label} className="flex gap-2">
          <span className="min-w-8 text-right font-medium text-foreground tabular-nums">{value.toLocaleString("en-US")}</span>{" "}<span>{label}</span>
        </li>
      ))}
      {addresses.length > 0 ? (
        <li className="flex flex-wrap gap-x-3 pl-10">
          {addresses.slice(0, 3).map((address) => {
            const href = mitigationTargetHref({ victim_ip: address })

            return href ? <Link key={address} href={href} className={cn(MONO, "rounded-sm underline underline-offset-4")}>{address}</Link> : <span key={address} className={MONO}>{address}</span>
          })}
          {addresses.length > 3 ? <span>and {addresses.length - 3} more</span> : null}
        </li>
      ) : null}
    </ul>
  )
}
