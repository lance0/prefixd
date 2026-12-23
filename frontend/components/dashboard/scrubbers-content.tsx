"use client"

import { useEffect, useRef, useState } from "react"
import { BookOpen } from "lucide-react"
import { useSWR } from "@/hooks/use-swr"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { DiversionCard } from "@/components/dashboard/diversion-form"
import { DiversionRows, StateWord } from "@/components/dashboard/diversion-list"
import { PageHeader } from "@/components/dashboard/page-header"
import { Ago } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { WithdrawConfirmDialog } from "@/components/dashboard/withdraw-confirm-dialog"
import { useDiversions } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { ApiError, apiErrorMessage, armScrubber, getScrubbers, requestOutcomeUnknown, REQUEST_OUTCOME_UNKNOWN_MESSAGE, withdrawDiversion, type ScrubberDiversion, type ScrubberProfiles } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { describeMatch, describeNlri, describeReturnLeg, describeTarget, scrubberWords } from "@/lib/diversion"

const WITHDRAW_PENDING_MESSAGE = "The withdrawal is saved and pending. Completion is not confirmed; refresh before retrying."
const WITHDRAW_UNCONFIRMED_MESSAGE = "The controller could not confirm whether the withdrawal was saved; refresh before retrying."
const GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/how-to/scrubber-diversion.md"
const TITLE = { title: "Scrubbers", note: "Sends the traffic of one attacked address through a scrubber for a limited time. Only a person starts it." }

/** Where a scrubber gets its traffic: a routing table, or an address for each kind. */
function targetsOf({ redirect_route_target: table, ipv4_target: ipv4, ipv6_target: ipv6 }: ScrubberProfiles["configuration"][number]): string[] {
  return table ? [`VRF RT ${table}`] : [ipv4, ipv6].filter((address) => address !== null)
}

function Guide({ children }: { children: string }) {
  return <a href={GUIDE} target="_blank" rel="noopener noreferrer" className="flex w-fit items-center gap-2 rounded-sm py-0.5 underline underline-offset-4"><BookOpen aria-hidden="true" className="size-3.5" />{children}<span className="sr-only"> (opens in a new tab)</span></a>
}

export function ScrubbersContent() {
  const permissions = usePermissions()
  const profiles = useSWR("scrubber-profiles", getScrubbers, { refreshInterval: 5000 })
  const diversions = useDiversions()
  const [isDiverting, setIsDiverting] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState("")
  const [error, setError] = useState("")
  const [withdrawTarget, setWithdrawTarget] = useState<ScrubberDiversion | null>(null)
  const [withdrawError, setWithdrawError] = useState("")
  const [now, setNow] = useState(controllerNow)
  const withdrawTrigger = useRef<HTMLButtonElement | null>(null)
  const divertTrigger = useRef<HTMLButtonElement>(null)
  const listTitle = useRef<HTMLHeadingElement | null>(null)

  useEffect(() => {
    const interval = setInterval(() => setNow(controllerNow()), 15_000)

    return () => clearInterval(interval)
  }, [])

  async function action(work: () => Promise<void>) {
    setBusy(true); setError(""); setMessage("")

    try { await work(); await Promise.all([profiles.mutate(), diversions.mutate()]) }
    catch (error) { setError(error instanceof Error ? apiErrorMessage(error) : "The operation could not be confirmed.") }
    finally { setBusy(false) }
  }

  async function confirmWithdraw(reason: string) {
    if (!withdrawTarget) return false
    setBusy(true); setWithdrawError(""); setMessage("")

    try {
      await withdrawDiversion(withdrawTarget.id, reason)
      setMessage("The diversion is being withdrawn. Traffic can still be diverted until the speaker confirms that the rule is gone.")

      return true
    } catch (error) {
      if (!(error instanceof Error)) setWithdrawError("The withdrawal could not be confirmed.")
      else if (error instanceof ApiError) {
        if (error.withdrawal === "pending") setWithdrawError(WITHDRAW_PENDING_MESSAGE)
        else if (error.withdrawal === "not_saved") setWithdrawError(apiErrorMessage(error))
        // A coded answer came from the controller; a gateway failure or bare body did not.
        else if (error.code && error.code !== "upstream_unreachable" && error.status !== 502 && error.status !== 504) setWithdrawError(WITHDRAW_UNCONFIRMED_MESSAGE)
        else setWithdrawError(REQUEST_OUTCOME_UNKNOWN_MESSAGE)
      } else if (requestOutcomeUnknown(error)) setWithdrawError(REQUEST_OUTCOME_UNKNOWN_MESSAGE)
      else setWithdrawError(apiErrorMessage(error))

      return false
    } finally {
      setBusy(false)
      // Refresh in the background: a stalled read must not hold the dialog's pending lock.
      // SWR records refresh failures in each hook's error state.
      void Promise.all([profiles.mutate(), diversions.mutate()]).catch(() => {})
    }
  }

  const retry = () => { void Promise.all([profiles.mutate(), diversions.mutate()]).catch(() => {}) }

  if (!permissions.settled) return <div className="grid gap-4"><PageHeader {...TITLE} /><Card className="gap-0 py-0"><LoadingRows label="Loading permissions" /></Card></div>

  // Every role reads diversions; the controller refuses mutations without the Admin role.
  const canMutate = permissions.isAdmin
  const { data: scrubbers } = profiles
  const isOff = scrubbers?.enabled === false
  // Stale data after a failed refresh is unknown, not current.
  const staleRefresh = (profiles.error && scrubbers) || (diversions.error && diversions.data)
  // Without a scrubber there is a list until it is known that nothing from before is diverted.
  const hasList = !isOff || diversions.error !== undefined || diversions.data?.length !== 0

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <PageHeader {...TITLE} actions={canMutate && scrubbers?.enabled ? <Button ref={divertTrigger} variant="outline" aria-expanded={isDiverting} disabled={isDiverting} onClick={() => { setMessage(""); setIsDiverting(true) }}>Divert traffic</Button> : null} />
      {error ? <p role="alert" className="text-destructive">{error}</p> : null}
      {staleRefresh ? <StaleState title="The scrubbers could not be read again, so their state now is not known." readAt={null} onRetry={retry} /> : null}
      {message ? <p role="status">{message}</p> : null}

      {isDiverting && canMutate && scrubbers?.enabled ? (
        <DiversionCard
          profiles={scrubbers}
          isOld={Boolean(profiles.error)}
          busy={busy}
          action={action}
          onCreated={(saved) => { setIsDiverting(false); setMessage(saved); requestAnimationFrame(() => listTitle.current?.focus()) }}
          onClose={() => { setIsDiverting(false); setError(""); requestAnimationFrame(() => divertTrigger.current?.focus()) }}
        />
      ) : null}

      {isOff ? (
        <Card className="gap-0 py-0">
          <EmptyState
            title="No scrubber is set up"
            description="A scrubber takes the traffic of an attacked address, filters the attack out and sends on the rest. Once one is in the configuration of the controller, an admin can send the traffic of one address through it here."
            action={<Guide>How to set up a scrubber</Guide>}
          />
        </Card>
      ) : null}

      {hasList ? (
        <Card className="gap-0 py-0">
          <div className="flex min-h-12 items-center gap-1.5 border-b px-4 py-2"><h2 ref={listTitle} tabIndex={-1} className="font-medium outline-none">Diverted now</h2></div>
          {!diversions.data ? (diversions.error ? <ErrorState title="The diversions could not be loaded" detail="Traffic can be diverted. This page doesn't know." onRetry={() => { void diversions.mutate() }} /> : <LoadingRows label="Loading diversions" />)
            : diversions.data.length === 0 ? (diversions.error ? <EmptyState title="Nothing was diverted when it was last read" description="That can have changed." /> : <EmptyState title="Nothing is diverted" description="No diversion of this controller is starting, running or ending." />)
              : <DiversionRows rows={diversions.data} isOld={Boolean(diversions.error)} now={now} busy={busy} onWithdraw={canMutate ? (row, from) => { withdrawTrigger.current = from; setWithdrawError(""); setWithdrawTarget(row) } : null} />}
          {(diversions.data ?? []).length > 0 ? <p className="border-t px-4 py-3 text-pretty text-muted-foreground">The speaker says what it has and what it sent. Neither proves that a router or the scrubber uses it.</p> : null}
        </Card>
      ) : null}

      {isOff ? null : (
        <Card role="region" aria-label="Scrubbers" className="gap-0 py-0">
          <div className="flex min-h-12 items-center border-b px-4 py-2"><h2 className="font-medium">Scrubbers</h2></div>
          {scrubbers ? (
            <ul>
              {scrubbers.configuration.map((config) => {
                const state = profiles.error ? undefined : scrubbers.profiles[config.id]
                const words = scrubberWords(state)

                return (
                  <li key={config.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 border-t px-4 py-4 first:border-t-0">
                    <div className="min-w-0 flex-1 basis-72">
                      <p className="flex flex-wrap items-baseline gap-x-3"><span className="font-medium wrap-anywhere">{config.id}</span><StateWord words={words} /></p>
                      <p className="text-pretty">{words.sentence}{state?.observed_at ? <span className="text-muted-foreground"> Its monitor answered <Ago at={state.observed_at} />.</span> : null}</p>
                      {state?.latch_reason ? <p className="text-muted-foreground wrap-anywhere">Reason: {state.latch_reason}</p> : null}
                      <p className="mt-1 text-muted-foreground">
                        Sends to {targetsOf(config).map((target, index) => <span key={target}>{index > 0 ? " and " : ""}<span className="font-mono text-[13px] whitespace-nowrap">{target}</span></span>)}
                        {config.redirect_route_target || (config.ipv4_target && config.ipv6_target) ? null : `, ${config.ipv4_target ? "IPv4" : "IPv6"} only`}
                        {config.scope && config.scope !== "global" ? <>, in the routing table {config.scope}</> : null}, version <span className="font-mono text-[13px]">{config.revision}</span>
                      </p>
                      <p className="text-pretty text-muted-foreground">{config.return_leg ? <>For TCP the answers go through it too: <span className="font-mono text-[13px]">{describeReturnLeg(config.return_leg)}</span></> : "Only the traffic to the address goes through it"}</p>
                    </div>
                    {canMutate ? <Button variant="outline" size="sm" aria-label={`Re-arm ${config.id}`} disabled={busy || !scrubbers.enabled || !state?.ready || state.armed} onClick={() => { void action(async () => { await armScrubber(config.id, config.revision); setMessage(`${config.id} is armed again. Nothing is diverted by that.`) }) }}>Re-arm</Button> : null}
                  </li>
                )
              })}
            </ul>
          ) : profiles.error ? <ErrorState title="The scrubbers could not be loaded" detail="Whether they are ready or armed is not known." onRetry={() => { void profiles.mutate() }} /> : <LoadingRows label="Loading the scrubbers" rows={2} />}
          <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 border-t px-4 py-3 text-muted-foreground"><p className="text-pretty">{canMutate ? "A scrubber that was not ready has to be armed again before it takes a new diversion." : "Only an admin can arm a scrubber, or start and withdraw a diversion."}</p><Guide>Guide for scrubbers</Guide></div>
        </Card>
      )}

      <WithdrawConfirmDialog
        open={!!withdrawTarget}
        onClose={() => { setWithdrawTarget(null); setWithdrawError("") }}
        title={`Withdraw the diversion of ${withdrawTarget?.rule.nlri.dst_prefix ?? "this address"}?`}
        submitLabel="Withdraw diversion"
        keepLabel="Keep diversion"
        description={<p>
          Request withdrawal of the diversion matching <span className="font-mono font-semibold">{withdrawTarget && describeMatch(withdrawTarget)}</span>{withdrawTarget?.return_rule ? <> and its return leg <span className="font-mono font-semibold">{describeNlri(withdrawTarget.return_rule.nlri)}</span></> : null} to scrubber target <span className="font-mono font-semibold">{withdrawTarget && describeTarget(withdrawTarget.rule)}</span> via profile <span className="font-mono">{withdrawTarget?.profile.id}@{withdrawTarget?.profile.revision}</span>.
          This may expose the victim to the attack again. No automatic discard, blackhole or fallback replaces it. The request and reason are recorded in the audit log.
        </p>}
        reasonPlaceholder="e.g., Attack subsided"
        pendingStatus="Waiting for the controller to record the withdrawal..."
        onConfirm={confirmWithdraw}
        error={withdrawError}
        trigger={withdrawTrigger}
        fallback={listTitle}
      />
    </div>
  )
}
