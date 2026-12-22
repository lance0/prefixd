"use client"

import { useId, useState, type RefObject } from "react"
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
import { Checkbox } from "@/components/ui/checkbox"
import { useTimeFormat } from "@/components/time-zone-provider"
import { takeoverConsequence, type ConfirmedTakeover, type ObserveSwitchReport } from "@/lib/api"
import { ActionBadge } from "./action-badge"

function requiredPairs(reports: ObserveSwitchReport[]): ConfirmedTakeover[] {
  const pairs: ConfirmedTakeover[] = []

  for (const report of reports) {
    for (const takeover of report.may_take_over) {
      if (takeover.action !== "police") {
        pairs.push({ playbook: report.playbook, takes_over: takeover.playbook, action: takeover.action })
      }
    }
  }

  return pairs
}

function pairKey(pair: ConfirmedTakeover): string {
  return `${pair.playbook}\u0000${pair.takes_over}\u0000${pair.action}`
}

export function PlaybookSwitchDialog({
  reports,
  busy,
  notice,
  error,
  onCancel,
  onConfirm,
  returnFocus,
  fallbackFocus,
}: {
  reports: ObserveSwitchReport[]
  busy: boolean
  notice?: string
  error?: string[]
  onCancel: () => void
  onConfirm: (confirmations: ConfirmedTakeover[]) => void | Promise<void>
  returnFocus?: RefObject<HTMLElement | null>
  fallbackFocus?: RefObject<HTMLElement | null>
}) {
  const id = useId()
  const { formatTime } = useTimeFormat()
  const required = requiredPairs(reports)
  const [checked, setChecked] = useState<Set<string>>(() => new Set())
  const ready = required.every((pair) => checked.has(pairKey(pair)))

  const title = reports.length === 1
    ? `Switch "${reports[0]?.playbook ?? "playbook"}" to observe?`
    : `Switch ${reports.length} playbooks to observe?`

  const confirm = () => {
    if (busy || !ready) return
    const confirmations = required.filter((pair) => checked.has(pairKey(pair)))

    void onConfirm(confirmations)
  }

  return (
    <AlertDialog open onOpenChange={(next: boolean) => { if (!next && !busy) onCancel() }}>
      <AlertDialogContent
        className="flex max-h-[calc(100dvh-2rem)] flex-col overflow-hidden"
        onCloseAutoFocus={(event: Event) => {
          const usable = (element: HTMLElement | null | undefined) =>
            element?.isConnected && !(element instanceof HTMLButtonElement && element.disabled) && !element.matches(":disabled")

          const target = usable(returnFocus?.current) ? returnFocus?.current : usable(fallbackFocus?.current) ? fallbackFocus?.current : null

          if (target) {
            event.preventDefault()
            target.focus()
          }
        }}
      >
        <AlertDialogHeader className="shrink-0">
          <AlertDialogTitle className="[overflow-wrap:anywhere] text-balance">{title}</AlertDialogTitle>
          <AlertDialogDescription>
            This turns off enforcement for {reports.length === 1 ? "this playbook" : "these playbooks"}.
            Active rules recorded under {reports.length === 1 ? "this name" : "these names"} are left to expire or be withdrawn.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div role="region" aria-label="Switch details" tabIndex={0} className="min-h-0 flex-1 space-y-4 overflow-y-auto py-4 outline-none focus-visible:ring-2 focus-visible:ring-ring">
          {notice ? <p role="status" className="rounded-md border border-warning/40 bg-warning/10 p-3 text-xs text-foreground">{notice}</p> : null}
          {error && error.length > 0 ? (
            <div role="alert" className="space-y-1 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-xs text-destructive">
              {error.map((message, index) => <p key={`${message}-${index}`} className={index ? "font-mono" : "font-medium"}>{message}</p>)}
            </div>
          ) : null}
          {reports.map((report, index) => {
            const rulesUnknown = report.live_rules === null || report.live_rule_count === null || report.unattributed_rule_count === null
            const takeovers = report.may_take_over
            const liveRules = report.live_rules ?? []
            const confirmations = takeovers.filter((takeover) => takeover.action !== "police")
            const unattributed = report.unattributed_rule_count

            const unattributedNotice = unattributed !== null && unattributed > 0
              ? `${unattributed} active ${unattributed === 1 ? "rule" : "rules"} can't be matched to a playbook.`
              : null

            const noMatchedRules = !rulesUnknown && report.live_rule_count === 0

            return (
              <section key={report.playbook} aria-label={`Switch ${report.playbook} to observe`} className="space-y-1.5 text-sm">
                <h3 className="font-mono font-medium [overflow-wrap:anywhere]">{report.playbook}</h3>
                <div className="space-y-1 text-xs">
                  <p className="text-muted-foreground">What may take over these reports:</p>
                  {takeovers.length > 0 ? (
                    <ul className="space-y-1">
                      {takeovers.map((takeover) => (
                        <li key={`${takeover.playbook}-${takeover.action}`} className="flex flex-wrap items-center gap-2">
                          <ActionBadge actionType={takeover.action} />
                          <span className="font-mono [overflow-wrap:anywhere]">{takeover.playbook}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p>No enforced playbook may take over these reports.</p>
                  )}
                  <p className={report.may_match_nothing ? "text-warning" : undefined}>
                    {report.may_match_nothing
                      ? "Some or all of these reports may match no enforced playbook."
                      : "These reports should still match an enforced playbook."}
                  </p>
                </div>
                <div className="space-y-1 text-xs">
                  <p className="font-medium">Active rules recorded under this name</p>
                  {rulesUnknown ? (
                    <p className="text-warning">Could not check the active rules recorded under this name.</p>
                  ) : noMatchedRules ? (
                    <p className={unattributedNotice ? "text-warning" : "text-muted-foreground"}>
                      {unattributedNotice ? `None identified. ${unattributedNotice}` : "No active rules recorded under this name."}
                    </p>
                  ) : (
                    <>
                      <p className="text-muted-foreground">
                        {report.live_rule_count} active {report.live_rule_count === 1 ? "rule" : "rules"} recorded under this name.
                      </p>
                      {liveRules.length > 0 ? (
                        <ul className="space-y-1">
                          {liveRules.map((rule) => (
                            <li key={rule.mitigation_id} className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-sm bg-muted/40 px-2 py-1">
                              <span className="font-mono [overflow-wrap:anywhere]">{rule.victim_ip}</span>
                              <ActionBadge actionType={rule.action_type} rateBps={rule.rate_bps} />
                              <span className="text-muted-foreground">
                                expires <time dateTime={rule.expires_at} className="tabular-nums">{formatTime(rule.expires_at)}</time>
                              </span>
                            </li>
                          ))}
                        </ul>
                      ) : null}
                      {report.live_rule_count !== null && report.live_rule_count > liveRules.length ? (
                        <p className="text-muted-foreground">
                          Showing the {liveRules.length === 1 ? "latest" : `latest ${liveRules.length}`} of {report.live_rule_count}.
                        </p>
                      ) : null}
                    </>
                  )}
                  {!noMatchedRules && unattributedNotice ? <p className="text-warning">{unattributedNotice}</p> : null}
                </div>
                {confirmations.length > 0 ? (
                  <div className="space-y-1 rounded-md border border-warning/40 bg-warning/10 p-2">
                    {confirmations.map((takeover) => {
                      const pair: ConfirmedTakeover = { playbook: report.playbook, takes_over: takeover.playbook, action: takeover.action }
                      const key = pairKey(pair)
                      const checkboxId = `${id}-${index}-${takeover.playbook}-${takeover.action}`

                      return (
                        <div key={key} className="flex items-start gap-2">
                          <Checkbox
                            id={checkboxId}
                            checked={checked.has(key)}
                            disabled={busy}
                            onCheckedChange={(value: boolean | "indeterminate") => {
                              setChecked((previous) => {
                                const next = new Set(previous)

                                if (value === true) next.add(key)
                                else next.delete(key)

                                return next
                              })
                            }}
                          />
                          <label htmlFor={checkboxId} className="min-w-0 cursor-pointer text-xs font-normal leading-snug [overflow-wrap:anywhere]">
                            Confirm that <span className="font-mono [overflow-wrap:anywhere]">{takeover.playbook}</span> may{" "}
                            {takeoverConsequence(takeover.action)} for reports previously handled by{" "}
                            <span className="font-mono [overflow-wrap:anywhere]">{report.playbook}</span>
                          </label>
                        </div>
                      )
                    })}
                  </div>
                ) : null}
              </section>
            )
          })}
          <p role="status" className="text-sm text-muted-foreground">{busy ? "Saving switch…" : ""}</p>
        </div>
        <AlertDialogFooter className="shrink-0">
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <Button type="button" onClick={confirm} disabled={busy || !ready}>
            {busy && <Loader2 className="size-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
            {busy ? "Saving…" : "Save switch to observe"}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
