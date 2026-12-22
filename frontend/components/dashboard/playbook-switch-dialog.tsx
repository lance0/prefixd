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
import { Label } from "@/components/ui/label"
import { useTimeFormat } from "@/components/time-zone-provider"
import type { ConfirmedTakeover, ObserveSwitchReport } from "@/lib/api"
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
}: {
  reports: ObserveSwitchReport[]
  busy: boolean
  notice?: string
  error?: string[]
  onCancel: () => void
  onConfirm: (confirmations: ConfirmedTakeover[]) => void | Promise<void>
  returnFocus?: RefObject<HTMLElement | null>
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
          const target = returnFocus?.current

          if (target?.isConnected && !(target instanceof HTMLButtonElement && target.disabled)) {
            event.preventDefault()
            target.focus()
          }
        }}
      >
        <AlertDialogHeader className="shrink-0">
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>
            This turns off enforcement for {reports.length === 1 ? "this playbook" : "these playbooks"}.
            Live rules stay up until they expire or are withdrawn.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto py-4">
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
                  <p className="font-medium">Rules that stay up</p>
                  {rulesUnknown ? (
                    <p className="text-warning">Could not check the active rules that stay up.</p>
                  ) : report.live_rule_count === 0 ? (
                    <p className="text-muted-foreground">No active rules created under this name stay up.</p>
                  ) : (
                    <>
                      <p className="text-muted-foreground">
                        {report.live_rule_count} active {report.live_rule_count === 1 ? "rule" : "rules"} created under this name
                        {report.live_rule_count === 1 ? " stays" : " stay"} up until expiry or withdrawal.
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
                  {report.unattributed_rule_count !== null && report.unattributed_rule_count > 0 ? (
                    <p className="text-warning">
                      {report.unattributed_rule_count} active {report.unattributed_rule_count === 1 ? "rule" : "rules"} could not be
                      attributed to a playbook and may stay up too.
                    </p>
                  ) : null}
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
                          <Label htmlFor={checkboxId} className="cursor-pointer text-xs font-normal leading-snug">
                            Confirm that <span className="font-mono">{takeover.playbook}</span> may {takeover.action} reports from{" "}
                            <span className="font-mono">{report.playbook}</span>
                          </Label>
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
