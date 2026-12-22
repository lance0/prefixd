"use client"

import type { ConfigPlaybook } from "@/lib/api"
import { playbookMode } from "@/lib/playbook-mode"

export const OBSERVING_LIVE_REPORTS_NOTE =
  "prefixd records what an observing playbook would have done with live reports. This page does not show it yet; read it from the API."

export function ObservingPlaybooksSummary({ playbooks }: { playbooks: ConfigPlaybook[] }) {
  let count = 0

  for (const playbook of playbooks) {
    if (playbookMode(playbook) === "observe") count++
  }

  const summary = count === 0
    ? "No playbooks observe only."
    : count === 1
      ? "1 playbook observes only and installs no rules."
      : `${count} playbooks observe only and install no rules.`

  return (
    <div className="space-y-0.5 text-xs text-muted-foreground">
      <p>{summary}</p>
      <p>{OBSERVING_LIVE_REPORTS_NOTE}</p>
    </div>
  )
}
