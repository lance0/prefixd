import Link from "next/link"
import { useId } from "react"
import type { Mitigation } from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { decisionReason } from "@/lib/decision"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { ConfidenceBar } from "./confidence-bar"
import { Field, FieldList } from "./field"

export function DecisionCard({ mitigation }: { mitigation: Mitigation }) {
  const decision = mitigation.policy_decision
  const recorded = decision?.status === "recorded" ? decision : null
  const selection = recorded?.selection
  const gate = recorded?.correlation
  const evidence = gate?.status === "recorded" ? gate : null
  const remaining = evidence ? evidence.source_count - evidence.contributing_sources.length : 0
  const titleId = useId()

  return (
    <Card role="region" aria-labelledby={titleId} className="gap-3 [overflow-wrap:anywhere]">
      <CardHeader className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <CardTitle id={titleId}>Decision</CardTitle>
        <p className="text-sm">{decisionReason(mitigation)}</p>
        {evidence && (
          <Link className="ml-auto rounded-sm text-xs text-primary underline underline-offset-2 focus-visible:ring-2 focus-visible:ring-ring" href={`/correlation/groups/${evidence.signal_group_id}`}>
            View signal group
          </Link>
        )}
      </CardHeader>
      {selection && (
        <CardContent className="grid gap-3 md:grid-cols-[2fr_3fr] md:gap-6">
          <FieldList className="content-start grid-cols-2 sm:grid-cols-2">
            <Field label="Playbook" className="col-span-2"><span className="font-mono">{selection.playbook}</span></Field>
            <Field label="Step index">{selection.step_index}</Field>
            <Field label="Rule index">{selection.rule_index ?? "Single action"}</Field>
            {selection.fallback_reason && (
              <Field label="Fallback" className="col-span-2">
                {selection.fallback_reason === "no_reflector_ports" ? "No reflector source ports" : "No matching playbook"}
              </Field>
            )}
          </FieldList>
          {evidence ? (
            <div className="min-w-0 space-y-3">
              <FieldList className="sm:grid-cols-[2fr_1fr]">
                <Field label="Correlation gate">
                  {evidence.gate_playbook === null ? "Global thresholds" : <span className="font-mono">{evidence.gate_playbook}</span>}
                  {" · "}Minimum {evidence.min_sources} source{evidence.min_sources === 1 ? "" : "s"} · {formatConfidence(evidence.confidence_threshold)} threshold
                </Field>
                <Field label="Confidence at admission"><ConfidenceBar value={evidence.derived_confidence} /></Field>
                <Field label={`Contributing sources at admission (${evidence.source_count})`} className="sm:col-span-2">
                  {evidence.contributing_sources.join(", ")}
                  {remaining > 0 && <span className="ml-1 whitespace-nowrap text-muted-foreground">+{remaining} more</span>}
                </Field>
              </FieldList>
              <p className="text-xs leading-5 text-muted-foreground">{evidence.explanation}</p>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{gate?.status === "disabled" ? "Correlation disabled at admission." : "Correlation evidence unavailable."}</p>
          )}
        </CardContent>
      )}
    </Card>
  )
}
