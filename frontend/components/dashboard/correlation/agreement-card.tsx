"use client"

import Link from "next/link"
import { TriangleAlert, Users } from "lucide-react"
import { Statement } from "@/components/dashboard/details"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useConfigPlaybooks } from "@/hooks/use-api"
import type { ConfigPlaybook, CorrelationConfig } from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { agreementWords, numberWord } from "@/lib/detectors"
import { playbookHref, secondsWords } from "@/lib/playbook-words"

/** What a playbook sets for itself: "3 detectors, 80% confidence". */
function ownWords({ correlation: own }: ConfigPlaybook): string {
  return [
    own?.min_sources == null ? null : `${own.min_sources} ${own.min_sources === 1 ? "detector" : "detectors"}`,
    own?.confidence_threshold == null ? null : `${formatConfidence(own.confidence_threshold)} confidence`,
    own?.confidence_decay_half_life_seconds == null ? null : own.confidence_decay_half_life_seconds === 0 ? "age does not matter" : `older reports count half after ${secondsWords(own.confidence_decay_half_life_seconds)}`,
  ].filter(Boolean).join(", ")
}

/** What the detectors need together before there is a rule. */
export function AgreementCard({ config, detectors, onEdit }: {
  config: CorrelationConfig
  /** How many there are. */
  detectors: number
  /** For those who can change it. */
  onEdit?: () => void
}) {
  const { data, error, mutate } = useConfigPlaybooks()
  const { lead, rest } = agreementWords(config)
  const own = data?.playbooks.filter((playbook) => ownWords(playbook) !== "") ?? []

  return (
    <Card className="gap-0 py-0">
      <div className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b px-4 py-2">
        <h2 className="font-medium">When detectors agree</h2>
        {onEdit ? <Button variant="outline" size="sm" onClick={onEdit} aria-label="Change when detectors agree">Change</Button> : null}
      </div>
      <div className="max-w-[80ch] space-y-3 px-4 py-4">
        <Statement icon={<Users aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead={lead} rest={rest.join(" ")} />
        {config.enabled && detectors < config.min_sources ? (
          <Statement
            icon={<TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warning" />}
            lead={`${detectors === 0 ? "No detector is" : detectors === 1 ? "Only one detector is" : `Only ${numberWord(detectors).toLowerCase()} detectors are`} known`}
            rest="Until more of them report, only a playbook with its own setting can make a rule."
          />
        ) : null}
      </div>
      {error ? (
        <div role="status" className="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3">
          <p className="text-pretty text-muted-foreground">Which playbooks have their own setting could not be read.</p>
          <Button variant="outline" size="sm" onClick={() => { void mutate() }}>Retry</Button>
        </div>
      ) : own.length > 0 ? (
        <section aria-label="Playbooks with their own setting" className="border-t px-4 py-3">
          <h3 className="mb-1 text-muted-foreground">These playbooks have their own setting{config.enabled ? "" : ", which does nothing while correlation is off"}</h3>
          <ul>
            {own.map((playbook) => (
              <li key={playbook.name} className="flex flex-wrap items-baseline gap-x-4 py-1">
                <Link href={playbookHref(playbook.name)} className="min-w-0 rounded-sm font-mono text-[0.8125rem] wrap-anywhere underline-offset-4 hover:underline">{playbook.name}</Link>
                <span className="text-muted-foreground">{ownWords(playbook)}</span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </Card>
  )
}
