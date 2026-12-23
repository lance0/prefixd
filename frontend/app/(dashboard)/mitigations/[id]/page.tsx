"use client"

import { use } from "react"
import Link from "next/link"
import { PageHeader } from "@/components/dashboard/page-header"
import { RuleActions, RuleSummary, RuleTags, useRefreshRule, useRuleRow } from "@/components/dashboard/rule-details"
import { StatusDot, StatusWord } from "@/components/dashboard/rule-parts"
import { RuleRecord } from "@/components/dashboard/rule-record"
import { EmptyState, ErrorState, StaleState } from "@/components/dashboard/states"
import { WithdrawProvider } from "@/components/dashboard/withdraw-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useMitigation } from "@/hooks/use-api"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { apiErrorMessage, isNotFound, type Mitigation } from "@/lib/api"
import { attackKey } from "@/lib/attack-rates"
import { mitigationTargetHref } from "@/lib/destination"
import { vectorName } from "@/lib/rule-row"

const back = { href: "/mitigations", label: "Rules" }

function Rule({ mitigation, isOld, onRetry }: { mitigation: Mitigation; isOld: boolean; onRetry: (() => void) | null }) {
  const now = useEverySecond((time) => Math.floor(time / 15_000) * 15_000)
  const row = useRuleRow(mitigation, isOld)
  const history = mitigationTargetHref(mitigation)
  const refresh = useRefreshRule(mitigation.mitigation_id)
  const attack = useAttackRates(HOUR).attacks.find(({ key }) => key === attackKey(mitigation)) ?? null

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <PageHeader
        back={back}
        title={history ? <Link href={history} className="rounded-sm font-mono break-all hover:underline">{row.address}</Link> : <span className="font-mono break-all">{row.address}</span>}
        meta={
          <>
            <span className="flex items-center gap-2"><StatusDot tone={row.tone} /><StatusWord row={row} /></span>
            <span className="text-muted-foreground">{[vectorName(mitigation.vector), row.service, row.customer, `Location ${mitigation.pop}`].filter(Boolean).join(" · ")}</span>
            <RuleTags mitigation={mitigation} />
          </>
        }
        actions={<RuleActions row={row} onChanged={refresh} />}
      />
      {onRetry ? <Card className="py-0"><div className="px-4"><StaleState title="This rule could not be read again." readAt={null} onRetry={onRetry} /></div></Card> : null}
      <RuleSummary row={row} attack={attack} isPage />
      <RuleRecord mitigation={mitigation} now={now} isOld={isOld} isPage />
    </div>
  )
}

/** One rule, with all that is stored about it. */
export default function RulePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params)
  const { data: mitigation, error, isOld, mutate } = useMitigation(id)
  const retry = () => { void mutate() }

  if (!mitigation) {
    return (
      <div className="grid gap-4">
        <PageHeader back={back} title="Rule" />
        {error && isNotFound(error) ? <Card className="py-0"><EmptyState title="This rule is not known" description="It may be older than what is kept." action={<Button variant="outline" size="sm" nativeButton={false} role="link" render={<Link href="/mitigations?status=all" />}>Show all rules</Button>} /></Card>
          : error ? <Card className="py-0"><ErrorState title="This rule could not be loaded" detail={apiErrorMessage(error, "It may still be active.")} onRetry={retry} /></Card>
            : <div role="status" aria-label="Loading the rule"><Skeleton className="h-96" /></div>}
      </div>
    )
  }

  return <WithdrawProvider rule={mitigation}><Rule mitigation={mitigation} isOld={isOld} onRetry={error ? retry : null} /></WithdrawProvider>
}
