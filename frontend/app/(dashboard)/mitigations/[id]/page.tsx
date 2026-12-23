"use client"

import { use } from "react"
import Link from "next/link"
import { ActionBadge } from "@/components/dashboard/action-badge"
import { mitigationRouterNote } from "@/components/dashboard/evidence-ladder"
import { PageHeader } from "@/components/dashboard/page-header"
import { RuleActions, RuleSummary, RuleTags, useRefreshRule, useRuleRow } from "@/components/dashboard/rule-details"
import { RefreshFailureNotice, RuleRecord } from "@/components/dashboard/rule-record"
import { ErrorState, LoadingRows } from "@/components/dashboard/states"
import { StatusBadge } from "@/components/dashboard/status-badge"
import { Tag } from "@/components/dashboard/status-pill"
import { WithdrawProvider } from "@/components/dashboard/withdraw-provider"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useMitigation } from "@/hooks/use-api"
import { HOUR, useAttackRates } from "@/hooks/use-attack-rates"
import { useEverySecond } from "@/hooks/use-controller-now"
import { apiErrorMessage, isNotFound, type Mitigation } from "@/lib/api"
import { attackKey } from "@/lib/attack-rates"
import { mitigationTargetHref } from "@/lib/destination"
import { formatTimeRemaining } from "@/lib/format"

/** The address in the title, which is there for any rule. */
const title = () => document.querySelector<HTMLElement>("h1 a")

function Rule({ mitigation, refreshFailed }: { mitigation: Mitigation; refreshFailed: boolean }) {
  const { formatTime } = useTimeFormat()
  const now = useEverySecond((time) => Math.floor(time / 15_000) * 15_000)
  const row = useRuleRow(mitigation)
  const refresh = useRefreshRule(mitigation.mitigation_id)
  const attack = useAttackRates(HOUR).attacks.find(({ key }) => key === attackKey(mitigation)) ?? null
  const expired = Date.parse(mitigation.expires_at) <= now
  const routerNote = mitigationRouterNote(mitigation)

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ href: "/mitigations", label: "Rules" }}
        title={<Link href={mitigationTargetHref(mitigation)} className="rounded-sm font-mono break-all hover:underline">{mitigation.victim_ip}</Link>}
        meta={
          <>
            <StatusBadge status={mitigation.status} />
            {routerNote ? <span className="text-xs text-muted-foreground">{routerNote}</span> : null}
            <RuleTags mitigation={mitigation} />
            <ActionBadge actionType={mitigation.action_type} rateBps={mitigation.rate_bps} dscp={mitigation.dscp} />
            <Tag>{mitigation.vector.replaceAll("_", " ")}</Tag>
            <span className="text-muted-foreground">POP <span className="font-mono text-foreground">{mitigation.pop}</span></span>
            <span className="text-muted-foreground tabular-nums">
              {mitigation.withdrawn_at
                ? <>Withdrawn <time dateTime={mitigation.withdrawn_at}>{formatTime(mitigation.withdrawn_at, now)}</time></>
                : expired
                  ? <>Expired <time dateTime={mitigation.expires_at}>{formatTime(mitigation.expires_at, now)}</time></>
                  : <>Expires in <span className="font-medium text-foreground">{formatTimeRemaining(mitigation.expires_at, now)}</span> · <time dateTime={mitigation.expires_at}>{formatTime(mitigation.expires_at, now)}</time></>}
            </span>
          </>
        }
        actions={<RuleActions row={row} onChanged={refresh} />}
      />
      {refreshFailed ? <RefreshFailureNotice /> : null}
      <RuleSummary row={row} attack={attack} isPage />
      <RuleRecord mitigation={mitigation} now={now} refreshFailed={refreshFailed} isPage />
    </div>
  )
}

export default function MitigationDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params)
  const { data: mitigation, error: mitigationError, isLoading, mutate } = useMitigation(id)

  if (isLoading && !mitigationError) {
    return (
      <div className="space-y-6">
        <PageHeader back={{ href: "/mitigations", label: "Rules" }} title="Mitigation" />
        <div className="rounded-md border bg-card"><LoadingRows label="Loading mitigation" /></div>
      </div>
    )
  }

  if (!mitigation && mitigationError && !isNotFound(mitigationError)) {
    return (
      <div className="space-y-6">
        <PageHeader back={{ href: "/mitigations", label: "Rules" }} title="Mitigation" />
        <div className="rounded-md border bg-card">
          <ErrorState
            title="Unable to load this mitigation"
            detail={apiErrorMessage(mitigationError, "The rule may still be active; retry, or check that the controller is reachable.")}
            onRetry={() => { void mutate() }}
          />
        </div>
      </div>
    )
  }

  if (!mitigation) {
    return (
      <PageHeader
        back={{ href: "/mitigations", label: "Rules" }}
        title="Mitigation not found"
        description="This mitigation ID does not exist or is no longer retained."
      />
    )
  }

  return <WithdrawProvider fallback={title} rule={mitigation}><Rule mitigation={mitigation} refreshFailed={Boolean(mitigationError)} /></WithdrawProvider>
}
