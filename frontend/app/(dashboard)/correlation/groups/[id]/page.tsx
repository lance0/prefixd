"use client"

import { use } from "react"
import Link from "next/link"
import { GroupSummary, groupState } from "@/components/dashboard/correlation/group-details"
import { AddressLinks } from "@/components/dashboard/event-detail-panel"
import { PageHeader } from "@/components/dashboard/page-header"
import { StatusDot } from "@/components/dashboard/rule-parts"
import { EmptyState, ErrorState, StaleState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useSignalGroupDetail } from "@/hooks/use-api"
import { useNames } from "@/hooks/use-overview"
import { apiErrorMessage, isNotFound } from "@/lib/api"
import { vectorName } from "@/lib/rule-row"

const back = { href: "/correlation/groups", label: "Attacks" }

/** One attack, with every report of it and what it still needs. */
export default function SignalGroupDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params)
  const { data: group, error, isOld, mutate } = useSignalGroupDetail(id)
  const names = useNames()
  const retry = () => { void mutate() }

  if (!group) {
    return (
      <div className="grid gap-4">
        <PageHeader back={back} title="Attack" />
        {error && isNotFound(error) ? <Card className="py-0"><EmptyState title="This attack is not known" description="It may be older than what is kept." action={<Button variant="outline" size="sm" nativeButton={false} role="link" render={<Link href="/correlation/groups?status=all" />}>Show all attacks</Button>} /></Card>
          : error ? <Card className="py-0"><ErrorState title="This attack could not be loaded" detail={apiErrorMessage(error, "Detectors can still send reports.")} onRetry={retry} /></Card>
            : <div role="status" aria-label="Loading the attack"><Skeleton className="h-96" /></div>}
      </div>
    )
  }

  const { label, tone } = groupState(group, isOld)
  const own = names.byAddress.get(group.victim_ip)

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
      <PageHeader
        back={back}
        title={<Link href={`/ip-history?ip=${encodeURIComponent(group.victim_ip)}`} className="rounded-sm font-mono break-all hover:underline">{group.victim_ip}</Link>}
        meta={<><span className="flex items-center gap-2"><StatusDot tone={tone} />{label}</span><span className="text-muted-foreground">{[vectorName(group.vector), own?.service, own?.customer].filter(Boolean).join(" · ")}</span></>}
      />
      {error ? <Card className="py-0"><div className="px-4"><StaleState title="This attack could not be read again." readAt={null} onRetry={retry} /></div></Card> : null}
      <GroupSummary group={group} isOld={isOld} isPage />
      <AddressLinks address={group.victim_ip} />
    </div>
  )
}
