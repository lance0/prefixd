"use client"

import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { PageHeader } from "@/components/dashboard/page-header"
import { Badge } from "@/components/ui/badge"
import { OPEN_GROUPS, useSignalGroups } from "@/hooks/use-api"

export default function SignalGroupsPage() {
  const { data: open } = useSignalGroups(OPEN_GROUPS)

  return (
    <>
      <PageHeader
        title="Signal groups"
        description="Reports of one attack from several detectors, and how each group reached its confidence."
        actions={open?.count ? <Badge variant="secondary">{open.count}{open.has_more ? " or more" : ""} open</Badge> : null}
      />
      <GroupsTab />
    </>
  )
}
