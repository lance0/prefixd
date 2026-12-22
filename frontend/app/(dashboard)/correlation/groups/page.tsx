"use client"

import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { PageHeader } from "@/components/dashboard/page-header"
import { Badge } from "@/components/ui/badge"
import { useOpenSignalGroupCount } from "@/hooks/use-api"

export default function SignalGroupsPage() {
  const openGroupCount = useOpenSignalGroupCount()

  return (
    <>
      <PageHeader
        title="Signal groups"
        description="Reports of one attack from several detectors, and how each group reached its confidence."
        actions={openGroupCount > 0 ? <Badge variant="secondary">{openGroupCount} open</Badge> : null}
      />
      <GroupsTab />
    </>
  )
}
