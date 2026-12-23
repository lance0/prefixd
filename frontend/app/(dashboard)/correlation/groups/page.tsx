import { Suspense } from "react"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { PageHeader } from "@/components/dashboard/page-header"

export default function SignalGroupsPage() {
  return <Suspense fallback={<PageHeader title="Attacks" />}><GroupsTab /></Suspense>
}
