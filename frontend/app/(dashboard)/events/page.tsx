import { Suspense } from "react"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { PageHeader } from "@/components/dashboard/page-header"

export default function EventsPage() {
  return <Suspense fallback={<PageHeader title="Reports" />}><EventsContentLive /></Suspense>
}
