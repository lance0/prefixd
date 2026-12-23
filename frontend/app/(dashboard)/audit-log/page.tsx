import { Suspense } from "react"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { PageHeader } from "@/components/dashboard/page-header"

export default function AuditLogPage() {
  return <Suspense fallback={<PageHeader title="Changes" />}><AuditLogContentLive /></Suspense>
}
