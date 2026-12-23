import { Suspense } from "react"
import { AddressHistory } from "@/components/dashboard/address-history"
import { PageHeader } from "@/components/dashboard/page-header"

export default function IpHistoryPage() {
  return <Suspense fallback={<PageHeader title="One address" />}><AddressHistory /></Suspense>
}
