import { Suspense } from "react"
import { OutgoingAttacks } from "@/components/dashboard/outgoing-attacks"
import { PageHeader } from "@/components/dashboard/page-header"

export default function OutgoingAttacksPage() {
  return <Suspense fallback={<PageHeader title="Outgoing attacks" />}><OutgoingAttacks /></Suspense>
}
