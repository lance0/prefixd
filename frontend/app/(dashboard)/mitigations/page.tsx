import { Suspense } from "react"
import { PageHeader } from "@/components/dashboard/page-header"
import { RulesView } from "@/components/dashboard/rules-view"

export default function RulesPage() {
  return <Suspense fallback={<PageHeader title="Rules" />}><RulesView /></Suspense>
}
