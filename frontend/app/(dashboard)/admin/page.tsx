"use client"

import { useSearchParams } from "next/navigation"
import { AccessView } from "@/components/dashboard/access-view"
import { ProtectedView } from "@/components/dashboard/protected-view"
import { SystemView } from "@/components/dashboard/system-view"

/** Three pages that share an address since they were tabs of one. */
export default function AdminPage() {
  const tab = useSearchParams().get("tab")

  return tab === "safelist" ? <ProtectedView /> : tab === "users" || tab === "tokens" ? <AccessView /> : <SystemView />
}
