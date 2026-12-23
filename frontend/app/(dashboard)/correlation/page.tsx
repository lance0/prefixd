"use client"

import { useState } from "react"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useTabParam } from "@/hooks/use-tab-param"
import { PageHeader } from "@/components/dashboard/page-header"
import { SignalsTab } from "@/components/dashboard/correlation/signals-tab"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { CacheTab } from "@/components/dashboard/correlation/cache-tab"

const TABS = ["signals", "cache", "config"] as const

export default function CorrelationPage() {
  const [activeTab, setActiveTab] = useTabParam(TABS)
  // Unsaved settings stay mounted while another tab is open.
  const [configDirty, setConfigDirty] = useState(false)

  return (
    <div className="space-y-6">
      <PageHeader
        title="Correlation"
        description="Combine signals from several detectors before mitigating, and review how each group reached its confidence."
      />

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="signals">Signals</TabsTrigger>
          <TabsTrigger value="cache">Cache</TabsTrigger>
          <TabsTrigger value="config">Configuration</TabsTrigger>
        </TabsList>

        <TabsContent value="signals" className="mt-4">
          <SignalsTab />
        </TabsContent>

        <TabsContent value="cache" className="mt-4">
          <CacheTab />
        </TabsContent>

        <TabsContent value="config" keepMounted={configDirty || undefined} hidden={activeTab !== "config"} className="mt-4">
          <ConfigTab onDirtyChange={setConfigDirty} />
        </TabsContent>
      </Tabs>
    </div>
  )
}
