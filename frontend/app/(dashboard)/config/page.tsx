"use client"

import { useState } from "react"
import { useSWRConfig } from "swr"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { PageHeader } from "@/components/dashboard/page-header"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useConfigSettings, useConfigPlaybooks } from "@/hooks/use-api"
import { reloadConfiguration } from "@/hooks/use-config-draft"
import { apiErrorMessage, reloadStatus, reloadStatusClass, type ReloadStatus } from "@/lib/api"
import { usePermissions } from "@/hooks/use-permissions"
import { useTabParam } from "@/hooks/use-tab-param"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { RefreshCw, Loader2 } from "lucide-react"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { ReadOnlyPlaybookCard } from "@/components/dashboard/playbook-editor"
import { ObservingPlaybooksSummary } from "@/components/dashboard/playbook-observe-summary"
import { PlaybookTest } from "@/components/dashboard/playbook-test"
import { PlaybookWorkspace } from "@/components/dashboard/playbook-workspace"

const TABS = ["settings", "playbooks", "alerting"] as const

export default function ConfigPage() {
  const { formatTime } = useTimeFormat()
  const [activeTab, setActiveTab] = useTabParam(TABS)
  const { data: settingsData, error: settingsError, mutate: mutateSettings } = useConfigSettings()
  const playbooksResponse = useConfigPlaybooks()
  const { data: playbooksData, error: playbooksError, mutate: mutatePlaybooks } = playbooksResponse
  const { mutate } = useSWRConfig()
  const { canReloadConfig, canEditPlaybooks, isOperator } = usePermissions()
  const [reloading, setReloading] = useState(false)
  const [reloadResult, setReloadResult] = useState<ReloadStatus | null>(null)
  const [playbookView, setPlaybookView] = useState<"form" | "yaml">("form")
  // A tab with unsaved changes stays mounted while another one is open.
  const [playbooksDirty, setPlaybooksDirty] = useState(false)
  const [alertingDirty, setAlertingDirty] = useState(false)

  const handleReload = async () => {
    setReloading(true)
    setReloadResult(null)

    try {
      const result = reloadStatus(await reloadConfiguration(mutate))
      setReloadResult(result)

      // Keys waiting on a restart stay visible until the next reload.
      if (result.tone === "ok") setTimeout(() => setReloadResult(null), 5000)
    } catch (e) {
      setReloadResult(reloadStatus(e instanceof Error ? e : new Error(String(e))))
    } finally {
      setReloading(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Configuration"
        description={canEditPlaybooks ? "Settings, playbooks and alerting for this controller." : "Running controller configuration (read-only)."}
        actions={
          <>
            {reloadResult && (
              <span role="status" className={reloadStatusClass[reloadResult.tone]}>
                {reloadResult.text}
              </span>
            )}
            {canReloadConfig && (
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button variant="outline" size="sm" onClick={handleReload} disabled={reloading}>
                      {reloading ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <RefreshCw className="size-4" aria-hidden="true" />
                      )}
                      Reload
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>Hot-reload inventory, playbooks, correlation and alerting from disk</TooltipContent>
                </Tooltip>
              </TooltipProvider>
            )}
          </>
        }
      />

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="settings">Settings</TabsTrigger>
          <TabsTrigger value="playbooks">
            Playbooks
            {playbooksData ? (
              <Badge variant="secondary">{playbooksData.total_playbooks}</Badge>
            ) : null}
          </TabsTrigger>
          <TabsTrigger value="alerting">Alerting</TabsTrigger>
        </TabsList>

        <TabsContent value="settings" className="mt-4">
          {settingsError ? (
            <div className="rounded-md border bg-card">
              <ErrorState
                title="Unable to load settings"
                detail={apiErrorMessage(settingsError, "The controller keeps its running configuration; retry, or check that it is reachable.")}
                onRetry={() => { void mutateSettings() }}
              />
            </div>
          ) : !settingsData ? (
            <div className="rounded-md border bg-card"><LoadingRows label="Loading settings" /></div>
          ) : (
            <Card>
              <CardHeader className="flex flex-wrap items-center justify-between gap-2">
                <CardTitle className="font-mono">prefixd.yaml</CardTitle>
                <span className="text-xs text-muted-foreground tabular-nums">
                  Loaded {formatTime(settingsData.loaded_at)}
                </span>
              </CardHeader>
              <CardContent>
                <pre className="max-h-[600px] overflow-auto whitespace-pre-wrap rounded-md bg-muted/50 p-4 font-mono text-xs">
                  {JSON.stringify(settingsData.settings, null, 2)}
                </pre>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="playbooks" forceMount={playbooksDirty || undefined} hidden={activeTab !== "playbooks"} className="mt-4 space-y-3">
          {!playbooksData && playbooksError ? (
            <div className="rounded-md border bg-card">
              <ErrorState
                title="Unable to load playbooks"
                detail={apiErrorMessage(playbooksError, "The running playbooks are unchanged; retry before editing.")}
                onRetry={() => { void mutatePlaybooks() }}
              />
            </div>
          ) : !playbooksData ? (
            <div className="rounded-md border bg-card"><LoadingRows label="Loading playbooks" /></div>
          ) : canEditPlaybooks ? (
            <PlaybookWorkspace
              data={playbooksData}
              response={playbooksResponse}
              view={playbookView}
              onViewChange={setPlaybookView}
              onDirtyChange={setPlaybooksDirty}
            />
          ) : (
            <>
              <ObservingPlaybooksSummary playbooks={playbooksData.playbooks} />
              {isOperator && <PlaybookTest loaded={playbooksData} />}
              {playbooksData.playbooks.length === 0 ? (
                <div className="rounded-md border bg-card">
                  <EmptyState title="No playbooks configured" description="Without playbooks, events are recorded but no mitigation is proposed." />
                </div>
              ) : (
                <>
                  <p className="text-xs text-muted-foreground">First enforced match wins. All specified fields must match.</p>
                  {playbooksData.playbooks.map((playbook) => (
                    <ReadOnlyPlaybookCard key={playbook.name} playbook={playbook} />
                  ))}
                </>
              )}
            </>
          )}
        </TabsContent>

        <TabsContent value="alerting" forceMount={alertingDirty || undefined} hidden={activeTab !== "alerting"} className="mt-4">
          <AlertingConfigPanel onDirtyChange={setAlertingDirty} />
        </TabsContent>
      </Tabs>
    </div>
  )
}
