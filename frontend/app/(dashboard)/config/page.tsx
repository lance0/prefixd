"use client"

import { useState } from "react"
import { useSWRConfig } from "swr"
import { PageHeader } from "@/components/dashboard/page-header"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useConfigPlaybooks } from "@/hooks/use-api"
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
import { ProtectionLossSamples, RELOAD_ALTERNATIVE, useProtectionLossConfirmation } from "@/components/dashboard/protection-loss-dialog"

const TABS = ["playbooks", "alerting"] as const

export default function ConfigPage() {
  const [activeTab, setActiveTab] = useTabParam(TABS)
  const playbooksResponse = useConfigPlaybooks()
  const { data: playbooksData, error: playbooksError, mutate: mutatePlaybooks } = playbooksResponse
  const { mutate } = useSWRConfig()
  const { canReloadConfig, canEditPlaybooks, isOperator } = usePermissions()
  const [reloading, setReloading] = useState(false)
  const [reloadResult, setReloadResult] = useState<ReloadStatus | null>(null)
  const reloadProtection = useProtectionLossConfirmation()
  const [playbookView, setPlaybookView] = useState<"form" | "yaml">("form")
  // A tab with unsaved changes stays mounted while another one is open.
  const [playbooksDirty, setPlaybooksDirty] = useState(false)
  const [alertingDirty, setAlertingDirty] = useState(false)

  const handleReload = async () => {
    setReloading(true)
    setReloadResult(null)

    try {
      await reloadProtection.run({
        action: (confirmProtectionLoss) => reloadConfiguration(mutate, confirmProtectionLoss),
        confirmLabel: "Confirm reload",
        alternative: RELOAD_ALTERNATIVE,
        onResult: (outcome) => {
          const result = reloadStatus(outcome)
          setReloadResult(result)

          // Keys waiting on a restart stay visible until the next reload.
          if (result.tone === "ok") setTimeout(() => setReloadResult(null), 5000)
        },
        onError: (error) => {
          setReloadResult(reloadStatus(error))
        },
      })
    } finally {
      setReloading(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Configuration"
        description={canEditPlaybooks ? "Playbooks and alerting for this controller." : "Playbooks and alerting of this controller (read-only)."}
        actions={
          <>
            {reloadResult && (
              <div className="flex max-w-md min-w-0 flex-col items-end gap-1">
                <span role="status" className={reloadStatusClass[reloadResult.tone]}>
                  {reloadResult.text}
                </span>
                {reloadResult.protection ? <ProtectionLossSamples impact={reloadResult.protection} /> : null}
              </div>
            )}
            {canReloadConfig && (
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger
                    render={<Button variant="outline" size="sm" onClick={handleReload} disabled={reloading || reloadProtection.busy} />}
                  >
                    {reloading ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                    ) : (
                      <RefreshCw className="size-4" aria-hidden="true" />
                    )}
                    Reload
                  </TooltipTrigger>
                  <TooltipContent>Hot-reload inventory, playbooks, correlation and alerting from disk</TooltipContent>
                </Tooltip>
              </TooltipProvider>
            )}
          </>
        }
      />
      {reloadProtection.dialog}

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="playbooks">
            Playbooks
            {playbooksData ? (
              <Badge variant="secondary">{playbooksData.total_playbooks}</Badge>
            ) : null}
          </TabsTrigger>
          <TabsTrigger value="alerting">Alerting</TabsTrigger>
        </TabsList>

        <TabsContent value="playbooks" keepMounted={playbooksDirty || undefined} hidden={activeTab !== "playbooks"} className="mt-4 space-y-3">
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

        <TabsContent value="alerting" keepMounted={alertingDirty || undefined} hidden={activeTab !== "alerting"} className="mt-4">
          <AlertingConfigPanel onDirtyChange={setAlertingDirty} />
        </TabsContent>
      </Tabs>
    </div>
  )
}
