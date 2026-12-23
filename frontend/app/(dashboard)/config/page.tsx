"use client"

import { useState, type ReactNode } from "react"
import { useSWRConfig } from "swr"
import { Loader2, RefreshCw } from "lucide-react"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { PageIsShown } from "@/components/dashboard/details"
import { PageHeader } from "@/components/dashboard/page-header"
import { PlaybooksView, TestButton } from "@/components/dashboard/playbook-list"
import { usePlaybookTest } from "@/components/dashboard/playbook-test"
import { PlaybookWorkspace } from "@/components/dashboard/playbook-workspace"
import { ProtectionLossSamples, RELOAD_ALTERNATIVE, useProtectionLossConfirmation } from "@/components/dashboard/protection-loss-dialog"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useConfigPlaybooks } from "@/hooks/use-api"
import { reloadConfiguration } from "@/hooks/use-config-draft"
import { usePermissions } from "@/hooks/use-permissions"
import { useTabParam } from "@/hooks/use-tab-param"
import { apiErrorMessage, reloadStatus, reloadStatusClass, type ConfigPlaybooksResponse, type ReloadStatus } from "@/lib/api"

const TABS = ["playbooks", "alerting"] as const

/** Reads the files of the controller again: the button, what came of it, and the question before protection is lost. */
function useReload() {
  const { mutate } = useSWRConfig()
  const { canReloadConfig } = usePermissions()
  const [reloading, setReloading] = useState(false)
  const [status, setStatus] = useState<ReloadStatus | null>(null)
  const protection = useProtectionLossConfirmation()

  const reload = async () => {
    setReloading(true)
    setStatus(null)

    try {
      await protection.run({
        action: (confirmProtectionLoss) => reloadConfiguration(mutate, confirmProtectionLoss),
        confirmLabel: "Confirm reload",
        alternative: RELOAD_ALTERNATIVE,
        onResult: (outcome) => {
          const result = reloadStatus(outcome)
          setStatus(result)

          // Keys waiting on a restart stay visible until the next reload.
          if (result.tone === "ok") setTimeout(() => setStatus(null), 5000)
        },
        onError: (error) => { setStatus(reloadStatus(error)) },
      })
    } finally {
      setReloading(false)
    }
  }

  const button = canReloadConfig ? (
    <Button variant="outline" onClick={() => { void reload() }} disabled={reloading || protection.busy} title="Reads inventory, playbooks, correlation and alerting from the files again">
      {reloading ? <Loader2 className="animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <RefreshCw aria-hidden="true" />}<span className="max-sm:sr-only">Reload</span>
    </Button>
  ) : null

  const result = status ? (
    <div className="space-y-1">
      <p role="status" className={reloadStatusClass[status.tone]}>{status.text}</p>
      {status.protection ? <ProtectionLossSamples impact={status.protection} /> : null}
    </div>
  ) : null

  return { button, result, dialog: protection.dialog }
}

/** For those who cannot change playbooks. An operator can test the loaded ones. */
function LoadedPlaybooks({ data, error, onRetry, header }: { data: ConfigPlaybooksResponse; error: Error | undefined; onRetry: () => void; header: (actions: ReactNode) => ReactNode }) {
  const { isOperator } = usePermissions()
  const test = usePlaybookTest({ loaded: data })

  return (
    <PlaybooksView
      header={header(isOperator ? <TestButton test={test} from="test:page">Test a report</TestButton> : null)}
      playbooks={data.playbooks}
      loaded={data}
      test={isOperator ? test : null}
      notices={error ? <StaleState title="The playbooks could not be read again." readAt={null} onRetry={onRetry} /> : null}
    />
  )
}

export default function ConfigPage() {
  const [view] = useTabParam(TABS)
  const playbooks = useConfigPlaybooks()
  const { data, error, mutate } = playbooks
  const { canEditPlaybooks } = usePermissions()
  const reload = useReload()
  const [playbookView, setPlaybookView] = useState<"form" | "yaml">("form")
  // One with unsaved changes stays mounted while the other one is open.
  const [playbooksDirty, setPlaybooksDirty] = useState(false)
  const [alertingDirty, setAlertingDirty] = useState(false)
  const retry = () => { void mutate() }
  const hasPlaybooks = view === "playbooks"

  const header = (title: string, note: string, actions?: ReactNode) => (
    <div className="space-y-2">
      <PageHeader title={title} note={note} actions={<>{reload.button}{actions}</>} />
      {reload.result}
    </div>
  )

  const playbooksHeader = (actions?: ReactNode) => header("Playbooks", "What prefixd does about an attack. The first enforced playbook that matches a report answers it.", actions)

  return (
    <>
      {reload.dialog}
      {hasPlaybooks || playbooksDirty ? (
        <PageIsShown value={hasPlaybooks}><div hidden={!hasPlaybooks}>
          {data && canEditPlaybooks ? (
            <PlaybookWorkspace data={data} response={playbooks} view={playbookView} onViewChange={setPlaybookView} onDirtyChange={setPlaybooksDirty} isShown={hasPlaybooks} header={playbooksHeader} />
          ) : data ? <LoadedPlaybooks data={data} error={error} onRetry={retry} header={playbooksHeader} /> : (
            <div className="space-y-4">
              {playbooksHeader()}
              <Card className="px-4 py-0">
                {error ? <ErrorState title="Unable to load playbooks" detail={apiErrorMessage(error, "The controller still uses the ones it has.")} onRetry={retry} /> : <LoadingRows label="Loading playbooks" />}
              </Card>
            </div>
          )}
        </div></PageIsShown>
      ) : null}
      {!hasPlaybooks || alertingDirty ? (
        <PageIsShown value={!hasPlaybooks}><div hidden={hasPlaybooks}>
          <AlertingConfigPanel onDirtyChange={setAlertingDirty} header={(actions) => header("Alerts", "Where prefixd sends its news, and which news.", actions)} />
        </div></PageIsShown>
      ) : null}
    </>
  )
}
