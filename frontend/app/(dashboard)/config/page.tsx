"use client"

import { useState, type ReactNode } from "react"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { PageIsShown } from "@/components/dashboard/details"
import { PageHeader } from "@/components/dashboard/page-header"
import { PlaybooksView, TestButton } from "@/components/dashboard/playbook-list"
import { usePlaybookTest } from "@/components/dashboard/playbook-test"
import { PlaybookWorkspace } from "@/components/dashboard/playbook-workspace"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { useReload } from "@/components/dashboard/use-reload"
import { Card } from "@/components/ui/card"
import { useConfigPlaybooks } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useTabParam } from "@/hooks/use-tab-param"
import { apiErrorMessage, type ConfigPlaybooksResponse } from "@/lib/api"

const TABS = ["playbooks", "alerting"] as const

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
                {error ? <ErrorState title="The playbooks could not be loaded" detail={apiErrorMessage(error, "The controller still uses the ones it has.")} onRetry={retry} /> : <LoadingRows label="Loading playbooks" />}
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
