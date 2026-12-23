"use client"

import { useRef } from "react"
import { Plus } from "lucide-react"
import { WithDetails } from "@/components/dashboard/details"
import { PageHeader } from "@/components/dashboard/page-header"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { useCorrelationConfig } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { apiErrorMessage, type CorrelationConfig } from "@/lib/api"
import { AgreementCard } from "./agreement-card"
import { DetectorList } from "./detector-list"
import { DetectorPanel, NoDetectorPanel } from "./detector-panel"
import { useDetectorEditor, type DetectorEditor } from "./use-detector-editor"
import { useDetectors } from "./use-detectors"

const TITLE = { title: "Detectors", note: "Which detectors report attacks, and how much prefixd trusts each of them." }

function AddDetector({ edit }: { edit: DetectorEditor["edit"] }) {
  const trigger = useRef<HTMLButtonElement>(null)

  return (
    <DropdownMenu>
      <DropdownMenuTrigger ref={trigger} render={<Button variant="outline" />}><Plus aria-hidden="true" />Add detector</DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72">
        <DropdownMenuItem className="items-start py-1.5" onClick={() => edit({ kind: "source", name: "" }, trigger.current)}>
          <span>One that sends reports itself<span className="block text-xs text-muted-foreground">FastNetMon, Alertmanager or a script</span></span>
        </DropdownMenuItem>
        <DropdownMenuItem className="items-start py-1.5" onClick={() => edit({ kind: "webhook", name: "" }, trigger.current)}>
          <span>One with a webhook<span className="block text-xs text-muted-foreground">Posts JSON of its own shape</span></span>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** The page of the detectors: the list, what they need together, and the details of one of them. */
export function DetectorsView() {
  const response = useCorrelationConfig()
  const { data, error, mutate } = response
  const { isAdmin } = usePermissions()
  const editor = useDetectorEditor(response)
  const retry = () => { void mutate() }

  if (!data) {
    return (
      <div className="grid gap-4">
        <PageHeader {...TITLE} />
        <Card className="gap-0 py-0">
          {error ? <ErrorState title="The detectors could not be loaded" detail={apiErrorMessage(error, "The settings that the controller uses are unchanged.")} onRetry={retry} /> : <LoadingRows label="Loading the detectors" rows={5} />}
        </Card>
      </div>
    )
  }

  return <Loaded config={data.config} editor={editor} isAdmin={isAdmin} onRetry={error ? retry : undefined} />
}

interface LoadedProps {
  config: CorrelationConfig
  editor: DetectorEditor
  isAdmin: boolean
  /** The last read failed. */
  onRetry?: () => void
}

const NO_FILTERS: readonly never[] = []

function Loaded({ config, editor, isAdmin, onRetry }: LoadedProps) {
  const detectors = useDetectors(config)
  const { selected, select } = useUrlFilters(NO_FILTERS)
  const row = detectors.rows.find(({ name }) => name === selected)

  return (
    <>
      <WithDetails
        id={selected}
        onSelect={select}
        panel={selected === null ? null
          : row ? (props) => <DetectorPanel {...props} row={row} config={config} isLoading={detectors.isLoading} editor={isAdmin ? editor : null} />
            : (props) => <NoDetectorPanel {...props} name={selected} isLoading={detectors.isLoading} />}
      >
        <PageHeader {...TITLE} actions={isAdmin ? <AddDetector edit={editor.edit} /> : null} />
        {onRetry ? <StaleState title="The settings could not be read again." readAt={null} onRetry={onRetry} /> : null}
        {editor.notices}
        <DetectorList config={config} detectors={detectors} selected={selected} onSelect={select} canEdit={isAdmin} />
        <AgreementCard config={config} detectors={detectors.rows.length} onEdit={isAdmin ? () => editor.edit({ kind: "agreement" }) : undefined} />
      </WithDetails>
      {editor.dialogs}
    </>
  )
}
