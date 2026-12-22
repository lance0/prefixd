import { useCallback, useLayoutEffect, useRef, useState } from "react"
import type { SWRResponse } from "swr"
import { toast } from "sonner"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { detectorSources } from "@/lib/detector-sources"
import { useConfigDraft } from "@/hooks/use-config-draft"
import { useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { getConfigPlaybooks, updatePlaybooks, type ConfigPlaybook, type ConfigPlaybooksResponse } from "@/lib/api"
import { toYaml } from "@/lib/config-revision"
import { ConfigAlerts } from "./config-alerts"
import { PlaybookEditor, type EditorDraft } from "./playbook-editor"
import { loadedVersion, PlaybookTest, type PlaybookTestHandle } from "./playbook-test"
import { PlaybookYamlEditor } from "./playbook-yaml-editor"

type View = "form" | "yaml"

interface WorkspaceProps {
  /** The loaded playbooks. */
  data: ConfigPlaybooksResponse
  response: SWRResponse<ConfigPlaybooksResponse, Error>
  view: View
  onViewChange: (view: View) => void
  onDirtyChange?: (dirty: boolean) => void
}

export function PlaybookWorkspace({ data, response, view, onViewChange, onDirtyChange }: WorkspaceProps) {
  const { formatTime } = useTimeFormat()
  const doc = useConfigDraft("playbooks", response, getConfigPlaybooks)
  const { base, start, end } = doc
  // Bumped by a save or a load, which replace the editor even when the revision did not change.
  const [round, setRound] = useState(0)
  // An editor with changes keeps the version it started from.
  const shown = base ?? data
  const version = `${shown.revision ?? shown.loaded_at}:${round}`
  const dirty = base !== null
  useUnsavedChanges(dirty)
  useLayoutEffect(() => onDirtyChange?.(dirty), [dirty, onDirtyChange])

  const track = useCallback((changed: boolean) => {
    if (!changed) end()
    else if (!base) start()
  }, [base, start, end])

  const [handoff, setHandoff] = useState<{ version: string; seed: ConfigPlaybook[] }>()
  const current = useRef<EditorDraft | null>(null)
  const test = useRef<PlaybookTestHandle>(null)
  const [blocked, setBlocked] = useState(false)
  const selected = useRef<HTMLButtonElement>(null)
  const { data: inventory, isLoading } = useConfigInventory()
  const { data: correlation } = useCorrelationConfig()

  // Don't copy the entire draft into parent state on every keystroke.
  const receive = useCallback((draft: EditorDraft) => {
    current.current = draft
    setBlocked(draft.transfer === null)
    test.current?.invalidate()
  }, [])

  function switchView(target: View) {
    const seed = current.current?.transfer

    if (!seed || target === view || doc.busy) return
    setHandoff({ version, seed })
    onViewChange(target)
  }

  const previousVersion = useRef(version)

  useLayoutEffect(() => {
    // A successful save remounts only the editor. Don't steal focus from a user who moved on.
    if (previousVersion.current !== version && document.activeElement === document.body) selected.current?.focus()
    previousVersion.current = version
  }, [version])

  const props = {
    playbooks: shown.playbooks,
    saving: doc.busy,
    saveBlocked: doc.saveBlocked,
    // Discarding would only bring back the version the controller just refused.
    discardBlocked: doc.conflict === "version_changed",
    onDirtyChange: track,
    onSave: async (playbooks: ConfigPlaybook[]) => {
      if (!(await doc.save((revision) => updatePlaybooks(playbooks, revision)))) return false
      setRound((previous) => previous + 1)
      toast.success("Playbooks saved and reloaded")
    },
    alerts: (draft: () => string) => (
      <ConfigAlerts
        draft={doc}
        toText={(saved) => toYaml({ playbooks: saved.playbooks })}
        mine={() => ({ text: draft() })}
        note="You can paste your draft into the YAML view."
        onLoad={() => { end(); setRound((previous) => previous + 1) }}
      />
    ),
  }

  const seed = handoff?.version === version ? handoff.seed : undefined

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-muted-foreground">
          <p>First match wins. Put specific playbooks first.</p>
          <span className="tabular-nums">Loaded {formatTime(shown.loaded_at)}</span>
        </div>
        <div role="group" aria-label="Playbook editor view" className="flex items-center gap-1 rounded-md border p-0.5">
          {(["form", "yaml"] as const).map((target) => (
            <button
              key={target}
              ref={view === target ? selected : undefined}
              type="button"
              aria-pressed={view === target}
              disabled={target !== view && (doc.busy || blocked)}
              onClick={() => switchView(target)}
              className="min-h-8 rounded-sm px-2.5 text-sm text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 aria-pressed:bg-secondary aria-pressed:font-medium aria-pressed:text-foreground"
            >
              {target === "form" ? "Form" : "YAML"}
            </button>
          ))}
        </div>
      </div>
      <PlaybookTest ref={test} draft={() => current.current} loadedVersion={loadedVersion(response)} busy={doc.busy} />
      {view === "form" ? (
        <PlaybookEditor key={version} {...props} seed={seed} onDraft={receive} customers={inventory?.customers} inventoryLoading={isLoading} sources={detectorSources(correlation?.config).matchSources} />
      ) : (
        <PlaybookYamlEditor key={version} {...props} seed={seed} onDraft={receive} />
      )}
    </div>
  )
}
