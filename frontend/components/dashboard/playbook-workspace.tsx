import { useCallback, useLayoutEffect, useRef, useState } from "react"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { detectorSources } from "@/lib/detector-sources"
import type { ConfigPlaybook } from "@/lib/api"
import { PlaybookEditor, type EditorProps } from "./playbook-editor"
import { PlaybookYamlEditor } from "./playbook-yaml-editor"

type View = "form" | "yaml"

type WorkspaceProps = Pick<EditorProps, "playbooks" | "saving" | "onSave"> & {
  loaded: string
  version: string
  view: View
  onViewChange: (view: View) => void
}

export function PlaybookWorkspace({ loaded, version, view, onViewChange, ...props }: WorkspaceProps) {
  const [handoff, setHandoff] = useState<{ version: string; seed: ConfigPlaybook[] }>()
  const current = useRef<ConfigPlaybook[] | null>(null)
  const [blocked, setBlocked] = useState(false)
  const selected = useRef<HTMLButtonElement>(null)
  const { data: inventory, isLoading } = useConfigInventory()
  const { data: correlation } = useCorrelationConfig()

  // Don't copy the entire draft into parent state on every keystroke.
  const receive = useCallback((draft: ConfigPlaybook[] | null) => {
    current.current = draft
    setBlocked(draft === null)
  }, [])

  function switchView(target: View) {
    if (!current.current || target === view || props.saving) return
    setHandoff({ version, seed: current.current })
    onViewChange(target)
  }

  const previousVersion = useRef(version)

  useLayoutEffect(() => {
    // A successful save remounts only the editor. Don't steal focus from a user who moved on.
    if (previousVersion.current !== version && document.activeElement === document.body) selected.current?.focus()
    previousVersion.current = version
  }, [version])

  const seed = handoff?.version === version ? handoff.seed : undefined

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-muted-foreground">
          <p>First match wins. Put specific playbooks first.</p>
          <span className="tabular-nums">Loaded {loaded}</span>
        </div>
        <div role="group" aria-label="Playbook editor view" className="flex items-center gap-1 rounded-md border p-0.5">
          {(["form", "yaml"] as const).map((target) => (
            <button
              key={target}
              ref={view === target ? selected : undefined}
              type="button"
              aria-pressed={view === target}
              disabled={target !== view && (props.saving || blocked)}
              onClick={() => switchView(target)}
              className="min-h-8 rounded-sm px-2.5 text-sm text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 aria-pressed:bg-secondary aria-pressed:font-medium aria-pressed:text-foreground"
            >
              {target === "form" ? "Form" : "YAML"}
            </button>
          ))}
        </div>
      </div>
      {view === "form" ? (
        <PlaybookEditor key={version} {...props} seed={seed} onDraft={receive} customers={inventory?.customers} inventoryLoading={isLoading} sources={detectorSources(correlation).matchSources} />
      ) : (
        <PlaybookYamlEditor key={version} {...props} seed={seed} onDraft={receive} />
      )}
    </div>
  )
}
