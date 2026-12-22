import { useState } from "react"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { detectorSources } from "@/lib/detector-sources"
import type { ConfigPlaybook } from "@/lib/api"
import { PlaybookEditor, type EditorProps } from "./playbook-editor"
import { PlaybookYamlEditor } from "./playbook-yaml-editor"

// Hand off only on a switch. The loaded file stays the baseline for Discard in either view.
export function PlaybookWorkspace({ loaded, ...props }: Pick<EditorProps, "playbooks" | "saving" | "onSave"> & { loaded: string }) {
  const [{ view, seed }, switchView] = useState<{ view: "form" | "yaml"; seed?: ConfigPlaybook[] }>({ view: "form" })
  const { data: inventory } = useConfigInventory()
  const { data: correlation } = useCorrelationConfig()

  function header(current: ConfigPlaybook[] | null) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-muted-foreground">
          <p>First match wins. Put specific playbooks first.</p>
          <span className="tabular-nums">Loaded {loaded}</span>
        </div>
        <div role="group" aria-label="Playbook editor view" className="flex items-center gap-1 rounded-md border p-0.5">
          {(["form", "yaml"] as const).map((target) => (
            <button
              key={target}
              type="button"
              aria-pressed={view === target}
              disabled={props.saving || (!current && target !== view)}
              onClick={() => current && target !== view && switchView({ view: target, seed: current })}
              className="min-h-8 rounded-sm px-2.5 text-sm text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 aria-pressed:bg-secondary aria-pressed:font-medium aria-pressed:text-foreground"
            >
              {target === "form" ? "Form" : "YAML"}
            </button>
          ))}
        </div>
      </div>
    )
  }

  return view === "form" ? (
    <PlaybookEditor {...props} seed={seed} header={header} customers={inventory?.customers} sources={detectorSources(correlation).sourceSuggestions} />
  ) : (
    <PlaybookYamlEditor {...props} seed={seed} header={header} />
  )
}
