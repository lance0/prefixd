"use client"

import { useCallback, useRef, useState } from "react"
import { toast } from "sonner"
import type { KeyedMutator } from "swr"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { useConfigRevision, useUnsavedChangesWarning } from "@/hooks/use-config-revision"
import { detectorSources } from "@/lib/detector-sources"
import { serverErrors, updatePlaybooks, type ConfigPlaybook, type ConfigPlaybooksResponse } from "@/lib/api"
import { playbookChanges } from "@/lib/config-revision"
import { ConfigRevisionAlerts, DiscardDraftDialog } from "@/components/dashboard/config-revision"
import { PlaybookEditor, samePlaybooks, type PlaybookSaveResult } from "./playbook-editor"
import { PlaybookYamlEditor, playbooksToYaml } from "./playbook-yaml-editor"

type View = "form" | "yaml"

type WorkspaceProps = {
  server: ConfigPlaybooksResponse
  error?: Error
  mutate: KeyedMutator<ConfigPlaybooksResponse>
  loaded: string
  view: View
  onViewChange: (view: View) => void
}

export function PlaybookWorkspace({ server, error, mutate, loaded, view, onViewChange }: WorkspaceProps) {
  const [handoff, setHandoff] = useState<{ view: View; seed: ConfigPlaybook[] }>()
  const current = useRef<ConfigPlaybook[] | null>(null)
  const [draft, setDraft] = useState<ConfigPlaybook[] | null>(null)
  const [editorDirty, setEditorDirty] = useState(false)
  const [blocked, setBlocked] = useState(false)
  const [resetToken, setResetToken] = useState(0)
  const [saving, setSaving] = useState(false)
  const [discardOpen, setDiscardOpen] = useState(false)
  const [discarding, setDiscarding] = useState(false)
  const selected = useRef<HTMLButtonElement>(null)
  const { data: inventory, isLoading } = useConfigInventory()
  const { data: correlation } = useCorrelationConfig()

  const revision = useConfigRevision<ConfigPlaybooksResponse, ConfigPlaybook[]>({
    server,
    error,
    mutate,
    extract: (response) => response.playbooks,
    equals: samePlaybooks,
    draft,
    forceDirty: editorDirty,
    onFollow: (snapshot) => {
      setDraft(snapshot)
      setResetToken((token) => token + 1)
    },
  })

  useUnsavedChangesWarning(revision.dirty)

  const receive = useCallback((next: ConfigPlaybook[] | null) => {
    current.current = next
    setDraft(next)
    setBlocked(next === null)
  }, [])

  const receiveDirty = useCallback((dirty: boolean) => setEditorDirty(dirty), [])

  const base = revision.baseSnapshot ?? revision.latestSnapshot ?? server.playbooks
  const latest = revision.latestSnapshot

  const summary = revision.baseSnapshot && latest
    ? playbookChanges(revision.baseSnapshot, latest)
    : ""

  function switchView(target: View) {
    if (!current.current || target === view || saving || revision.saveBlocked) return
    setHandoff({ view: target, seed: current.current })
    onViewChange(target)
  }

  const handleSave = useCallback(async (playbooks: ConfigPlaybook[]): Promise<PlaybookSaveResult> => {
    if (!revision.baseRevision) {
      return { ok: false, errors: ["The playbook revision is not loaded. Retry."] }
    }

    setSaving(true)

    try {
      const response = await updatePlaybooks(playbooks, revision.baseRevision)
      await revision.commitSave(response)
      setDraft(response.playbooks)
      setResetToken((token) => token + 1)
      toast.success("Playbooks saved and reloaded")

      return { ok: true }
    } catch (cause) {
      if (cause instanceof Error && await revision.reportConflict(cause)) {
        return { ok: false, conflict: true }
      }

      const errors = cause instanceof Error ? serverErrors(cause) : ["Failed to save playbooks"]
      toast.error(errors.join("; "))

      return { ok: false, errors }
    } finally {
      setSaving(false)
    }
  }, [revision])

  const handleDiscard = useCallback(async () => {
    setDiscarding(true)

    try {
      const fresh = await revision.discardDraft()

      if (fresh) {
        setDraft(fresh.playbooks)
        setHandoff(undefined)
        setResetToken((token) => token + 1)
      }
    } finally {
      setDiscarding(false)
    }
  }, [revision])

  const revisionAlerts = (
    <ConfigRevisionAlerts
      conflictKind={revision.dirty ? revision.conflictKind : null}
      summary={summary}
      reviewOpen={revision.reviewOpen}
      reviewContent={latest ? (
        <pre className="whitespace-pre-wrap break-words font-mono">{playbooksToYaml(latest)}</pre>
      ) : undefined}
      syncError={revision.syncError}
      refreshing={revision.refreshing}
      disabled={saving || discarding}
      onReview={() => revision.setReviewOpen(true)}
      onCloseReview={() => revision.setReviewOpen(false)}
      onKeepDraft={() => revision.rebaseDraft()}
      onRefresh={() => { void revision.refresh() }}
      onDiscard={handleDiscard}
    />
  )

  const seed = handoff?.view === view ? handoff.seed : undefined

  const editorProps = {
    seed,
    onDraft: receive,
    onDirtyChange: receiveDirty,
    playbooks: base,
    onSave: handleSave,
    saving,
    saveBlocked: revision.saveBlocked,
    resetToken,
    revisionAlerts,
    onRequestDiscard: () => setDiscardOpen(true),
  }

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
              disabled={target !== view && (saving || blocked || revision.saveBlocked)}
              onClick={() => switchView(target)}
              className="min-h-8 rounded-sm px-2.5 text-sm text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 aria-pressed:bg-secondary aria-pressed:font-medium aria-pressed:text-foreground"
            >
              {target === "form" ? "Form" : "YAML"}
            </button>
          ))}
        </div>
      </div>
      {view === "form" ? (
        <PlaybookEditor {...editorProps} customers={inventory?.customers} inventoryLoading={isLoading} sources={detectorSources(correlation?.config).matchSources} />
      ) : (
        <PlaybookYamlEditor {...editorProps} />
      )}
      <DiscardDraftDialog
        open={discardOpen}
        onOpenChange={setDiscardOpen}
        onConfirm={() => {
          void handleDiscard().finally(() => setDiscardOpen(false))
        }}
        busy={discarding}
      />
    </div>
  )
}
