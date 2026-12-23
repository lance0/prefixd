import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react"
import type { SWRResponse } from "swr"
import { toast } from "@/components/ui/toast"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { detectorSources } from "@/lib/detector-sources"
import { useConfigDraft, useReloadBoundary } from "@/hooks/use-config-draft"
import { useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { ApiError, getConfigPlaybooks, serverErrors, updatePlaybooks, type ConfigPlaybook, type ConfigPlaybooksResponse, type ConfirmedTakeover } from "@/lib/api"
import { toYaml } from "@/lib/config-revision"
import { playbookReview } from "@/lib/config-change-review"
import { playbooksSwitchingToObserve, withExplicitModes } from "@/lib/playbook-mode"
import { ConfigAlerts } from "./config-alerts"
import { ObservingPlaybooksSummary } from "./playbook-observe-summary"
import { PlaybookEditor, type EditorDraft } from "./playbook-editor"
import { useConfigSaveReview } from "./config-save-review"
import { PlaybookTest, type PlaybookTestHandle } from "./playbook-test"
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
  const [checking, setChecking] = useState(false)
  const [saveError, setSaveError] = useState<string[] | null>(null)
  const selected = useRef<HTMLButtonElement>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const checkGeneration = useRef(0)
  const loadedVersion = `${data.revision}\u0000${data.loaded_at}`
  const loadedVersionRef = useRef(loadedVersion)
  loadedVersionRef.current = loadedVersion
  const revision = doc.base?.revision ?? data.revision
  const revisionRef = useRef(revision)
  revisionRef.current = revision
  const draftRevision = useRef<string | undefined>(undefined)
  draftRevision.current = doc.base?.revision

  const review = useConfigSaveReview<ConfigPlaybook[]>({
    staleKey: `${data.revision}\u0000${data.loaded_at}\u0000${doc.base?.revision ?? ""}`,
    draftKey: "",
    currentRevision: () => draftRevision.current,
  })

  const { close: closeReview } = review

  const invalidateCheck = useCallback(() => {
    checkGeneration.current += 1
    setChecking(false)
    closeReview()
  }, [closeReview])

  useReloadBoundary(invalidateCheck)
  const { data: inventory, isLoading } = useConfigInventory()
  const { data: correlation } = useCorrelationConfig()

  // Don't copy the entire draft into parent state on every keystroke.
  const receive = useCallback((draft: EditorDraft) => {
    current.current = draft
    setBlocked(draft.transfer === null)
    test.current?.invalidate()
    checkGeneration.current += 1
    setChecking(false)

    // An edit supersedes a save review and its confirmation.
    closeReview()
  }, [closeReview])

  useEffect(() => {
    // A reload or another writer supersedes a running check and its confirmation.
    invalidateCheck()
  }, [data.loaded_at, data.revision, doc.base?.revision, invalidateCheck])

  function switchView(target: View) {
    const seed = current.current?.transfer

    if (!seed || target === view || doc.busy || checking || review.busy || review.open) return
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
    saving: doc.busy || checking || review.busy,
    saveButtonRef: saveButton,
    saveBlocked: doc.saveBlocked,
    // Discarding would only bring back the version the controller just refused.
    discardBlocked: doc.conflict === "version_changed",
    onDirtyChange: track,
    onSave: async (playbooks: ConfigPlaybook[]) => {
      test.current?.invalidate()
      setSaveError(null)
      const loaded = withExplicitModes(doc.base?.playbooks ?? shown.playbooks)
      const switching = playbooksSwitchingToObserve(loaded, playbooks)
      const reviewData = playbookReview(loaded, playbooks)

      if (!reviewData.changed) return review.noChange()
      const reviewedRevision = doc.base?.revision ?? data.revision

      const save = async (draft: ConfigPlaybook[], confirmations: ConfirmedTakeover[]) => {
        try {
          const saved = await doc.save((revision) => updatePlaybooks(draft, revision, confirmations.length > 0 ? { confirmTakeover: confirmations } : undefined))

          if (!saved) return { saved: false }
          setRound((previous) => previous + 1)
          toast.success("Playbooks saved and reloaded")

          return { saved: true }
        } catch (error) {
          if (error instanceof ApiError && error.code === "takeover_unconfirmed" && error.observeSwitches) {
            return {
              switchReports: error.observeSwitches,
              switchNotice: "What may take over changed before the save. Review the new list and confirm again.",
              switchError: serverErrors(error).join("; "),
            }
          }

          throw error
        }
      }

      if (switching.length > 0) {
        // A second switch or another playbook change is the controller's 400
        // refusal; let that message reach the editor as sent.
        const token = ++checkGeneration.current
        const startedVersion = loadedVersionRef.current

        const current = () => token === checkGeneration.current &&
          loadedVersionRef.current === startedVersion &&
          revisionRef.current === revision

        setChecking(true)
        let checked: ConfigPlaybooksResponse

        try {
          checked = await updatePlaybooks(playbooks, revision, { checkOnly: true })
        } catch (error) {
          if (!current()) return false

          if (await doc.refuse(error)) return false

          if (!current()) return false

          throw error
        } finally {
          if (token === checkGeneration.current) setChecking(false)
        }

        if (!current()) return false

        const reports = checked.observe_switches ?? []

        if (reports.length === 0) throw new Error("The controller did not report which playbooks may take over; nothing was saved.")

        const title = reports.length === 1
          ? `Switch "${reports[0]?.playbook ?? "playbook"}" to observe?`
          : `Switch ${reports.length} playbooks to observe?`

        return review.request({
          ...reviewData,
          revision: reviewedRevision,
          payload: playbooks,
          switchReports: reports,
          title,
          confirmLabel: "Save switch to observe",
          returnFocus: saveButton,
          fallbackFocus: selected,
          save,
        })
      }

      return review.request({
        ...reviewData,
        revision: reviewedRevision,
        payload: playbooks,
        returnFocus: saveButton,
        fallbackFocus: selected,
        save,
      })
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
          <p>First enforced match wins. Put specific playbooks first.</p>
          <span className="tabular-nums">Loaded {formatTime(shown.loaded_at)}</span>
          <ObservingPlaybooksSummary playbooks={shown.playbooks} />
        </div>
        <div role="group" aria-label="Playbook editor view" className="flex items-center gap-1 rounded-md border p-0.5">
          {(["form", "yaml"] as const).map((target) => (
            <button
              key={target}
              ref={view === target ? selected : undefined}
              type="button"
              aria-pressed={view === target}
              disabled={target !== view && (doc.busy || blocked || checking || review.busy || review.open)}
              onClick={() => switchView(target)}
              className="min-h-8 rounded-sm px-2.5 text-sm text-muted-foreground hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50 aria-pressed:bg-secondary aria-pressed:font-medium aria-pressed:text-foreground"
            >
              {target === "form" ? "Form" : "YAML"}
            </button>
          ))}
        </div>
      </div>
      {saveError && saveError.length > 0 ? (
        <div role="alert" className="space-y-1 rounded-md border border-destructive/40 bg-destructive/5 p-3 text-xs text-destructive">
          <p className="font-medium">The playbook save did not complete:</p>
          {saveError.map((message, index) => (
            <p key={`${message}-${index}`} className={index ? "font-mono" : "font-medium"}>{message}</p>
          ))}
        </div>
      ) : null}
      {review.notice ? <p role="status" className="text-xs text-muted-foreground">{review.notice}</p> : null}
      {review.dialog}
      {doc.protectionDialog}
      <PlaybookTest ref={test} draft={() => current.current} loaded={data} busy={doc.busy || checking || review.busy} />
      {view === "form" ? (
        <PlaybookEditor key={version} {...props} seed={seed} onDraft={receive} customers={inventory?.customers} inventoryLoading={isLoading} sources={detectorSources(correlation?.config).matchSources} />
      ) : (
        <PlaybookYamlEditor key={version} {...props} seed={seed} onDraft={receive} />
      )}
    </div>
  )
}
