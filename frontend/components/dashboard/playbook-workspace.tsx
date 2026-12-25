import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react"
import type { SWRResponse } from "swr"
import { toast } from "@/components/ui/toast"
import { useConfigInventory, useCorrelationConfig } from "@/hooks/use-api"
import { detectorSources } from "@/lib/detector-sources"
import { useConfigDraft, useReloadBoundary } from "@/hooks/use-config-draft"
import { useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { ApiError, getConfigPlaybooks, serverErrors, updatePlaybooks, type ConfigPlaybook, type ConfigPlaybooksResponse, type ConfirmedTakeover } from "@/lib/api"
import { toYaml } from "@/lib/config-revision"
import { playbookReview } from "@/lib/config-change-review"
import { playbooksSwitchingToObserve, withExplicitModes } from "@/lib/playbook-mode"
import { ConfigAlerts } from "./config-alerts"
import { TestButton } from "./playbook-list"
import { PlaybookEditor, type EditorDraft } from "./playbook-editor"
import { useConfigSaveReview } from "./config-save-review"
import { usePlaybookTest } from "./playbook-test"
import { PlaybookYamlEditor } from "./playbook-yaml-editor"

type View = "form" | "yaml"

interface WorkspaceProps {
  /** The loaded playbooks. */
  data: ConfigPlaybooksResponse
  response: SWRResponse<ConfigPlaybooksResponse, Error>
  view: View
  onViewChange: (view: View) => void
  onDirtyChange?: (dirty: boolean) => void
  /** The page shows it. It stays while another page is open and a draft is not saved. */
  isShown: boolean
  /** The title of the page with these buttons. */
  header: (actions: ReactNode) => ReactNode
}

/** For those who can change playbooks: a draft of them, as a form or as YAML. */
export function PlaybookWorkspace({ data, response, view, onViewChange, onDirtyChange, isShown, header }: WorkspaceProps) {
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
  const [blocked, setBlocked] = useState(false)
  const [checking, setChecking] = useState(false)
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
  const test = usePlaybookTest({ draft: () => current.current, loaded: data, busy: doc.busy || checking || review.busy })
  const { invalidate: invalidateTest } = test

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
    invalidateTest()
    checkGeneration.current += 1
    setChecking(false)

    // An edit supersedes a save review and its confirmation.
    closeReview()
  }, [closeReview, invalidateTest])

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

  const shownEditor = `${version} ${view}`
  const previousEditor = useRef(shownEditor)

  useLayoutEffect(() => {
    // A save and a change of the view remount the editor. Don't steal focus from a user who moved on.
    if (previousEditor.current !== shownEditor && document.activeElement === document.body) selected.current?.focus()
    previousEditor.current = shownEditor
  }, [shownEditor])

  const shownTest = isShown ? test : { ...test, openFrom: null }

  const viewSwitch = (
    <div role="group" aria-label="Playbook editor view" className="flex rounded-lg bg-muted p-[3px]">
      {(["form", "yaml"] as const).map((target) => (
        <button
          key={target}
          ref={view === target ? selected : undefined}
          type="button"
          aria-pressed={view === target}
          disabled={target !== view && (doc.busy || blocked || checking || review.busy || review.open)}
          onClick={() => switchView(target)}
          className="h-7 rounded-md px-3 font-medium text-muted-foreground hover:text-foreground disabled:opacity-50 aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-xs max-md:h-9 dark:aria-pressed:bg-foreground/12"
        >
          {target === "form" ? "Form" : "YAML"}
        </button>
      ))}
    </div>
  )

  const props = {
    header: (add?: ReactNode) => header(<><TestButton test={shownTest} from="test:page">Test a report</TestButton>{add}</>),
    viewSwitch,
    test: shownTest,
    playbooks: shown.playbooks,
    saving: doc.busy || checking || review.busy,
    saveButtonRef: saveButton,
    saveBlocked: doc.saveBlocked,
    // Discarding would only bring back the version the controller just refused.
    discardBlocked: doc.conflict === "version_changed",
    onDirtyChange: track,
    onSave: async (playbooks: ConfigPlaybook[]) => {
      invalidateTest()
      const loaded = withExplicitModes(doc.base?.playbooks ?? shown.playbooks)
      const switching = playbooksSwitchingToObserve(loaded, playbooks)
      const reviewData = playbookReview(loaded, playbooks)

      if (!reviewData.changed) return review.noChange()
      const reviewedRevision = doc.base?.revision ?? data.revision

      const save = async (draft: ConfigPlaybook[], confirmations: ConfirmedTakeover[]) => {
        try {
          let warnings: string[] = []
          const saved = await doc.save(async (revision) => {
            const response = await updatePlaybooks(draft, revision, confirmations.length > 0 ? { confirmTakeover: confirmations } : undefined)
            warnings = response.warnings ?? []
            return response
          })

          if (!saved) return { saved: false }
          setRound((previous) => previous + 1)
          if (warnings.length > 0) {
            toast.warning("Playbooks saved with warnings", { description: warnings.join("; ") })
          } else {
            toast.success("Playbooks saved and reloaded")
          }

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
          warning: checked.warnings?.join("; "),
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
      <>
        <ConfigAlerts
          draft={doc}
          toText={(saved) => toYaml({ playbooks: saved.playbooks })}
          mine={() => ({ text: draft() })}
          note="You can paste your draft into the YAML view."
          onLoad={() => { end(); setRound((previous) => previous + 1) }}
        />
        {review.notice ? <p role="status" className="text-muted-foreground">{review.notice}</p> : null}
      </>
    ),
  }

  const seed = handoff?.version === version ? handoff.seed : undefined

  return (
    <>
      {review.dialog}
      {doc.protectionDialog}
      {view === "form" ? (
        <PlaybookEditor key={version} {...props} loaded={data} seed={seed} onDraft={receive} customers={inventory?.customers} inventoryLoading={isLoading} sources={detectorSources(correlation?.config).matchSources} />
      ) : (
        <PlaybookYamlEditor key={version} {...props} seed={seed} onDraft={receive} />
      )}
    </>
  )
}
