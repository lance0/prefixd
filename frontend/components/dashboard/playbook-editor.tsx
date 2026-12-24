"use client"

import { useCallback, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type Ref } from "react"
import { AlertCircle, ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { serverErrors, type ConfigCustomer, type ConfigPlaybook, type ConfigPlaybooksResponse } from "@/lib/api"
import { toYaml } from "@/lib/config-revision"
import { PLAYBOOK_ACTIONS, samePlaybook, VECTORS, withExplicitModes } from "@/lib/playbook-mode"
import { elementOf } from "./details"
import { PlaybookForm, type DraftPlaybook, type DraftStep } from "./playbook-form"
import { PlaybooksView, playbookIds, TestButton } from "./playbook-list"
import { inventoryMismatch, validFloor } from "./playbook-match"
import type { PlaybookTest } from "./playbook-test"

export interface EditorDraft {
  /** Exactly what Save would send, or null while the draft is invalid. */
  save: ConfigPlaybook[] | null
  /** Why `save` is null. */
  errors: string[]
  /** What the other view can open without losing anything, or null. */
  transfer: ConfigPlaybook[] | null
}

export interface EditorProps {
  seed?: ConfigPlaybook[]
  onDraft?: (draft: EditorDraft) => void
  playbooks: ConfigPlaybook[]
  onDirtyChange?: (dirty: boolean) => void
  /** Resolves to false when a conflict refused the save, which `alerts` explains. */
  onSave: (playbooks: ConfigPlaybook[]) => Promise<boolean | void>
  saveBlocked?: boolean
  discardBlocked?: boolean
  /** Conflict notices for the draft, given as YAML. */
  alerts?: (draft: () => string) => ReactNode
  saving: boolean
  saveButtonRef?: Ref<HTMLButtonElement>
  /** The title of the page, with the button that adds a playbook. */
  header?: (add?: ReactNode) => ReactNode
  /** Changes between the form and YAML. */
  viewSwitch?: ReactNode
  test?: PlaybookTest
}

function createId(): string {
  // randomUUID is exposed only in secure contexts; plain-HTTP dashboards fall back.
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID()
  }

  return `pb-${Math.random().toString(36).slice(2, 10)}`
}

function emptyStep(): DraftStep {
  return { _id: createId(), action: "police", rate_bps: 5_000_000, ttl_seconds: 120 }
}

function emptyPlaybook(): DraftPlaybook {
  return {
    _id: createId(),
    _floors: {},
    name: "",
    mode: "observe",
    match: { vector: "udp_flood" },
    steps: [emptyStep()],
  }
}

// Keep every field the API sent (for example `correlation`), so an untouched draft
// equals the loaded playbooks and saving never drops settings this form does not edit.
function toDraft(playbooks: ConfigPlaybook[]): DraftPlaybook[] {
  return playbooks.map((playbook) => ({
    ...playbook,
    mode: playbook.mode ?? "enforce",
    _id: createId(),
    _floors: {},
    steps: playbook.steps.map((step) => ({ ...step, _id: createId() })),
  }))
}

// null and an absent key mean the same thing to the API; compare them as equal.
function samePlaybooks(a: ConfigPlaybook[], b: ConfigPlaybook[]): boolean {
  if (a.length !== b.length) return false

  for (let index = 0; index < a.length; index++) {
    if (!samePlaybook(a[index], b[index])) return false
  }

  return true
}

function toApiPlaybooks(playbooks: DraftPlaybook[]): ConfigPlaybook[] {
  return playbooks.map(({ _id: _playbookId, _floors, steps, ...rest }) => ({
    ...rest,
    mode: rest.mode === undefined ? "enforce" : rest.mode,
    steps: steps.map(({ _id: _stepId, ...step }) => step),
  }))
}

export function validatePlaybooks(playbooks: ConfigPlaybook[]): string[] {
  const errors: string[] = []
  const names = new Set<string>()

  if (playbooks.length === 0) {
    errors.push("At least one playbook is required")

    return errors
  }

  for (let i = 0; i < playbooks.length; i++) {
    const pb = playbooks[i]
    // A YAML draft may carry any scalar here; the controller refuses a non-string name.
    const name = pb.name == null ? "" : String(pb.name)
    const ctx = `Playbook "${name || `#${i + 1}`}"`

    if (!name.trim()) {
      errors.push(`${ctx}: name is required`)
    } else if (new TextEncoder().encode(name).length > 128) {
      errors.push(`${ctx}: name exceeds 128 bytes`)
    } else if (names.has(name)) {
      errors.push(`${ctx}: duplicate name`)
    }

    names.add(name)

    if (pb.mode !== undefined && pb.mode !== "enforce" && pb.mode !== "observe") {
      errors.push(`${ctx}: mode must be enforce or observe`)
    }

    if (!VECTORS.some((vector) => vector === pb.match.vector)) {
      errors.push(`${ctx}: vector must be one of ${VECTORS.join(", ")}`)
    }

    if (pb.steps.length === 0) {
      errors.push(`${ctx}: at least one step is required`)
      continue
    }

    const first = pb.steps[0]

    if (first.require_confidence_at_least != null || first.require_persistence_seconds != null) {
      errors.push(`${ctx}: first step must not have escalation requirements`)
    }

    for (let j = 0; j < pb.steps.length; j++) {
      const step = pb.steps[j]
      const sctx = `${ctx} step ${j + 1}`
      const hasRules = Array.isArray(step.rules) && step.rules.length > 0

      // Rule details (ports, fragment, length, opt-ins) are left to the controller.
      if (hasRules) {
        if (step.action != null) errors.push(`${sctx}: a step has an action or rules, not both`)

        if (pb.match.vector !== "udp_amplification") errors.push(`${sctx}: rules are valid only in udp_amplification playbooks`)
      } else if (step.action == null) {
        errors.push(`${sctx}: a step needs an action or rules`)
      } else if (!PLAYBOOK_ACTIONS.some((action) => action === step.action)) {
        errors.push(`${sctx}: action must be one of ${PLAYBOOK_ACTIONS.join(", ")}`)
      } else if (step.action === "blackhole") {
        if (pb.match.vector === "udp_amplification") errors.push(`${sctx}: a blackhole step is not valid in udp_amplification playbooks`)

        if (step.rate_bps != null) errors.push(`${sctx}: a blackhole step takes no rate`)
      }

      if (!Number.isFinite(step.ttl_seconds) || step.ttl_seconds < 1 || step.ttl_seconds > 86400) {
        errors.push(`${sctx}: TTL must be 1-86400 seconds`)
      }

      if (
        step.action === "police" &&
        (!Number.isFinite(step.rate_bps ?? Number.NaN) || !step.rate_bps || step.rate_bps <= 0)
      ) {
        errors.push(`${sctx}: police action requires rate > 0`)
      }

      if (
        step.require_confidence_at_least != null &&
        (!Number.isFinite(step.require_confidence_at_least) ||
          step.require_confidence_at_least < 0 ||
          step.require_confidence_at_least > 1)
      ) {
        errors.push(`${sctx}: confidence must be 0.0-1.0`)
      }

      if (
        step.require_persistence_seconds != null &&
        (!Number.isFinite(step.require_persistence_seconds) || step.require_persistence_seconds < 0)
      ) {
        errors.push(`${sctx}: persistence must be >= 0 seconds`)
      }
    }
  }

  return errors
}

interface Refusal {
  draft: DraftPlaybook[]
  errors: string[]
}

// The controller reports positions in the list that was sent. Never infer coverage from the draft.
const POSITION = /^playbooks?\[(\d+)\]/

/** Which playbook an error of the last save is about; undefined when it names none. */
const refusedId = ({ draft }: Refusal, error: string) => {
  const place = POSITION.exec(error)?.[1]

  return place === undefined ? undefined : draft[Number(place)]?._id
}

// It is about the others in the draft too, so any change can make it wrong.
const isAboutOrder = (error: string) => error.includes("can never be selected:")

const NO_FILTERS: readonly never[] = []

const plain = (add?: ReactNode) => add

export function PlaybookEditor({ playbooks: initialPlaybooks, loaded, seed, onDraft, onDirtyChange, onSave, saving, saveBlocked = false, discardBlocked = false, alerts, saveButtonRef, header = plain, viewSwitch, test, customers, inventoryLoading, sources = [] }: EditorProps & {
  /** What the controller uses now. An editor with changes can have started from an older version. */
  loaded: ConfigPlaybooksResponse
  customers?: ConfigCustomer[]
  inventoryLoading?: boolean
  sources?: string[]
}) {
  const initial = useMemo(() => withExplicitModes(initialPlaybooks), [initialPlaybooks])
  const [draft, setDraft] = useState<DraftPlaybook[]>(() => toDraft(seed ?? initial))
  const [editingId, setEditingId] = useState<string | null>(null)
  const [refusal, setRefusal] = useState<Refusal>()
  const { select } = useUrlFilters(NO_FILTERS)
  const saveErrors = refusal?.errors.filter((error) => refusal.draft === draft || !isAboutOrder(error)) ?? []
  const invalidFloor = draft.some((item) => Object.values(item._floors).some((raw) => !validFloor(raw)))
  const isLocked = invalidFloor || saving
  const editing = draft.findIndex(({ _id }) => _id === editingId)

  const apiDraft = useMemo(() => toApiPlaybooks(draft), [draft])
  const hasChanges = invalidFloor || !samePlaybooks(apiDraft, initial)
  const errors = useMemo(() => [...(invalidFloor ? ["A minimum rate must be digits only"] : []), ...validatePlaybooks(apiDraft)], [apiDraft, invalidFloor])

  useLayoutEffect(() => {
    onDraft?.({ save: errors.length ? null : apiDraft, errors, transfer: invalidFloor ? null : apiDraft })
  }, [apiDraft, errors, invalidFloor, onDraft])
  useLayoutEffect(() => onDirtyChange?.(hasChanges), [hasChanges, onDirtyChange])

  const returnTo = useRef<string | null>(null)

  // The form went away with the button that had the focus, so its row gets it.
  useLayoutEffect(() => {
    if (returnTo.current !== null) elementOf(returnTo.current)?.focus()
    returnTo.current = null
  }, [editingId])

  function edit(id: string) {
    select(null)
    setEditingId(id)
  }

  function add() {
    const added = emptyPlaybook()
    setDraft((previous) => [...previous, added])
    edit(added._id)
  }

  function remove(index: number) {
    select(null)
    setDraft((previous) => previous.filter((_, place) => place !== index))
  }

  function move(index: number, target: number) {
    if (saving || target < 0 || target >= draft.length) return
    const next = draft.slice()
    next[index] = draft[target]
    next[target] = draft[index]
    setDraft(next)
  }

  function discard() {
    setDraft(toDraft(initial))
    setRefusal(undefined)
    setEditingId(null)
  }

  const save = useCallback(async () => {
    setRefusal(undefined)

    try {
      if ((await onSave(apiDraft)) !== false) setEditingId(null)
    } catch (error) {
      setRefusal({ draft, errors: error instanceof Error ? serverErrors(error) : ["Failed to save playbooks"] })
    }
  }, [apiDraft, draft, onSave])

  const errorsOf = (id: string) => saveErrors.filter((error) => refusal && refusedId(refusal, error) === id)
  const ids = playbookIds(draft)

  const actions = (index: number) => {
    const { name, _id: id } = draft[index]
    const label = name || index + 1

    return (
      <>
        <Button variant="outline" size="sm" disabled={isLocked} onClick={() => edit(id)} aria-label={`Edit playbook ${label}`}><Pencil aria-hidden="true" />Edit</Button>
        {test ? <TestButton test={test} from="test:page" size="sm">Test</TestButton> : null}
        <span className="ml-auto flex gap-1 text-muted-foreground [&_[aria-disabled=true]]:opacity-40">
          <Button variant="ghost" size="icon-sm" aria-disabled={saving || index === 0} onClick={() => move(index, index - 1)} aria-label={`Move ${label} up`} title="Move up"><ArrowUp aria-hidden="true" /></Button>
          <Button variant="ghost" size="icon-sm" aria-disabled={saving || index === draft.length - 1} onClick={() => move(index, index + 1)} aria-label={`Move ${label} down`} title="Move down"><ArrowDown aria-hidden="true" /></Button>
          <Button variant="ghost" size="icon-sm" disabled={isLocked} onClick={() => remove(index)} aria-label={`Remove playbook ${label}`} title="Remove"><Trash2 aria-hidden="true" /></Button>
        </span>
      </>
    )
  }

  const below = (index: number) => {
    const playbook = draft[index]
    const refused = <SaveErrors errors={errorsOf(playbook._id)} />

    if (index !== editing) {
      return (
        <div className="space-y-2 px-4 pb-3 pl-13 empty:hidden">
          {customers && inventoryMismatch(playbook.match, customers) ? <p className="text-pretty text-warning">The inventory has no such customer or service, so this playbook matches nothing.</p> : null}
          {refused}
        </div>
      )
    }

    return (
      <PlaybookForm
        key={playbook._id}
        playbook={playbook}
        itemId={ids[index]}
        saving={saving}
        canClose={!invalidFloor}
        test={test}
        customers={customers}
        inventoryLoading={inventoryLoading}
        sources={sources}
        newStep={emptyStep}
        onChange={(changed) => { if (!saving) setDraft((previous) => previous.map((item) => (item._id === changed._id ? changed : item))) }}
        onDone={() => { returnTo.current = ids[index]; setEditingId(null); select(ids[index]) }}
        errors={refused}
      />
    )
  }

  return (
    <PlaybooksView
      header={header(<Button variant="outline" onClick={add} disabled={isLocked}><Plus aria-hidden="true" />Add playbook</Button>)}
      playbooks={apiDraft}
      keys={draft.map(({ _id }) => _id)}
      loaded={loaded}
      test={test ?? null}
      aside={viewSwitch}
      notices={alerts?.(() => toYaml({ playbooks: apiDraft }))}
      actions={actions}
      editing={editing < 0 ? undefined : editing}
      below={below}
    >
      {hasChanges ? (
        <SaveBar
          errors={errors}
          refused={saveErrors.filter((error) => refusal && !draft.some(({ _id }) => _id === refusedId(refusal, error)))}
          saving={saving}
          canSave={errors.length === 0 && !saveBlocked}
          canDiscard={!discardBlocked}
          onSave={() => { void save() }}
          onDiscard={discard}
          buttonRef={saveButtonRef}
        />
      ) : null}
    </PlaybooksView>
  )
}

interface SaveBarProps {
  /** What has to be put right first. */
  errors: string[]
  /** What the controller had against the last save. */
  refused: string[]
  saving: boolean
  canSave: boolean
  canDiscard: boolean
  onSave: () => void
  onDiscard: () => void
  isYaml?: boolean
  buttonRef?: Ref<HTMLButtonElement>
}

/** At the bottom of the window as long as something is not saved. */
export function SaveBar({ errors, refused, saving, canSave, canDiscard, onSave, onDiscard, isYaml = false, buttonRef }: SaveBarProps) {
  return (
    <section aria-label="Unsaved changes" className="sticky bottom-3 z-10 space-y-3 rounded-xl bg-popover p-3 pl-4 shadow-lg ring-1 ring-foreground/15">
      <SaveErrors errors={refused} />
      {errors.length > 0 ? (
        <div role="alert" className="max-h-40 space-y-1 overflow-y-auto text-destructive">
          {errors.map((error, index) => <p key={`${error}-${index}`} className="wrap-anywhere">{error}</p>)}
        </div>
      ) : null}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p role="status" className="font-medium">Unsaved changes</p>
        <div className="flex items-center gap-2">
          <Button variant="ghost" size="sm" onClick={onDiscard} disabled={saving || !canDiscard}>Discard</Button>
          {/* It keeps the focus while it saves, and the room for both labels. */}
          <Button ref={buttonRef} size="sm" onClick={saving ? undefined : onSave} disabled={!canSave} aria-disabled={saving || undefined} className="aria-disabled:opacity-50">
            <span className="grid" aria-live="polite">
              <span aria-hidden={saving} className={`col-start-1 row-start-1 ${saving ? "invisible" : ""}`}>{isYaml ? "Apply" : "Save all"}</span>
              <span aria-hidden={!saving} className={`col-start-1 row-start-1 ${saving ? "" : "invisible"}`}>{isYaml ? "Applying…" : "Saving…"}</span>
            </span>
          </Button>
        </div>
      </div>
    </section>
  )
}

/** The controller's refusal of the last save, shown as sent. */
function SaveErrors({ errors }: { errors: string[] }) {
  if (errors.length === 0) return null

  return (
    <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-destructive">
      <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 space-y-1">
        <p className="font-medium">The controller refused the save:</p>
        {errors.map((error, index) => <p key={`${error}-${index}`} className="font-mono text-[0.8125rem] wrap-anywhere">{error}</p>)}
      </div>
    </div>
  )
}
