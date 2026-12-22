"use client"

import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react"
import { toast } from "sonner"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { StatusPill } from "@/components/dashboard/status-pill"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from "@/components/ui/dialog"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useCorrelationConfig, useConfigPlaybooks } from "@/hooks/use-api"
import { useConfigDraft, useReloadBoundary } from "@/hooks/use-config-draft"
import { confirmDiscard, useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { usePermissions } from "@/hooks/use-permissions"
import { apiErrorMessage, getCorrelationConfigResponse, requestOutcomeUnknown, serverErrors, updateCorrelationConfig } from "@/lib/api"
import { configSignature, correlationReview } from "@/lib/config-change-review"
import { playbookMode } from "@/lib/playbook-mode"
import type {
  ConfigPlaybook,
  CorrelationConfig,
  MatchDimension,
  SourceConfig,
  SourceMode,
} from "@/lib/api"
import { Plus, Pencil, Trash2, Save, Loader2, Link as LinkIcon } from "lucide-react"
import Link from "next/link"

import { SavedUnread } from "@/components/dashboard/config-alerts"
import { REVIEW_REVISION_CHANGED_MESSAGE, useConfigSaveReview } from "@/components/dashboard/config-save-review"
import { CorrelationAlerts } from "./correlation-alerts"
import { WebhookAdaptersEditor } from "./webhook-adapters"

export function ConfigTab({ onDirtyChange }: { onDirtyChange?: (dirty: boolean) => void }) {
  // The three editors save one document, so a save in one would refuse the draft in another.
  const [settingsDirty, setSettingsDirty] = useState(false)
  useLayoutEffect(() => onDirtyChange?.(settingsDirty), [settingsDirty, onDirtyChange])

  return (
    <div className="space-y-6">
      <CorrelationSettingsEditor onDirtyChange={setSettingsDirty} />
      <SignalSourceCards locked={settingsDirty} />
      <WebhookAdaptersEditor locked={settingsDirty} />
      <PlaybookOverrides />
    </div>
  )
}

// ── Correlation Settings Editor ────────────────────────────

function CorrelationSettingsEditor({ onDirtyChange }: { onDirtyChange: (dirty: boolean) => void }) {
  const response = useCorrelationConfig()
  const { data, error, isLoading, mutate } = response
  const doc = useConfigDraft("correlation", response, getCorrelationConfigResponse)
  const { isAdmin } = usePermissions()
  const [formState, setFormState] = useState<CorrelationConfig | null>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const baseRevision = useRef<string | undefined>(undefined)
  baseRevision.current = doc.base?.revision

  const review = useConfigSaveReview<CorrelationConfig>({
    staleKey: `${data?.revision ?? ""}\u0000${data?.loaded_at ?? ""}\u0000${doc.base?.revision ?? ""}`,
    draftKey: configSignature(formState ?? data?.config ?? null),
    currentRevision: () => baseRevision.current,
  })

  useReloadBoundary(review.close)
  const isDirty = formState !== null
  useUnsavedChanges(isDirty)
  useLayoutEffect(() => onDirtyChange(isDirty), [isDirty, onDirtyChange])

  // Initialize form state from fetched config
  const form = formState ?? data?.config
  const validationErrors = formState ? validateConfig(formState) : []

  const handleFieldChange = <K extends keyof CorrelationConfig>(field: K, value: CorrelationConfig[K]) => {
    if (!form || doc.busy) return
    const updated = { ...form, [field]: value }

    if (!doc.base) doc.start()

    if (doc.base && JSON.stringify(updated) === JSON.stringify(doc.base.config)) discard()
    else setFormState(updated)
  }

  const discard = () => {
    setFormState(null)
    doc.end()
  }

  const handleSave = async () => {
    if (!formState || validationErrors.length > 0 || !doc.base) return
    const reviewData = correlationReview(doc.base.config, formState)

    if (!reviewData.changed) {
      review.noChange()

      return
    }

    try {
      await review.request({
        ...reviewData,
        revision: doc.base.revision,
        payload: formState,
        returnFocus: saveButton,
        save: async (config) => {
          const saved = await doc.save((revision) => updateCorrelationConfig(config, revision))

          if (!saved) return { saved: false }
          setFormState(null)
          toast.success("Correlation config saved")

          return { saved: true }
        },
      })
    } catch (e) {
      toast.error(e instanceof Error ? serverErrors(e).join("; ") : "Failed to update correlation configuration")
    }
  }

  if (isLoading && !error) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Correlation settings</CardTitle>
        </CardHeader>
        <LoadingRows label="Loading correlation settings" />
      </Card>
    )
  }

  if (error && !data) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Correlation settings</CardTitle>
        </CardHeader>
        <ErrorState
          title="Unable to load correlation settings"
          detail={apiErrorMessage(error, "The running configuration is unchanged; retry, or check that the controller is reachable.")}
          onRetry={() => { void mutate() }}
        />
      </Card>
    )
  }

  if (!form) return null

  const readOnly = !isAdmin

  const errorProps = (field: keyof CorrelationConfig) => {
    const invalid = validationErrors.some(([f]) => f === field)

    return { "aria-invalid": invalid, "aria-describedby": invalid ? `corr-error-${field}` : undefined }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Correlation settings</CardTitle>
          <StatusPill tone={form.enabled ? "success" : "neutral"}>
            {form.enabled ? "Enabled" : "Disabled"}
          </StatusPill>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="corr-window">Window (seconds)</Label>
            <Input
              id="corr-window"
              type="number"
              value={form.window_seconds}
              onChange={(e) => handleFieldChange("window_seconds", parseInt(e.target.value) || 0)}
              {...errorProps("window_seconds")}
              disabled={readOnly || doc.busy}
              className="h-8 text-xs"
              min={1}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="corr-min-sources">Min sources</Label>
            <Input
              id="corr-min-sources"
              type="number"
              value={form.min_sources}
              onChange={(e) => handleFieldChange("min_sources", parseInt(e.target.value) || 0)}
              {...errorProps("min_sources")}
              disabled={readOnly || doc.busy}
              className="h-8 text-xs"
              min={1}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="corr-threshold">Confidence threshold</Label>
            <Input
              id="corr-threshold"
              type="number"
              value={form.confidence_threshold}
              onChange={(e) => handleFieldChange("confidence_threshold", parseFloat(e.target.value) || 0)}
              {...errorProps("confidence_threshold")}
              disabled={readOnly || doc.busy}
              className="h-8 text-xs"
              min={0}
              max={1}
              step={0.1}
            />
          </div>
        </div>

        {validationErrors.length > 0 && (
          <div role="alert" className="bg-destructive/10 border border-destructive/20 rounded-md p-3">
            {validationErrors.map(([field, err]) => (
              <p key={field} id={`corr-error-${field}`} className="text-xs text-destructive">{err}</p>
            ))}
          </div>
        )}

        {isAdmin && (
          <CorrelationAlerts draft={doc} mine={form} onLoad={discard} />
        )}
        {review.notice ? <p role="status" className="text-xs text-muted-foreground">{review.notice}</p> : null}
        {review.dialog}

        {isAdmin && isDirty && (
          <div className="flex justify-end gap-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={discard}
              disabled={doc.busy || doc.conflict === "version_changed"}
              className="text-xs"
            >
              Cancel
            </Button>
            <Button
              ref={saveButton}
              size="sm"
              onClick={handleSave}
              disabled={doc.busy || doc.saveBlocked || validationErrors.length > 0}
              className="text-xs"
            >
              {doc.busy ? (
                <Loader2 className="h-3 w-3 mr-1.5 animate-spin" />
              ) : (
                <Save className="h-3 w-3 mr-1.5" />
              )}
              Save
            </Button>
          </div>
        )}

        {readOnly && (
          <p className="text-xs text-muted-foreground">
            Admin access required to edit settings
          </p>
        )}
      </CardContent>
    </Card>
  )
}

// ── Signal Source CRUD Cards ────────────────────────────

function SignalSourceCards({ locked }: { locked: boolean }) {
  const response = useCorrelationConfig()
  const doc = useConfigDraft("correlation", response, getCorrelationConfigResponse)
  const docRef = useRef(doc)
  docRef.current = doc
  const dataRef = useRef(response.data)
  dataRef.current = response.data
  const currentRevision = useRef<string | undefined>(undefined)
  currentRevision.current = doc.base?.revision ?? response.data?.revision
  const { isAdmin } = usePermissions()
  const [open, setOpen] = useState<{ kind: "add" | "edit"; name: string } | null>(null)
  const opener = useRef<Element | null>(null)

  const review = useConfigSaveReview<CorrelationConfig>({
    staleKey: `${response.data?.revision ?? ""}\u0000${response.data?.loaded_at ?? ""}`,
    draftKey: "",
    currentRevision: () => currentRevision.current,
  })

  useReloadBoundary(review.close)

  const show = (kind: "add" | "edit", name = "") => {
    opener.current = document.activeElement
    doc.start()
    setOpen({ kind, name })
  }

  const close = () => {
    review.close()
    doc.end()
    setOpen(null)
  }

  // These dialogs have no Radix trigger, so return focus to the button that opened them.
  const returnFocus = (event: Event) => {
    event.preventDefault()

    if (opener.current instanceof HTMLElement) opener.current.focus()
  }

  if (!response.data) return null

  const sources = Object.entries(response.data.config.sources ?? {})
  const base = doc.base?.config ?? response.data.config
  const editing = open && doc.base?.config ? open : null

  type SourceVersion = { config: CorrelationConfig; revision: string; loaded_at: string }

  /** Saves the sources; throws the controller's refusal. */
  const persist = async (version: SourceVersion, next: Record<string, SourceConfig>, done: string, warning?: string) => {
    if (!version.revision || doc.unsupported) return { saved: false, conflict: false }
    const nextConfig = { ...version.config, sources: next }
    const reviewData = correlationReview(version.config, nextConfig)

    if (!reviewData.changed) {
      review.noChange()

      return { saved: false, conflict: false }
    }

    let conflict = false

    const saved = await review.request({
      ...reviewData,
      revision: version.revision,
      payload: nextConfig,
      warning,
      save: async (config) => {
        const ok = await docRef.current.save((revision) => updateCorrelationConfig(config, revision), version)

        if (!ok) {
          conflict = true

          return { saved: false }
        }

        toast.success(done)
        setOpen(null)

        return { saved: true }
      },
    })

    return { saved, conflict }
  }

  const handleDeleteSource = async (name: string) => {
    const version = response.data

    if (!version?.revision || doc.unsupported) return
    const next = { ...version.config.sources }
    delete next[name]
    opener.current = document.activeElement

    try {
      const outcome = await persist(
        { config: version.config, revision: version.revision, loaded_at: version.loaded_at },
        next,
        `Removed source "${name}"`,
        `This will remove the signal source "${name}" and its weight configuration. Events from this source will still be accepted using the default weight.`,
      )

      if (!outcome.saved && (outcome.conflict || dataRef.current?.revision !== version.revision)) {
        toast.warning(`The configuration changed while you were confirming. Check "${name}" before you remove it.`)
      }
    } catch (e) {
      const error = e instanceof Error ? e : new Error("Failed to update correlation configuration")

      if (requestOutcomeUnknown(error)) {
        toast.warning(`The controller did not confirm the removal, but the configuration changed. Check whether "${name}" is still there.`)
      } else if (error.message === REVIEW_REVISION_CHANGED_MESSAGE) {
        toast.warning(`The configuration changed while you were confirming. Check "${name}" before you remove it.`)
      } else {
        toast.error(serverErrors(error).join("; "))
      }
    }
  }

  const handleLoad = () => {
    if (open?.kind === "edit" && !doc.newer?.config.sources[open.name]) {
      toast.warning(`Source "${open.name}" was removed in the newer version.`)
      close()
    } else doc.start()
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>
            Signal sources
          </CardTitle>
          {isAdmin && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => show("add")}
              disabled={locked}
              className="h-7 text-xs"
            >
              <Plus className="h-3 w-3 mr-1" />
              Add source
            </Button>
          )}
        </div>
        {isAdmin && locked ? <p className="text-xs text-muted-foreground">Save or cancel the correlation settings before you change sources.</p> : null}
        {open ? null : <SavedUnread draft={doc} />}
      </CardHeader>
      <CardContent className={sources.length === 0 ? "p-0" : undefined}>
        {!editing && !review.open ? <p role="status" className="text-xs text-muted-foreground">{review.notice}</p> : null}
        {!editing && !review.open && doc.base ? (
          <CorrelationAlerts draft={doc} mine={doc.base.config} onLoad={handleLoad} />
        ) : null}
        {review.dialog}
        {sources.length === 0 ? (
          <EmptyState
            title="No signal sources configured"
            description={isAdmin
              ? "Events from unknown sources use the default weight. Add a source to set its weight and confidence mapping."
              : "Events from unknown sources use the default weight. An admin can add sources here."}
          />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {sources.map(([name, src]) => (
              <div key={name} className="border border-border rounded-md p-3">
                <div className="flex items-center justify-between mb-2 gap-1">
                  <span className="text-sm font-mono font-medium truncate">{name}</span>
                  <div className="flex gap-1 shrink-0">
                    {src.mode === "corroborating" && (
                      <Badge
                        variant="outline"
                        className="text-muted-foreground"
                        title="Corroborating-only source: cannot trigger mitigations on its own"
                      >
                        corroborating
                      </Badge>
                    )}
                    <Badge variant="outline">
                      {src.type || "unknown"}
                    </Badge>
                  </div>
                </div>
                <div className="text-xs text-muted-foreground space-y-0.5">
                  <div className="flex justify-between">
                    <span>Weight</span>
                    <span className="text-foreground">{src.weight.toFixed(1)}</span>
                  </div>
                  {Object.keys(src.confidence_mapping).length > 0 && (
                    <div className="flex justify-between">
                      <span>Mappings</span>
                      <span className="text-foreground">
                        {Object.keys(src.confidence_mapping).length}
                      </span>
                    </div>
                  )}
                  {src.mode === "corroborating" && src.match_dimensions && src.match_dimensions.length > 0 && (
                    <div className="flex justify-between">
                      <span>Match on</span>
                      <span className="text-foreground truncate ml-2">
                        {src.match_dimensions.join(", ")}
                      </span>
                    </div>
                  )}
                </div>
                {isAdmin && (
                  <div className="flex gap-1 mt-2 pt-2 border-t border-border/50">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => show("edit", name)}
                      disabled={locked}
                      className="h-6 text-xs px-2"
                    >
                      <Pencil className="h-2.5 w-2.5 mr-1" />
                      Edit
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => { void handleDeleteSource(name) }}
                      disabled={locked}
                      className="h-6 text-xs px-2 text-destructive hover:text-destructive"
                    >
                      <Trash2 className="h-2.5 w-2.5 mr-1" />
                      Remove
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>

      {/* Add/Edit Dialog */}
      {editing && base ? (
        <SourceDialog
          key={`${editing.name}:${doc.base?.revision}`}
          onClose={close}
          onCloseAutoFocus={returnFocus}
          onSave={async (name, source) => (await persist(
            { config: base, revision: doc.base?.revision ?? "", loaded_at: doc.base?.loaded_at ?? "" },
            { ...base.sources, [name]: source },
            editing.kind === "add" ? `Added source "${name}"` : `Updated source "${name}"`,
          )).saved}
          initialName={editing.name}
          initialConfig={base.sources[editing.name]}
          existingNames={Object.keys(base.sources)}
          isNew={editing.kind === "add"}
          busy={doc.busy}
          saveBlocked={doc.saveBlocked}
          notice={review.notice}
          onEdit={review.close}
          alerts={(name, source) => (
            <CorrelationAlerts draft={doc} mine={{ ...base, sources: { ...base.sources, [name]: source } }} onLoad={handleLoad} />
          )}
        />
      ) : null}

    </Card>
  )
}

function SourceDialog({
  onClose,
  onCloseAutoFocus,
  onSave,
  initialName,
  initialConfig,
  existingNames,
  isNew,
  busy,
  saveBlocked,
  onEdit,
  notice,
  alerts,
}: {
  onClose: () => void
  onCloseAutoFocus: (event: Event) => void
  onSave: (name: string, config: SourceConfig) => Promise<boolean | void>
  initialName: string
  initialConfig?: SourceConfig
  existingNames: string[]
  isNew: boolean
  busy: boolean
  saveBlocked: boolean
  onEdit?: () => void
  notice?: string | null
  alerts: (name: string, config: SourceConfig) => ReactNode
}) {
  const id = useId()
  const [name, setName] = useState(initialName)
  const [weight, setWeight] = useState(initialConfig?.weight?.toString() || "1.0")
  const [type, setType] = useState(initialConfig?.type || "detector")
  const [mode, setMode] = useState<SourceMode>(initialConfig?.mode ?? "primary")

  const [matchDims, setMatchDims] = useState<MatchDimension[]>(
    initialConfig?.match_dimensions ?? []
  )

  const [formError, setFormError] = useState<string | null>(null)

  const source: SourceConfig = {
    weight: parseFloat(weight) || 1.0,
    type,
    confidence_mapping: initialConfig?.confidence_mapping ?? {},
    mode,
    match_dimensions: mode === "corroborating" ? matchDims : [],
  }

  const fields = JSON.stringify([name, weight, type, mode, matchDims])
  const [initialFields] = useState(fields)
  const dirty = fields !== initialFields
  useUnsavedChanges(dirty)

  const requestClose = () => {
    if (!busy && (!dirty || confirmDiscard())) onClose()
  }

  const toggleDimension = (dim: MatchDimension) => {
    onEdit?.()
    setMatchDims((prev) =>
      prev.includes(dim) ? prev.filter((d) => d !== dim) : [...prev, dim]
    )
  }

  const handleSave = async () => {
    if (!name.trim()) return
    setFormError(null)

    if (isNew && existingNames.includes(name.trim())) {
      setFormError(`Source "${name.trim()}" already exists. Edit it instead.`)

      return
    }

    if (mode === "corroborating" && matchDims.length === 0) {
      setFormError("Select at least one match dimension for corroborating sources")

      return
    }

    try {
      await onSave(name.trim(), source)
    } catch (e) {
      toast.error(e instanceof Error ? serverErrors(e).join("; ") : "Failed to update correlation configuration")
    }
  }

  return (
    <Dialog open onOpenChange={(next) => { if (!next) requestClose() }}>
      <DialogContent onCloseAutoFocus={onCloseAutoFocus} className="max-h-[85vh] overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="text-sm">
            {isNew ? "Add signal source" : `Edit source: ${initialName}`}
          </DialogTitle>
        </DialogHeader>
        {notice ? <p role="status" className="text-xs text-muted-foreground">{notice}</p> : null}
        {alerts(name.trim() || "new-source", source)}
        <fieldset disabled={busy} className="min-w-0 space-y-4 py-2 disabled:pointer-events-none">
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-name`}>Name</Label>
            <Input
              id={`${id}-name`}
              value={name}
              onChange={(e) => { onEdit?.(); setName(e.target.value) }}
              disabled={!isNew}
              placeholder="e.g., fastnetmon"
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-type`}>Type</Label>
            <Select value={type} onValueChange={(value) => { onEdit?.(); setType(value) }}>
              <SelectTrigger id={`${id}-type`} className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="detector">Detector</SelectItem>
                <SelectItem value="telemetry">Telemetry</SelectItem>
                <SelectItem value="manual">Manual</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-weight`}>Weight</Label>
            <Input
              id={`${id}-weight`}
              type="number"
              value={weight}
              onChange={(e) => { onEdit?.(); setWeight(e.target.value) }}
              className="h-8 text-xs"
              min={0}
              step={0.1}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-mode`}>Mode</Label>
            <Select
              value={mode}
              onValueChange={(v) => {
                if (v !== "primary" && v !== "corroborating") return
                onEdit?.()
                setMode(v)

                if (v === "primary") {
                  setMatchDims([])
                }
              }}
            >
              <SelectTrigger
                id={`${id}-mode`}
                aria-describedby={formError && mode === "primary" ? `${id}-form-error` : undefined}
                className="h-8"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="primary">
                  Primary (can trigger mitigations)
                </SelectItem>
                <SelectItem value="corroborating">
                  Corroborating (strengthens other sources only)
                </SelectItem>
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              Corroborating sources post to /v1/signals/corroborator and never
              fire mitigations on their own (ADR 021).
            </p>
          </div>
          {mode === "corroborating" && (
            <div
              role="group"
              aria-labelledby={`${id}-dims`}
              aria-describedby={formError ? `${id}-dims-hint ${id}-form-error` : `${id}-dims-hint`}
              className="space-y-1.5"
            >
              <Label id={`${id}-dims`}>Match dimensions</Label>
              <div className="grid grid-cols-2 gap-1.5">
                {(["customer_id", "pop", "service_id", "interface"] satisfies MatchDimension[]).map(
                  (dim) => (
                    <button
                      key={dim}
                      type="button"
                      onClick={() => toggleDimension(dim)}
                      aria-pressed={matchDims.includes(dim)}
                      className={`h-8 rounded-md border px-2 font-mono text-xs ${
                        matchDims.includes(dim)
                          ? "border-foreground/30 bg-secondary font-medium text-foreground"
                          : "border-border text-muted-foreground hover:bg-muted/40"
                      }`}
                    >
                      {dim}
                    </button>
                  )
                )}
              </div>
              <p id={`${id}-dims-hint`} className="text-xs text-muted-foreground">
                Signals from this source must populate at least one of these
                fields; the matcher uses OR across dimensions.
              </p>
            </div>
          )}
          {formError && (
            <p id={`${id}-form-error`} role="alert" className="text-xs text-destructive">{formError}</p>
          )}
        </fieldset>
        <DialogFooter>
          <Button variant="ghost" size="sm" onClick={requestClose} disabled={busy}>
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={handleSave}
            disabled={busy || saveBlocked || !name.trim()}
          >
            {busy ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Save className="h-3 w-3 mr-1" />}
            {isNew ? "Add" : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ── Per-Playbook Overrides ────────────────────────────

function PlaybookOverrides() {
  const { data: playbooksData, error, isLoading, mutate } = useConfigPlaybooks()
  const playbooks = playbooksData?.playbooks ?? []

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>
            Per-playbook overrides
          </CardTitle>
          <Link href="/config?tab=playbooks" className="flex items-center gap-1 rounded-sm text-sm text-primary hover:underline">
            <LinkIcon className="size-3.5" aria-hidden="true" />
            Edit in playbooks
          </Link>
        </div>
      </CardHeader>
      {isLoading && !error ? (
        <LoadingRows label="Loading playbooks" rows={2} />
      ) : error ? (
        <ErrorState
          title="Unable to load playbooks"
          detail="Per-playbook overrides could not be read. The running playbooks are unchanged; retry to reload."
          onRetry={() => { void mutate() }}
        />
      ) : playbooks.length === 0 ? (
        <EmptyState
          title="No playbooks configured"
          description="Overrides apply per playbook. Without playbooks, events are recorded but no mitigation is proposed."
          action={<Link href="/config?tab=playbooks" className="rounded-sm text-sm text-primary hover:underline">Configure playbooks</Link>}
        />
      ) : (
      <CardContent>
          <div className="space-y-2">
            {playbooks.map((playbook) => (
              <div
                key={playbook.name}
                className="flex items-center justify-between py-2 border-b border-border/50 last:border-0"
              >
                <div className="min-w-0">
                  <span className="text-xs font-mono font-medium [overflow-wrap:anywhere]">{playbook.name}</span>
                  {playbookMode(playbook) === "observe" ? (
                    <Badge variant="outline" className="ml-2 border-warning/50 text-warning">Observe</Badge>
                  ) : null}
                  <span className="text-xs text-muted-foreground ml-2">
                    {playbook.match.vector.replace(/_/g, " ")}
                  </span>
                </div>
                <span className="text-xs text-muted-foreground">{describeOverride(playbook.correlation)}</span>
              </div>
            ))}
          </div>
      </CardContent>
      )}
    </Card>
  )
}

function describeOverride(override: ConfigPlaybook["correlation"]): string {
  const parts = [
    override?.min_sources != null ? `min sources ${override.min_sources}` : null,
    override?.confidence_threshold != null ? `confidence ≥ ${override.confidence_threshold}` : null,
    override?.confidence_decay_half_life_seconds != null ? `half-life ${override.confidence_decay_half_life_seconds}s` : null,
  ].filter((part) => part !== null)

  return parts.length > 0 ? parts.join(" · ") : "Uses global defaults"
}

// ── Validation ────────────────────────────

/**
 * Validate a SourceConfig as submitted by the SourceDialog. Mirrors the
 * server-side validator in src/correlation/config.rs so the user sees the
 * error before round-tripping to the API.
 */
export function validateSourceConfig(
  name: string,
  src: SourceConfig
): string[] {
  const errors: string[] = []

  if (!name.trim()) errors.push("Source name is required")

  if (!Number.isFinite(src.weight) || src.weight < 0) {
    errors.push("Weight must be a non-negative number")
  }

  const mode: SourceMode = src.mode ?? "primary"
  const dims = src.match_dimensions ?? []

  if (mode === "primary" && dims.length > 0) {
    errors.push(
      "match_dimensions is only valid for mode=corroborating — clear it or switch modes"
    )
  }

  if (mode === "corroborating" && dims.length === 0) {
    errors.push(
      "Corroborating sources require at least one match_dimension"
    )
  }

  return errors
}

/** A settings error and the field it describes. */
type ConfigError = [keyof CorrelationConfig, string]

function validateConfig(config: CorrelationConfig): ConfigError[] {
  const errors: ConfigError[] = []

  if (config.window_seconds < 1) errors.push(["window_seconds", "Window must be at least 1 second"])

  if (config.min_sources < 1) errors.push(["min_sources", "Min sources must be at least 1"])

  if (config.confidence_threshold < 0 || config.confidence_threshold > 1)
    errors.push(["confidence_threshold", "Confidence threshold must be between 0 and 1"])

  if (config.default_weight < 0) errors.push(["default_weight", "Default weight must be non-negative"])

  return errors
}
