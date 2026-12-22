"use client"

import { useState, useCallback, useEffect, useId, type ReactNode } from "react"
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
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useCorrelationConfig, useConfigPlaybooks } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useConfigRevision, useUnsavedChangesWarning } from "@/hooks/use-config-revision"
import { apiErrorMessage, serverErrors, updateCorrelationConfig } from "@/lib/api"
import type {
  ConfigPlaybook,
  CorrelationConfig,
  CorrelationConfigResponse,
  MatchDimension,
  SourceConfig,
  SourceMode,
} from "@/lib/api"
import {
  correlationChanges,
  correlationEquals,
  correlationSnapshot,
  stableEqual,
} from "@/lib/config-revision"
import {
  ConfigReviewPanel,
  ConfigRevisionAlerts,
  ConfigRevisionNotice,
  ConfigSyncError,
  DiscardDraftDialog,
} from "@/components/dashboard/config-revision"
import { Plus, Pencil, Trash2, Save, Loader2, Link as LinkIcon } from "lucide-react"
import Link from "next/link"

import { WebhookAdaptersEditor } from "./webhook-adapters"

export function ConfigTab() {
  return (
    <div className="space-y-6">
      <CorrelationSettingsEditor />
      <SignalSourceCards />
      <WebhookAdaptersEditor />
      <PlaybookOverrides />
    </div>
  )
}

// ── Correlation Settings Editor ────────────────────────────

function CorrelationSettingsEditor() {
  const { data: server, error, isLoading, mutate } = useCorrelationConfig()
  const { isAdmin } = usePermissions()
  const [saving, setSaving] = useState(false)
  const [discarding, setDiscarding] = useState(false)
  const [discardOpen, setDiscardOpen] = useState(false)
  const [formState, setFormState] = useState<CorrelationConfig | null>(null)
  const [validationErrors, setValidationErrors] = useState<ConfigError[]>([])

  const correlation = useConfigRevision<CorrelationConfigResponse, CorrelationConfig>({
    server,
    error,
    mutate,
    extract: correlationSnapshot,
    equals: correlationEquals,
    draft: formState,
    onFollow: (snapshot) => setFormState((previous) => (previous === null ? null : snapshot)),
  })

  const form = formState ?? correlation.baseSnapshot ?? correlation.latestSnapshot ?? server?.config
  const hasChanges = correlation.dirty
  const summary = correlation.baseSnapshot && correlation.latestSnapshot
    ? correlationChanges(correlation.baseSnapshot, correlation.latestSnapshot)
    : ""

  useUnsavedChangesWarning(hasChanges)

  const handleFieldChange = <K extends keyof CorrelationConfig>(field: K, value: CorrelationConfig[K]) => {
    if (!form) return
    const updated = { ...form, [field]: value }
    setFormState(updated)
    setValidationErrors(validateConfig(updated))
  }

  const handleSave = useCallback(async () => {
    if (!formState || !correlation.baseRevision) return
    const errors = validateConfig(formState)

    if (errors.length > 0) {
      setValidationErrors(errors)

      return
    }

    setSaving(true)

    try {
      const response = await updateCorrelationConfig(formState, correlation.baseRevision)
      await correlation.commitSave(response)
      setFormState(null)
      setValidationErrors([])
      toast.success("Correlation config saved")
    } catch (e) {
      if (e instanceof Error && await correlation.reportConflict(e)) return
      toast.error(e instanceof Error ? serverErrors(e).join("; ") : "Failed to update correlation configuration")
    } finally {
      setSaving(false)
    }
  }, [formState, correlation])

  const handleDiscard = async () => {
    setDiscarding(true)

    try {
      const fresh = await correlation.discardDraft()

      if (fresh) {
        setFormState(null)
        setValidationErrors([])
        setDiscardOpen(false)
      }
    } finally {
      setDiscarding(false)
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

  if (error && !correlation.baseSnapshot) {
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
  const latest = correlation.latestSnapshot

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
        {hasChanges && correlation.conflictKind ? (
          <ConfigRevisionNotice
            kind={correlation.conflictKind}
            summary={summary}
            reviewOpen={correlation.reviewOpen}
            onReview={() => correlation.setReviewOpen(true)}
            onDiscard={() => setDiscardOpen(true)}
            disabled={saving || discarding}
          />
        ) : null}
        {correlation.syncError ? (
          <ConfigSyncError
            error={correlation.syncError}
            onRetry={() => { void correlation.refresh() }}
            retrying={correlation.refreshing}
          />
        ) : null}
        {correlation.reviewOpen && correlation.conflictKind === "version_changed" && latest ? (
          <ConfigReviewPanel
            onKeepDraft={() => correlation.rebaseDraft()}
            onClose={() => correlation.setReviewOpen(false)}
          >
            <dl className="grid grid-cols-2 gap-x-4 gap-y-1">
              <div><dt className="text-muted-foreground">Window (seconds)</dt><dd className="font-mono">{latest.window_seconds}</dd></div>
              <div><dt className="text-muted-foreground">Min sources</dt><dd className="font-mono">{latest.min_sources}</dd></div>
              <div><dt className="text-muted-foreground">Confidence threshold</dt><dd className="font-mono">{latest.confidence_threshold}</dd></div>
              <div><dt className="text-muted-foreground">Enabled</dt><dd className="font-mono">{latest.enabled ? "yes" : "no"}</dd></div>
              <div><dt className="text-muted-foreground">Signal sources</dt><dd className="font-mono">{Object.keys(latest.sources ?? {}).join(", ") || "none"}</dd></div>
              <div><dt className="text-muted-foreground">Webhook adapters</dt><dd className="font-mono">{(latest.webhook_adapters ?? []).map((adapter) => adapter.name).join(", ") || "none"}</dd></div>
            </dl>
          </ConfigReviewPanel>
        ) : null}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="corr-window">Window (seconds)</Label>
            <Input
              id="corr-window"
              type="number"
              value={form.window_seconds}
              onChange={(e) => handleFieldChange("window_seconds", parseInt(e.target.value) || 0)}
              {...errorProps("window_seconds")}
              disabled={readOnly}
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
              disabled={readOnly}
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
              disabled={readOnly}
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

        {isAdmin && formState != null && (
          <div className="flex justify-end gap-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setFormState(null)
                setValidationErrors([])
                correlation.clearConflict()
              }}
              disabled={saving || discarding}
              className="text-xs"
            >
              Cancel
            </Button>
            <Button
              size="sm"
              onClick={handleSave}
              disabled={saving || discarding || validationErrors.length > 0 || !hasChanges || correlation.saveBlocked}
              className="text-xs"
            >
              {saving ? (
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
      <DiscardDraftDialog
        open={discardOpen}
        onOpenChange={setDiscardOpen}
        onConfirm={() => { void handleDiscard() }}
        busy={discarding}
      />
    </Card>
  )
}

// ── Signal Source CRUD Cards ────────────────────────────

interface SourceDialogState {
  isNew: boolean
  originalName?: string
  snapshot: CorrelationConfig
  touched: boolean
}

function SignalSourceCards() {
  const { data: server, error, isLoading, mutate } = useCorrelationConfig()
  const { isAdmin } = usePermissions()
  const [dialog, setDialog] = useState<SourceDialogState | null>(null)
  const [deleteConfirm, setDeleteConfirm] = useState<string | null>(null)
  const [deleting, setDeleting] = useState(false)

  const correlation = useConfigRevision<CorrelationConfigResponse, CorrelationConfig>({
    server,
    error,
    mutate,
    extract: correlationSnapshot,
    equals: correlationEquals,
    draft: dialog ? dialog.snapshot : null,
    forceDirty: dialog?.touched ?? false,
    onFollow: (snapshot) => setDialog((previous) => {
      if (!previous) return previous
      if (!previous.isNew && previous.originalName && !snapshot.sources?.[previous.originalName]) return null

      return { ...previous, snapshot }
    }),
  })

  const config = correlation.baseSnapshot ?? correlation.latestSnapshot ?? server?.config
  useUnsavedChangesWarning(correlation.dirty)

  if (isLoading && !config) {
    return (
      <Card>
        <CardHeader><CardTitle>Signal sources</CardTitle></CardHeader>
        <LoadingRows label="Loading signal sources" />
      </Card>
    )
  }

  if (!config) {
    return error ? (
      <Card>
        <CardHeader><CardTitle>Signal sources</CardTitle></CardHeader>
        <ErrorState
          title="Unable to load signal sources"
          detail={apiErrorMessage(error, "The correlation configuration could not be read; retry to reload.")}
          onRetry={() => { void mutate() }}
        />
      </Card>
    ) : null
  }

  const sources = Object.entries(config.sources ?? {})
  const latest = correlation.latestSnapshot
  const summary = correlation.baseSnapshot && latest
    ? correlationChanges(correlation.baseSnapshot, latest)
    : ""

  const openAdd = () => {
    const snapshot = correlation.latestSnapshot ?? correlation.baseSnapshot ?? server?.config

    if (!snapshot) return
    correlation.clearConflict()
    setDialog({ isNew: true, snapshot, touched: false })
  }

  const openEdit = (name: string) => {
    const snapshot = correlation.latestSnapshot ?? correlation.baseSnapshot ?? server?.config

    if (!snapshot?.sources?.[name]) return
    correlation.clearConflict()
    setDialog({ isNew: false, originalName: name, snapshot, touched: false })
  }

  const closeDialog = () => {
    setDialog(null)
    correlation.clearConflict()
  }

  const handleDeleteSource = async (name: string) => {
    if (!config || !correlation.baseRevision) return
    setDeleting(true)
    const updated = { ...config, sources: { ...config.sources } }
    delete updated.sources[name]

    try {
      const response = await updateCorrelationConfig(updated, correlation.baseRevision)
      await correlation.commitSave(response)
      toast.success(`Removed source "${name}"`)
    } catch (e) {
      if (e instanceof Error && await correlation.reportConflict(e)) {
        toast.error("The configuration changed. Review it and try again.")
      } else {
        toast.error(e instanceof Error ? serverErrors(e).join("; ") : "Failed to update correlation configuration")
      }
    } finally {
      setDeleting(false)
      setDeleteConfirm(null)
    }
  }

  const handleSaveSource = async (name: string, sourceConfig: SourceConfig, isNew: boolean) => {
    if (!dialog || !correlation.baseRevision) return

    const updated: CorrelationConfig = {
      ...dialog.snapshot,
      sources: { ...dialog.snapshot.sources },
    }

    if (!dialog.isNew && dialog.originalName && dialog.originalName !== name) {
      delete updated.sources[dialog.originalName]
    }
    updated.sources[name] = sourceConfig

    try {
      const response = await updateCorrelationConfig(updated, correlation.baseRevision)
      await correlation.commitSave(response)
      toast.success(isNew ? `Added source "${name}"` : `Updated source "${name}"`)
      setDialog(null)
    } catch (e) {
      if (e instanceof Error && await correlation.reportConflict(e)) return
      toast.error(e instanceof Error ? serverErrors(e).join("; ") : "Failed to update correlation configuration")
    }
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
              onClick={openAdd}
              className="h-7 text-xs"
            >
              <Plus className="h-3 w-3 mr-1" />
              Add source
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent className={sources.length === 0 ? "p-0" : undefined}>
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
                      onClick={() => openEdit(name)}
                      className="h-6 text-xs px-2"
                    >
                      <Pencil className="h-2.5 w-2.5 mr-1" />
                      Edit
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setDeleteConfirm(name)}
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
      <SourceDialog
        open={dialog != null}
        onClose={closeDialog}
        onSave={handleSaveSource}
        onDirty={() => setDialog((previous) => previous && !previous.touched ? { ...previous, touched: true } : previous)}
        initialName={dialog?.isNew ? undefined : dialog?.originalName}
        initialConfig={dialog && !dialog.isNew && dialog.originalName ? dialog.snapshot.sources?.[dialog.originalName] : undefined}
        isNew={dialog?.isNew ?? false}
        saveBlocked={correlation.saveBlocked}
        revisionAlerts={dialog && correlation.dirty ? (
          <ConfigRevisionAlerts
            conflictKind={correlation.conflictKind}
            summary={summary}
            reviewOpen={correlation.reviewOpen}
            reviewContent={latest ? (
              <dl className="space-y-1">
                {Object.entries(latest.sources ?? {}).map(([name, source]) => (
                  <div key={name}>
                    <dt className="font-mono font-medium text-foreground">{name}</dt>
                    <dd className="text-muted-foreground">
                      weight {source.weight} · {source.mode ?? "primary"} · {source.type || "unknown"}
                    </dd>
                  </div>
                ))}
              </dl>
            ) : undefined}
            syncError={correlation.syncError}
            refreshing={correlation.refreshing}
            onReview={() => correlation.setReviewOpen(true)}
            onCloseReview={() => correlation.setReviewOpen(false)}
            onKeepDraft={() => correlation.rebaseDraft()}
            onRefresh={() => { void correlation.refresh() }}
            onDiscard={async () => {
              const fresh = await correlation.discardDraft()

              if (fresh) closeDialog()
            }}
          />
        ) : correlation.syncError ? (
          <ConfigSyncError
            error={correlation.syncError}
            onRetry={() => { void correlation.refresh() }}
            retrying={correlation.refreshing}
          />
        ) : null}
      />

      {/* Delete Confirmation Dialog */}
      <AlertDialog open={deleteConfirm != null} onOpenChange={(open) => { if (!open) setDeleteConfirm(null) }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove signal source</AlertDialogTitle>
            <AlertDialogDescription>
              This will remove the signal source{" "}
              <span className="font-mono font-semibold">{deleteConfirm}</span>{" "}
              and its weight configuration. Events from this source will still be accepted
              using the default weight.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => deleteConfirm && handleDeleteSource(deleteConfirm)}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? "Removing…" : "Remove"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}

function SourceDialog({
  open,
  onClose,
  onSave,
  onDirty,
  initialName,
  initialConfig,
  isNew,
  saveBlocked = false,
  revisionAlerts,
}: {
  open: boolean
  onClose: () => void
  onSave: (name: string, config: SourceConfig, isNew: boolean) => Promise<void>
  onDirty?: () => void
  initialName?: string
  initialConfig?: SourceConfig
  isNew: boolean
  saveBlocked?: boolean
  revisionAlerts?: ReactNode
}) {
  const id = useId()
  const [name, setName] = useState(initialName || "")
  const [weight, setWeight] = useState(initialConfig?.weight?.toString() || "1.0")
  const [type, setType] = useState(initialConfig?.type || "detector")
  const [mode, setMode] = useState<SourceMode>(initialConfig?.mode ?? "primary")

  const [matchDims, setMatchDims] = useState<MatchDimension[]>(
    initialConfig?.match_dimensions ?? []
  )

  const [formError, setFormError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const resetForm = useCallback(() => {
    setName(initialName || "")
    setWeight(initialConfig?.weight?.toString() || "1.0")
    setType(initialConfig?.type || "detector")
    setMode(initialConfig?.mode ?? "primary")
    setMatchDims(initialConfig?.match_dimensions ?? [])
    setFormError(null)
  }, [initialName, initialConfig])

  const handleOpenChange = (isOpen: boolean) => {
    if (!isOpen) {
      onClose()
    } else {
      resetForm()
    }
  }

  useEffect(() => {
    resetForm()
  }, [resetForm])

  const toggleDimension = (dim: MatchDimension) => {
    onDirty?.()
    setMatchDims((prev) =>
      prev.includes(dim) ? prev.filter((d) => d !== dim) : [...prev, dim]
    )
  }

  const handleSave = async () => {
    if (!name.trim() || saveBlocked) return
    setFormError(null)

    if (mode === "corroborating" && matchDims.length === 0) {
      setFormError("Select at least one match dimension for corroborating sources")

      return
    }

    if (mode === "primary" && matchDims.length > 0) {
      setFormError("Match dimensions are only valid for corroborating sources")

      return
    }

    setSaving(true)

    try {
      await onSave(
        name.trim(),
        {
          weight: parseFloat(weight) || 1.0,
          type,
          confidence_mapping: initialConfig?.confidence_mapping ?? {},
          mode,
          match_dimensions: mode === "corroborating" ? matchDims : [],
        },
        isNew,
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="text-sm">
            {isNew ? "Add signal source" : `Edit source: ${initialName}`}
          </DialogTitle>
        </DialogHeader>
        <div className="space-y-4 py-2">
          {revisionAlerts}
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-name`}>Name</Label>
            <Input
              id={`${id}-name`}
              value={name}
              onChange={(e) => {
                onDirty?.()
                setName(e.target.value)
              }}
              disabled={!isNew}
              placeholder="e.g., fastnetmon"
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${id}-type`}>Type</Label>
            <Select
              value={type}
              onValueChange={(value) => {
                onDirty?.()
                setType(value)
              }}
            >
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
              onChange={(e) => {
                onDirty?.()
                setWeight(e.target.value)
              }}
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
                onDirty?.()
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
        </div>
        <DialogFooter>
          <Button variant="ghost" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={handleSave}
            disabled={saving || !name.trim() || saveBlocked}
          >
            {saving ? <Loader2 className="h-3 w-3 mr-1 animate-spin" /> : <Save className="h-3 w-3 mr-1" />}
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
                <div>
                  <span className="text-xs font-mono font-medium">{playbook.name}</span>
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
