"use client"

import { useState, useEffect, useId, type ReactNode } from "react"
import { toast } from "sonner"
import { copyText } from "@/lib/clipboard"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { StatusPill } from "@/components/dashboard/status-pill"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useCorrelationConfig } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useConfigRevision, useUnsavedChangesWarning } from "@/hooks/use-config-revision"
import { serverErrors, updateCorrelationConfig } from "@/lib/api"
import type {
  CorrelationConfig,
  CorrelationConfigResponse,
  WebhookAdapter,
  WebhookAuth,
  WebhookFieldMap,
} from "@/lib/api"
import { correlationChanges, correlationEquals, correlationSnapshot } from "@/lib/config-revision"
import { ConfigRevisionAlerts, ConfigSyncError } from "@/components/dashboard/config-revision"
import {
  Plus,
  Pencil,
  Trash2,
  Save,
  Loader2,
  Copy,
} from "lucide-react"

// The adapter name is its source, so it follows the token source rule without underscores.
const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/
const SECRET_ENV_PREFIX = "PREFIXD_WEBHOOK_"

interface AdapterDialogState {
  isNew: boolean
  originalName?: string
  snapshot: CorrelationConfig
  touched: boolean
}

export function WebhookAdaptersEditor() {
  const { data: server, error, isLoading, mutate } = useCorrelationConfig()
  const { isAdmin } = usePermissions()
  const [dialog, setDialog] = useState<AdapterDialogState | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null)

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

      if (!previous.isNew && previous.originalName && !(snapshot.webhook_adapters ?? []).some((adapter) => adapter.name === previous.originalName)) return null

      return { ...previous, snapshot }
    }),
  })

  useUnsavedChangesWarning(correlation.dirty)

  const config = correlation.baseSnapshot ?? correlation.latestSnapshot ?? server?.config
  const adapters = config?.webhook_adapters ?? []
  const latest = correlation.latestSnapshot

  const summary = correlation.baseSnapshot && latest
    ? correlationChanges(correlation.baseSnapshot, latest)
    : ""

  const openNew = () => {
    const snapshot = correlation.latestSnapshot ?? correlation.baseSnapshot ?? server?.config

    if (!snapshot) return
    correlation.clearConflict()
    setDialog({ isNew: true, snapshot, touched: false })
  }

  const openEdit = (adapter: WebhookAdapter) => {
    const snapshot = correlation.latestSnapshot ?? correlation.baseSnapshot ?? server?.config

    if (!snapshot || !(snapshot.webhook_adapters ?? []).some((entry) => entry.name === adapter.name)) return
    correlation.clearConflict()
    setDialog({ isNew: false, originalName: adapter.name, snapshot, touched: false })
  }

  const closeDialog = () => {
    setDialog(null)
    correlation.clearConflict()
  }

  /** Saves the adapters; returns the controller's refusal reasons, or null once saved or conflicted. */
  const handleUpsert = async (adapter: WebhookAdapter): Promise<string[] | null> => {
    if (!dialog || !correlation.baseRevision) return ["The correlation configuration is not loaded. Retry."]

    const list = [...(dialog.snapshot.webhook_adapters ?? [])]

    if (!dialog.isNew && dialog.originalName) {
      const idx = list.findIndex((entry) => entry.name === dialog.originalName)

      if (idx >= 0) list[idx] = adapter
      else list.push(adapter)
    } else {
      list.push(adapter)
    }

    const next: CorrelationConfig = {
      ...dialog.snapshot,
      webhook_adapters: list,
    }

    try {
      const response = await updateCorrelationConfig(next, correlation.baseRevision)
      await correlation.commitSave(response)
      toast.success("Webhook adapters saved")
      setDialog(null)

      return null
    } catch (e) {
      if (e instanceof Error && await correlation.reportConflict(e)) return null

      return e instanceof Error ? serverErrors(e) : ["Failed to update webhook adapters"]
    }
  }

  const handleDelete = async () => {
    if (!deleteTarget || !config || !correlation.baseRevision) return
    const name = deleteTarget
    setDeleteTarget(null)

    const next: CorrelationConfig = {
      ...config,
      webhook_adapters: (config.webhook_adapters ?? []).filter((adapter) => adapter.name !== name),
    }

    try {
      const response = await updateCorrelationConfig(next, correlation.baseRevision)
      await correlation.commitSave(response)
      toast.success("Webhook adapters saved")
    } catch (e) {
      if (e instanceof Error && await correlation.reportConflict(e)) {
        toast.error("The configuration changed. Review it and try again.")
      } else {
        toast.error("Failed to save", {
          description: e instanceof Error ? serverErrors(e).join(" ") : "Failed to update webhook adapters",
        })
      }
    }
  }

  if (isLoading && !error && !config) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            Webhook adapters
          </CardTitle>
        </CardHeader>
        <LoadingRows label="Loading webhook adapters" rows={2} />
      </Card>
    )
  }

  if (error && !config) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            Webhook adapters
          </CardTitle>
        </CardHeader>
        <ErrorState
          title="Unable to load webhook adapters"
          detail="The correlation configuration could not be read. Existing adapters keep accepting signals; retry to reload."
          onRetry={() => { void mutate() }}
        />
      </Card>
    )
  }

  const initialAdapter = dialog && !dialog.isNew && dialog.originalName
    ? (dialog.snapshot.webhook_adapters ?? []).find((adapter) => adapter.name === dialog.originalName) ?? null
    : null

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2">
          Webhook adapters
          <Badge variant="secondary" className="ml-1">
            {adapters.length}
          </Badge>
        </CardTitle>
        {isAdmin && (
          <Button
            size="sm"
            variant="outline"
            onClick={openNew}
          >
            <Plus className="h-3 w-3 mr-1" /> Add adapter
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-xs text-muted-foreground">
          Generic webhook endpoints at{" "}
          <code className="px-1 py-0.5 bg-muted rounded">
            POST /v1/signals/webhook/&#123;name&#125;
          </code>
          . Map arbitrary JSON payloads from any detector using JSONPath.
        </p>

        {adapters.length === 0 ? (
          <div className="rounded-md border border-dashed">
            <EmptyState
              title="No webhook adapters configured"
              description={isAdmin
                ? "Add an adapter to accept signals from a detector without a built-in integration."
                : "An admin can add adapters to accept signals from other detectors."}
            />
          </div>
        ) : (
          <div className="space-y-2">
            {adapters.map((a) => (
              <AdapterRow
                key={a.name}
                adapter={a}
                canEdit={isAdmin}
                onEdit={() => openEdit(a)}
                onDelete={() => setDeleteTarget(a.name)}
              />
            ))}
          </div>
        )}
      </CardContent>

      <AdapterDialog
        open={dialog != null}
        onOpenChange={(o) => {
          if (!o) closeDialog()
        }}
        initial={initialAdapter}
        existingNames={adapters.map((a) => a.name)}
        onSubmit={handleUpsert}
        onDirty={() => setDialog((previous) => previous && !previous.touched ? { ...previous, touched: true } : previous)}
        saveBlocked={correlation.saveBlocked}
        revisionAlerts={dialog && correlation.dirty ? (
          <ConfigRevisionAlerts
            conflictKind={correlation.conflictKind}
            summary={summary}
            reviewOpen={correlation.reviewOpen}
            reviewContent={latest ? (
              <dl className="space-y-1">
                {(latest.webhook_adapters ?? []).map((adapter) => (
                  <div key={adapter.name}>
                    <dt className="font-mono font-medium text-foreground">{adapter.name}</dt>
                    <dd className="text-muted-foreground">
                      {adapter.enabled ? "enabled" : "disabled"} · auth {adapter.auth.type}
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

      <AlertDialog
        open={deleteTarget !== null}
        onOpenChange={(o) => !o && setDeleteTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove webhook adapter?</AlertDialogTitle>
            <AlertDialogDescription>
              This will disable the <code>/v1/signals/webhook/{deleteTarget}</code>{" "}
              endpoint. Existing events are unaffected. You can re-add it later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => { void handleDelete() }}>Remove</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}

function AdapterRow({
  adapter,
  canEdit,
  onEdit,
  onDelete,
}: {
  adapter: WebhookAdapter
  canEdit: boolean
  onEdit: () => void
  onDelete: () => void
}) {
  const endpoint = `/v1/signals/webhook/${adapter.name}`

  return (
    <div className="flex items-start justify-between rounded border p-3 gap-4">
      <div className="flex-1 min-w-0 space-y-1.5">
        <div className="flex items-center gap-2">
          <code className="text-xs font-mono font-medium">{adapter.name}</code>
          <StatusPill tone={adapter.enabled ? "success" : "neutral"}>
            {adapter.enabled ? "enabled" : "disabled"}
          </StatusPill>
          <Badge variant="outline" >
            auth: {adapter.auth.type}
          </Badge>
          {adapter.root_path && (
            <Badge variant="outline" >
              batched
            </Badge>
          )}
        </div>
        {adapter.description && (
          <div className="text-xs text-muted-foreground">
            {adapter.description}
          </div>
        )}
        <div className="flex items-center gap-2">
          <code className="text-xs font-mono bg-muted px-1.5 py-0.5 rounded flex-1 truncate">
            POST {endpoint}
          </code>
          <button
            type="button"
            aria-label="Copy endpoint"
            onClick={async () => {
              if (await copyText(endpoint)) {
                toast.success("Endpoint copied")
              } else {
                toast.error("Copy failed — clipboard unavailable")
              }
            }}
            className="p-1 hover:bg-muted rounded"
          >
            <Copy className="h-3 w-3" />
          </button>
        </div>
      </div>
      {canEdit && (
        <div className="flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            className="h-7 w-7 p-0"
            aria-label="Edit adapter"
            onClick={onEdit}
          >
            <Pencil className="h-3 w-3" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-7 w-7 p-0 text-destructive hover:text-destructive"
            aria-label="Remove adapter"
            onClick={onDelete}
          >
            <Trash2 className="h-3 w-3" />
          </Button>
        </div>
      )}
    </div>
  )
}

function AdapterDialog({
  open,
  onOpenChange,
  initial,
  existingNames,
  onSubmit,
  onDirty,
  saveBlocked = false,
  revisionAlerts,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  initial: WebhookAdapter | null
  existingNames: string[]
  onSubmit: (a: WebhookAdapter) => Promise<string[] | null>
  onDirty?: () => void
  saveBlocked?: boolean
  revisionAlerts?: ReactNode
}) {
  const id = useId()
  const [form, setFormState] = useState<WebhookAdapter>(initial ?? newAdapter())

  const setForm = (next: WebhookAdapter) => {
    onDirty?.()
    setFormState(next)
  }

  const [saving, setSaving] = useState(false)
  const [refused, setRefused] = useState<string[]>([])

  // Reset form whenever `initial` changes (dialog opened for a different adapter or a clean follow).
  useEffect(() => {
    setFormState(initial ?? newAdapter())
    setRefused([])
  }, [initial])

  const isNew = !existingNames.includes(form.name)
  const errors = validateAdapter(form, existingNames, isNew)
  const canSave = errors.length === 0
  const auth = form.auth

  const handleSave = async () => {
    if (!canSave || saveBlocked) return
    setSaving(true)
    setRefused([])

    try {
      setRefused((await onSubmit(form)) ?? [])
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        // A save in flight closes this editor when it lands, so the editor stays until then:
        // dismissing it early would let that completion close a newer one.
        if (saving) return
        onOpenChange(o)

        if (o && initial) setFormState(initial)

        if (o && !initial) setFormState(newAdapter())
      }}
    >
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="text-sm">
            {initial && existingNames.includes(initial.name)
              ? `Edit ${initial.name}`
              : "New webhook adapter"}
          </DialogTitle>
        </DialogHeader>

        <div className="space-y-4 text-xs">
          {revisionAlerts}
          <Field
            label="Name"
            hint="URL path segment and the adapter's source: lowercase letters, digits and hyphens, starting with a letter or digit"
            value={form.name}
            onChange={(v) => setForm({ ...form, name: v })}
            disabled={initial !== null && existingNames.includes(initial.name)}
            error={
              !NAME_PATTERN.test(form.name) ? "Must match ^[a-z0-9][a-z0-9-]{0,63}$" : undefined
            }
          />

          <Field
            label="Description"
            value={form.description}
            onChange={(v) => setForm({ ...form, description: v })}
          />

          <div className="flex items-center gap-2">
            <input
              id={`${id}-enabled`}
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              className="h-3 w-3"
            />
            <Label htmlFor={`${id}-enabled`}>
              Enabled
            </Label>
          </div>

          <div className="border-t pt-3">
            <div id={`${id}-auth-label`} className="text-xs font-medium mb-2">Authentication</div>
            <Select
              value={form.auth.type}
              onValueChange={(v) => {
                if (v === "hmac" || v === "bearer" || v === "none") setForm({ ...form, auth: defaultAuth(v) })
              }}
            >
              <SelectTrigger id={`${id}-auth`} aria-labelledby={`${id}-auth-label`} className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="hmac">
                  HMAC-SHA256
                </SelectItem>
                <SelectItem value="bearer">
                  Bearer token
                </SelectItem>
                <SelectItem value="none">
                  None (only with http.auth.mode none)
                </SelectItem>
              </SelectContent>
            </Select>
            <p className="mt-1 text-xs text-muted-foreground">
              {auth.type === "bearer"
                ? "The sender presents an ingest API token bound to this adapter's name."
                : auth.type === "none"
                  ? "Anyone who can reach the controller could post as this adapter, so the controller refuses it unless authentication is off."
                  : "The sender signs each body with the secret. Map fields.source_id below if the adapter maps fields.action or is on a detector allowlist."}
            </p>

            {auth.type === "hmac" && (
              <div className="space-y-2 mt-2 pl-2 border-l-2">
                <Field
                  label="Secret env var"
                  hint={`A controller environment variable starting with ${SECRET_ENV_PREFIX}, holding at least 32 bytes. Only the name is saved here.`}
                  value={auth.secret_env}
                  onChange={(v) =>
                    setForm({
                      ...form,
                      auth: { ...auth, secret_env: v },
                    })
                  }
                />
                <Field
                  label="Header"
                  value={auth.header}
                  onChange={(v) =>
                    setForm({
                      ...form,
                      auth: { ...auth, header: v },
                    })
                  }
                />
              </div>
            )}
          </div>

          <div className="border-t pt-3">
            <div className="text-xs font-medium mb-2">Field mappings (JSONPath)</div>
            <FieldMapEditor
              value={form.fields}
              onChange={(fields) => setForm({ ...form, fields })}
            />
          </div>

          <div className="border-t pt-3">
            <div className="text-xs font-medium mb-2">Advanced</div>
            <Field
              label="root_path"
              hint='Optional; iterate a JSON array (e.g. "$.alerts[*]")'
              value={form.root_path ?? ""}
              onChange={(v) => setForm({ ...form, root_path: v || null })}
            />
            <Field
              label="default_vector"
              hint="Fallback when vector field is missing or not in vector_map"
              value={form.default_vector ?? ""}
              onChange={(v) => setForm({ ...form, default_vector: v || null })}
            />
            <Field
              label="confidence_scale"
              hint="Divisor (e.g. 100 for 0-100 scales)"
              value={form.confidence_scale?.toString() ?? ""}
              onChange={(v) => {
                const n = v === "" ? null : Number(v)
                setForm({ ...form, confidence_scale: Number.isNaN(n) ? null : n })
              }}
            />
            <Field
              label="source_id_prefix"
              hint='Prefix for extracted source_id (e.g. "radware-")'
              value={form.source_id_prefix ?? ""}
              onChange={(v) => setForm({ ...form, source_id_prefix: v || null })}
            />

            <div className="mt-3">
              <Label htmlFor={`${id}-vector-map`}>
                vector_map <span className="text-muted-foreground">(one per line, raw=prefixd)</span>
              </Label>
              <Textarea
                id={`${id}-vector-map`}
                className="mt-1 text-xs font-mono h-20"
                value={vectorMapToText(form.vector_map)}
                onChange={(e) =>
                  setForm({ ...form, vector_map: textToVectorMap(e.target.value) })
                }
                placeholder="UDP_FLOOD=udp_flood&#10;SYN_FLOOD=syn_flood"
              />
            </div>
          </div>

          {refused.length > 0 && (
            <div role="alert" className="rounded border border-destructive/30 bg-destructive/5 p-2 text-xs text-destructive space-y-0.5">
              <div className="font-medium">The controller refused this configuration:</div>
              {refused.map((e) => (
                <div key={e} className="break-words">{e}</div>
              ))}
            </div>
          )}

          {errors.length > 0 && (
            <div className="rounded border border-destructive/30 bg-destructive/5 p-2 text-xs text-destructive space-y-0.5">
              {errors.map((e) => (
                <div key={e}>{e}</div>
              ))}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
            disabled={saving}
          >
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={handleSave}
            disabled={!canSave || saving || saveBlocked}
          >
            {saving ? (
              <Loader2 className="h-3 w-3 mr-1 animate-spin" />
            ) : (
              <Save className="h-3 w-3 mr-1" />
            )}
            Save
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function Field({
  label,
  hint,
  value,
  onChange,
  disabled,
  error,
}: {
  label: string
  hint?: string
  value: string
  onChange: (v: string) => void
  disabled?: boolean
  error?: string
}) {
  const id = useId()
  const descriptionId = error ? `${id}-error` : hint ? `${id}-hint` : undefined

  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        aria-invalid={Boolean(error)}
        aria-describedby={descriptionId}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
        className="h-8 text-xs font-mono"
      />
      {error && <div id={`${id}-error`} className="text-xs text-destructive">{error}</div>}
      {hint && !error && (
        <div id={`${id}-hint`} className="text-xs text-muted-foreground">{hint}</div>
      )}
    </div>
  )
}

function FieldMapEditor({
  value,
  onChange,
}: {
  value: WebhookFieldMap
  onChange: (v: WebhookFieldMap) => void
}) {
  const entries: Array<[keyof WebhookFieldMap, string, boolean]> = [
    ["victim_ip", 'REQUIRED; e.g. "$.target.ip"', true],
    ["vector", 'Optional; e.g. "$.alert_type"', false],
    ["timestamp", 'Optional RFC3339 string', false],
    ["bps", 'Optional number', false],
    ["pps", 'Optional number', false],
    ["confidence", 'Optional number', false],
    ["source_id", 'Used for dedup. Required on an HMAC adapter that maps action or is named in blackhole.detector_sources or guardrails.detector_prefix_sources', false],
    ["top_dst_ports", 'Optional array of ports', false],
    ["top_src_ports", 'Optional array of UDP source ports', false],
    ["action", 'Optional "ban" or "unban"', false],
  ]

  return (
    <div className="space-y-2">
      {entries.map(([key, hint, required]) => (
        <Field
          key={key}
          label={key + (required ? " *" : "")}
          hint={hint}
          value={value[key] ?? ""}
          onChange={(v) => {
            // Only victim_ip is required; clearing an optional mapping stores null.
            onChange(key === "victim_ip" ? { ...value, victim_ip: v } : { ...value, [key]: v || null })
          }}
        />
      ))}
    </div>
  )
}

// Helpers

function newAdapter(): WebhookAdapter {
  return {
    name: "",
    description: "",
    enabled: true,
    auth: { type: "hmac", secret_env: "", header: "X-Signature-SHA256", algorithm: "sha256" },
    root_path: null,
    fields: {
      victim_ip: "$.victim_ip",
      vector: null,
      timestamp: null,
      bps: null,
      pps: null,
      confidence: null,
      source_id: null,
      top_dst_ports: null,
      top_src_ports: null,
      action: null,
    },
    vector_map: {},
    default_vector: null,
    confidence_scale: null,
    source_id_prefix: null,
  }
}

function defaultAuth(type: WebhookAuth["type"]): WebhookAuth {
  switch (type) {
    case "hmac":
      return {
        type: "hmac",
        secret_env: "",
        header: "X-Signature-SHA256",
        algorithm: "sha256",
      }
    case "bearer":
      return { type: "bearer" }
    default:
      return { type: "none" }
  }
}

function vectorMapToText(map: Record<string, string> | undefined): string {
  if (!map) return ""

  return Object.entries(map)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n")
}

function textToVectorMap(text: string): NonNullable<WebhookAdapter["vector_map"]> {
  const out: Record<string, string> = {}

  for (const line of text.split("\n")) {
    const trimmed = line.trim()

    if (!trimmed || trimmed.startsWith("#")) continue
    const eq = trimmed.indexOf("=")

    if (eq <= 0) continue
    const k = trimmed.slice(0, eq).trim()
    const v = trimmed.slice(eq + 1).trim()

    if (k && v) out[k] = v
  }

  return out
}

export function validateAdapter(
  adapter: WebhookAdapter,
  existingNames: string[],
  isNew: boolean,
): string[] {
  const errors: string[] = []

  if (!NAME_PATTERN.test(adapter.name)) {
    errors.push("name must match ^[a-z0-9][a-z0-9-]{0,63}$")
  }

  if (isNew && existingNames.includes(adapter.name)) {
    errors.push(`name '${adapter.name}' is already in use`)
  }

  if (!adapter.fields.victim_ip) {
    errors.push("fields.victim_ip is required")
  }

  // The controller skips the credential checks for a disabled adapter until it is enabled.
  if (adapter.auth.type === "hmac" && !adapter.auth.secret_env) {
    errors.push("auth.secret_env is required for HMAC")
  } else if (adapter.enabled && adapter.auth.type === "hmac" && !adapter.auth.secret_env.startsWith(SECRET_ENV_PREFIX)) {
    errors.push(`auth.secret_env must start with ${SECRET_ENV_PREFIX}`)
  }

  if (adapter.enabled && adapter.auth.type === "hmac" && adapter.fields.action && !adapter.fields.source_id) {
    errors.push("fields.source_id is required when an HMAC adapter maps fields.action, so a replayed signed unban is recognized")
  }

  if (
    adapter.confidence_scale !== null &&
    adapter.confidence_scale !== undefined &&
    adapter.confidence_scale <= 0
  ) {
    errors.push("confidence_scale must be > 0")
  }

  return errors
}
