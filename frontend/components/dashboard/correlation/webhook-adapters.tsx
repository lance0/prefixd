"use client"

import { useId, useRef, useState, type ReactNode } from "react"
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
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useCorrelationConfig } from "@/hooks/use-api"
import { useConfigDraft, useReloadBoundary } from "@/hooks/use-config-draft"
import { confirmDiscard, useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { usePermissions } from "@/hooks/use-permissions"
import { getCorrelationConfigResponse, requestOutcomeUnknown, serverErrors, updateCorrelationConfig } from "@/lib/api"
import { correlationReview } from "@/lib/config-change-review"
import type {
  CorrelationConfig,
  WebhookAdapter,
  WebhookAuth,
  WebhookFieldMap,
} from "@/lib/api"
import {
  Plus,
  Pencil,
  Trash2,
  Save,
  Loader2,
  Copy,
} from "lucide-react"
import { SavedUnread } from "@/components/dashboard/config-alerts"
import { REVIEW_REVISION_CHANGED_MESSAGE, useConfigSaveReview } from "@/components/dashboard/config-save-review"
import { CorrelationAlerts, isSecretEnv, SECRET_ENV_PREFIX } from "./correlation-alerts"

// The adapter name is its source, so it follows the token source rule without underscores.
const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/

export function WebhookAdaptersEditor({ locked = false }: { locked?: boolean }) {
  const response = useCorrelationConfig()
  const { data, error, isLoading, mutate } = response
  const doc = useConfigDraft("correlation", response, getCorrelationConfigResponse)
  const docRef = useRef(doc)
  docRef.current = doc
  const dataRef = useRef(data)
  dataRef.current = data
  const currentRevision = useRef<string | undefined>(undefined)
  currentRevision.current = doc.base?.revision ?? data?.revision
  const { isAdmin } = usePermissions()
  const [open, setOpen] = useState<{ kind: "add" | "edit"; name: string } | null>(null)
  const opener = useRef<Element | null>(null)

  const review = useConfigSaveReview<CorrelationConfig>({
    staleKey: `${data?.revision ?? ""}\u0000${data?.loaded_at ?? ""}`,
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

  const adapters = data?.config.webhook_adapters ?? []
  const base = doc.base?.config
  const baseAdapters = base?.webhook_adapters ?? []
  const editing = open && base ? open : null

  /** This adapter in place of the one being edited, or at the end when it is new. */
  const withAdapter = (adapter: WebhookAdapter) => editing?.kind === "edit"
    ? baseAdapters.map((existing) => (existing.name === editing.name ? adapter : existing))
    : [...baseAdapters, adapter]

  type AdapterVersion = { config: CorrelationConfig; revision: string; loaded_at: string }

  /** Saves the adapters; throws the controller's refusal. */
  const persist = async (version: AdapterVersion, next: WebhookAdapter[], warning?: string) => {
    if (!version.revision || doc.unsupported) return { saved: false, conflict: false }
    const nextConfig = { ...version.config, webhook_adapters: next }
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

        toast.success("Webhook adapters saved")
        setOpen(null)

        return { saved: true }
      },
    })

    return { saved, conflict }
  }

  const handleDelete = async (name: string) => {
    const version = data

    if (!version?.revision || doc.unsupported) return
    const baseConfig = version.config
    opener.current = document.activeElement

    try {
      const outcome = await persist(
        { config: baseConfig, revision: version.revision, loaded_at: version.loaded_at },
        (baseConfig.webhook_adapters ?? []).filter((adapter) => adapter.name !== name),
        `This will disable the /v1/signals/webhook/${name} endpoint. Existing events are unaffected. You can re-add it later.`,
      )

      if (!outcome.saved && (outcome.conflict || dataRef.current?.revision !== version.revision)) {
        toast.warning(`The configuration changed while you were confirming. Check "${name}" before you remove it.`)
      }
    } catch (e) {
      const error = e instanceof Error ? e : new Error("Failed to save")

      if (requestOutcomeUnknown(error)) {
        toast.warning(`The controller did not confirm the removal, but the configuration changed. Check whether "${name}" is still there.`)
      } else if (error.message === REVIEW_REVISION_CHANGED_MESSAGE) {
        toast.warning(`The configuration changed while you were confirming. Check "${name}" before you remove it.`)
      } else {
        toast.error("Failed to save", { description: serverErrors(error).join(" ") })
      }
    }
  }

  const handleLoad = () => {
    if (open?.kind === "edit" && !doc.newer?.config.webhook_adapters?.some((adapter) => adapter.name === open.name)) {
      toast.warning(`Adapter "${open.name}" was removed in the newer version.`)
      close()
    } else doc.start()
  }

  if (isLoading && !error) {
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

  if (error && !data) {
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
            onClick={() => show("add")}
            disabled={locked}
          >
            <Plus className="h-3 w-3 mr-1" /> Add adapter
          </Button>
        )}
      </CardHeader>
      <CardContent className="space-y-2">
        {isAdmin && locked ? <p className="text-xs text-muted-foreground">Save or cancel the correlation settings before you change adapters.</p> : null}
        {open ? null : <SavedUnread draft={doc} />}
        {!editing && !review.open ? <p role="status" className="text-xs text-muted-foreground">{review.notice}</p> : null}
        {!editing && !review.open && base ? (
          <CorrelationAlerts draft={doc} mine={base} onLoad={handleLoad} />
        ) : null}
        {review.dialog}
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
                locked={locked}
                onEdit={() => show("edit", a.name)}
                onDelete={() => { void handleDelete(a.name) }}
              />
            ))}
          </div>
        )}
      </CardContent>

      {editing && base ? (
        <AdapterDialog
          key={`${editing.name}:${doc.base?.revision}`}
          onClose={close}
          onCloseAutoFocus={returnFocus}
          initial={baseAdapters.find((adapter) => adapter.name === editing.name) ?? newAdapter()}
          existingNames={baseAdapters.map((adapter) => adapter.name)}
          isNew={editing.kind === "add"}
          busy={doc.busy}
          saveBlocked={doc.saveBlocked}
          notice={review.notice}
          onEdit={review.close}
          onSubmit={async (adapter) => (await persist(
            { config: base, revision: doc.base?.revision ?? "", loaded_at: doc.base?.loaded_at ?? "" },
            withAdapter(adapter),
          )).saved}
          alerts={(adapter) => (
            <CorrelationAlerts draft={doc} mine={{ ...base, webhook_adapters: withAdapter(adapter) }} onLoad={handleLoad} />
          )}
        />
      ) : null}

    </Card>
  )
}

function AdapterRow({
  adapter,
  canEdit,
  locked,
  onEdit,
  onDelete,
}: {
  adapter: WebhookAdapter
  canEdit: boolean
  locked: boolean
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
            disabled={locked}
          >
            <Pencil className="h-3 w-3" />
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-7 w-7 p-0 text-destructive hover:text-destructive"
            aria-label="Remove adapter"
            onClick={onDelete}
            disabled={locked}
          >
            <Trash2 className="h-3 w-3" />
          </Button>
        </div>
      )}
    </div>
  )
}

function AdapterDialog({
  onClose,
  onCloseAutoFocus,
  initial,
  existingNames,
  isNew,
  busy,
  saveBlocked,
  onEdit,
  notice,
  onSubmit,
  alerts,
}: {
  onClose: () => void
  onCloseAutoFocus: (event: Event) => void
  initial: WebhookAdapter
  existingNames: string[]
  isNew: boolean
  busy: boolean
  saveBlocked: boolean
  onEdit?: () => void
  notice?: string | null
  onSubmit: (a: WebhookAdapter) => Promise<boolean | void>
  alerts: (a: WebhookAdapter) => ReactNode
}) {
  const id = useId()
  const [form, setForm] = useState<WebhookAdapter>(initial)

  const editForm = (next: WebhookAdapter) => {
    onEdit?.()
    setForm(next)
  }

  const [refused, setRefused] = useState<string[]>([])
  const errors = validateAdapter(form, existingNames, isNew)
  const auth = form.auth
  const dirty = JSON.stringify(form) !== JSON.stringify(initial)
  useUnsavedChanges(dirty)

  const handleSave = async () => {
    setRefused([])

    try {
      await onSubmit(form)
    } catch (e) {
      // A refused save keeps the editor open with the controller's reasons.
      setRefused(e instanceof Error ? serverErrors(e) : ["Failed to update webhook adapters"])
    }
  }

  const requestClose = () => {
    if (!busy && (!dirty || confirmDiscard())) onClose()
  }

  return (
    <Dialog open onOpenChange={(next) => { if (!next) requestClose() }}>
      <DialogContent onCloseAutoFocus={onCloseAutoFocus} className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="text-sm">
            {isNew ? "New webhook adapter" : `Edit ${initial.name}`}
          </DialogTitle>
        </DialogHeader>

        {notice ? <p role="status" className="text-xs text-muted-foreground">{notice}</p> : null}
        {alerts(form)}

        <fieldset disabled={busy} className="min-w-0 space-y-4 text-xs disabled:pointer-events-none">
          <Field
            label="Name"
            hint="URL path segment and the adapter's source: lowercase letters, digits and hyphens, starting with a letter or digit"
            value={form.name}
            onChange={(v) => editForm({ ...form, name: v })}
            disabled={!isNew}
            error={
              !NAME_PATTERN.test(form.name) ? "Must match ^[a-z0-9][a-z0-9-]{0,63}$" : undefined
            }
          />

          <Field
            label="Description"
            value={form.description}
            onChange={(v) => editForm({ ...form, description: v })}
          />

          <div className="flex items-center gap-2">
            <input
              id={`${id}-enabled`}
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => editForm({ ...form, enabled: e.target.checked })}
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
                if (v === "hmac" || v === "bearer" || v === "none") editForm({ ...form, auth: defaultAuth(v) })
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
                  value={auth.secret_env ?? ""}
                  onChange={(v) =>
                    editForm({
                      ...form,
                      auth: { ...auth, secret_env: v },
                    })
                  }
                />
                <Field
                  label="Header"
                  value={auth.header}
                  onChange={(v) =>
                    editForm({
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
              onChange={(fields) => editForm({ ...form, fields })}
            />
          </div>

          <div className="border-t pt-3">
            <div className="text-xs font-medium mb-2">Advanced</div>
            <Field
              label="root_path"
              hint='Optional; iterate a JSON array (e.g. "$.alerts[*]")'
              value={form.root_path ?? ""}
              onChange={(v) => editForm({ ...form, root_path: v || null })}
            />
            <Field
              label="default_vector"
              hint="Fallback when vector field is missing or not in vector_map"
              value={form.default_vector ?? ""}
              onChange={(v) => editForm({ ...form, default_vector: v || null })}
            />
            <Field
              label="confidence_scale"
              hint="Divisor (e.g. 100 for 0-100 scales)"
              value={form.confidence_scale?.toString() ?? ""}
              onChange={(v) => {
                const n = v === "" ? null : Number(v)
                editForm({ ...form, confidence_scale: Number.isNaN(n) ? null : n })
              }}
            />
            <Field
              label="source_id_prefix"
              hint='Prefix for extracted source_id (e.g. "radware-")'
              value={form.source_id_prefix ?? ""}
              onChange={(v) => editForm({ ...form, source_id_prefix: v || null })}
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
                  editForm({ ...form, vector_map: textToVectorMap(e.target.value) })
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
        </fieldset>

        <DialogFooter>
          <Button
            variant="outline"
            size="sm"
            onClick={requestClose}
            disabled={busy}
          >
            Cancel
          </Button>
          <Button
            size="sm"
            onClick={handleSave}
            disabled={errors.length > 0 || busy || saveBlocked}
          >
            {busy ? (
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

  if (adapter.auth.type === "hmac" && !adapter.auth.secret_env) {
    errors.push("auth.secret_env is required for HMAC")
  } else if (adapter.auth.type === "hmac" && !isSecretEnv(adapter.auth.secret_env)) {
    errors.push(`auth.secret_env must be ${SECRET_ENV_PREFIX} followed by one or more of A-Z, 0-9 or _`)
  }

  // The controller skips this check for a disabled adapter until it is enabled.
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
