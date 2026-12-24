"use client"

import { useId, useState } from "react"
import { Field, More } from "@/components/dashboard/form-parts"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Textarea } from "@/components/ui/textarea"
import type { WebhookAdapter, WebhookAuth, WebhookFieldMap } from "@/lib/api"
import { shownNumber } from "@/lib/detectors"
import { isSecretEnv, SECRET_ENV_PREFIX } from "./correlation-alerts"
import { EditorDialog, TextField, type EditorProps, type FieldPatterns } from "./editor-dialog"

// The adapter name is its source, so it follows the token source rule without underscores.
const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/

const PATTERNS: FieldPatterns = [
  [/^name\b|^duplicate name\b/, "name"], [/^auth\.secret_env\b/, "secret"], [/^auth\.header\b/, "header"], [/^auth\b/, "auth"],
  [/^fields\.victim_ip\b/, "victim_ip"], [/^(fields\.source_id\b|an HMAC adapter)/, "source_id"], [/^confidence_scale\b/, "scale"], [/^root_path\b/, "root"],
  [/^source_id_prefix\b/, "prefix"], [/^(vector_map|default_vector)\b/, "vectors"],
]

type FieldKey = keyof WebhookFieldMap
interface MappedField { key: FieldKey; label: string; example: string }

const USUAL: MappedField[] = [
  { key: "victim_ip", label: "Address under attack", example: "$.target.ip" },
  { key: "vector", label: "Kind of attack", example: "$.alert_type" },
  { key: "bps", label: "Bits per second", example: "$.traffic.bps" },
  { key: "pps", label: "Packets per second", example: "$.traffic.pps" },
]

const OTHERS: (MappedField & { help?: string })[] = [
  { key: "confidence", label: "Confidence", example: "$.score" },
  { key: "timestamp", label: "Time", example: "$.started_at", help: "As RFC 3339." },
  { key: "source_id", label: "ID of the report", example: "$.id", help: "Finds a report that comes twice. Required on an HMAC adapter that maps action or is named in blackhole.detector_sources or guardrails.detector_prefix_sources." },
  { key: "action", label: "Start or end", example: "$.action", help: "The value must be ban or unban." },
  { key: "top_dst_ports", label: "Destination ports", example: "$.ports" },
  { key: "top_src_ports", label: "UDP source ports", example: "$.source_ports" },
]

const AUTH_HELP: Record<WebhookAuth["type"], string> = {
  bearer: "The sender presents an API token for ingest that is bound to this name.",
  none: "Anyone who can reach the controller could post as this detector, so the controller refuses it unless authentication is off.",
  hmac: "The sender signs each message with the secret.",
}

interface WebhookDialogProps extends EditorProps<WebhookAdapter> {
  /** What is saved, or null for a new one. */
  saved: WebhookAdapter | null
  /** The names of the other ones. */
  existing: string[]
}

/** A way in for a detector that posts messages of its own shape. */
export function WebhookDialog({ saved, existing, ...editor }: WebhookDialogProps) {
  const id = useId()
  const [form, setForm] = useState<WebhookAdapter>(() => saved ?? NEW_WEBHOOK)
  // Kept as typed: half a line or half a number has no value yet.
  const [beginScale] = useState(form.confidence_scale == null ? "" : String(shownNumber(form.confidence_scale)))
  const [scale, setScale] = useState(beginScale)
  const [beginMap] = useState(() => vectorMapToText(form.vector_map))
  const [map, setMap] = useState(beginMap)
  const set = (changed: Partial<WebhookAdapter>) => setForm((now) => ({ ...now, ...changed }))
  const { auth, fields } = form

  const draft: WebhookAdapter = {
    ...form,
    ...(scale === beginScale ? null : { confidence_scale: scale.trim() === "" ? null : Number(scale) }),
    ...(map === beginMap ? null : { vector_map: textToVectorMap(map) }),
  }

  const needed = [
    ...(form.name ? [] : ["a name"]),
    ...(auth.type === "hmac" && !auth.secret_env ? ["the variable of the secret"] : []),
    ...(fields.victim_ip ? [] : ["where the address is"]),
  ]

  // What is only missing is named below the form and is not an error yet.
  const errors = validateAdapter(draft, existing, saved === null).filter((error) => !(
    (!form.name && error.startsWith("name must")) || /^(fields\.victim_ip is|auth\.secret_env is) required/.test(error)))

  const mapField = (key: FieldKey, value: string) => set({ fields: key === "victim_ip" ? { ...fields, victim_ip: value } : { ...fields, [key]: value || null } })

  return (
    <EditorDialog
      {...editor}
      title={saved ? `Edit webhook ${saved.name}` : "Add a webhook"}
      description={saved ? undefined : "For a detector that posts JSON of its own shape. prefixd reads the values from it."}
      draft={draft}
      typed={JSON.stringify([form, scale, map])}
      errors={errors}
      needed={needed}
      prefix={`webhook_adapter '${form.name}': `}
      patterns={PATTERNS}
      saveLabel={saved ? "Save" : "Add"}
    >
      {(errorOf) => (
        <>
          {saved ? null : <TextField label="Name" mono value={form.name} error={errorOf("name")} help={`Its reports get this name, and it posts to /v1/signals/webhook/${NAME_PATTERN.test(form.name) ? form.name : "name"}.`} onChange={(value) => set({ name: value })} />}
          <TextField label="Description" value={form.description} onChange={(description) => set({ description })} />
          <div className="flex items-start gap-2.5">
            <Checkbox id={`${id}-enabled`} className="mt-0.5" checked={form.enabled} disabled={editor.busy} onCheckedChange={(checked) => set({ enabled: checked === true })} />
            <div><Label htmlFor={`${id}-enabled`}>On</Label><p className="text-xs text-muted-foreground">Off: the controller refuses its messages and keeps the settings.</p></div>
          </div>
          <Field inDialog id={`${id}-auth`} label="How the sender proves who it is" help={AUTH_HELP[auth.type]} error={errorOf("auth")}>
            <NativeSelect
              id={`${id}-auth`}
              className="w-full"
              aria-describedby={`${id}-auth-help`}
              value={auth.type}
              onChange={({ target: { value } }) => { if (value === "hmac" || value === "bearer" || value === "none") set({ auth: defaultAuth(value) }) }}
            >
              <NativeSelectOption value="hmac">Signature (HMAC-SHA256)</NativeSelectOption>
              <NativeSelectOption value="bearer">API token</NativeSelectOption>
              <NativeSelectOption value="none">Nothing (only with http.auth.mode none)</NativeSelectOption>
            </NativeSelect>
          </Field>
          {auth.type === "hmac" ? (
            <div className="grid gap-3.5">
              <TextField label="Secret variable" mono value={auth.secret_env ?? ""} error={errorOf("secret")} help={`An environment variable of the controller starting with ${SECRET_ENV_PREFIX}, holding at least 32 bytes. Only its name is saved here.`} onChange={(value) => set({ auth: { ...auth, secret_env: value } })} />
              <TextField label="Header with the signature" mono value={auth.header} error={errorOf("header")} onChange={(header) => set({ auth: { ...auth, header } })} />
            </div>
          ) : null}
          <fieldset className="space-y-3.5 border-t pt-3">
            <legend className="float-left mb-1 font-medium">Where the values are</legend>
            <p className="clear-both text-xs text-muted-foreground">As JSONPath. Only the address is required.</p>
            <div className="grid gap-3.5 @md:grid-cols-2">
              {USUAL.map(({ key, label, example }) => <TextField key={key} label={label} code={key} mono value={fields[key] ?? ""} error={errorOf(key)} help={`For example ${example}`} onChange={(value) => mapField(key, value)} />)}
            </div>
          </fieldset>
          <More title="Other values" set={OTHERS.flatMap(({ key, label }) => (fields[key] ? [label.toLowerCase()] : [])).join(", ")} hasError={errorOf("source_id") !== undefined}>
            <div className="grid gap-3.5 @md:grid-cols-2">
              {OTHERS.map(({ key, label, example, help }) => <TextField key={key} label={label} code={key} mono value={fields[key] ?? ""} error={errorOf(key)} help={help ?? `For example ${example}`} onChange={(value) => mapField(key, value)} />)}
            </div>
          </More>
          <More title="Names of attacks" set={[map.trim() ? `${Object.keys(draft.vector_map ?? {}).length} translated` : "", form.default_vector ? `else ${form.default_vector}` : ""].filter(Boolean).join(", ")} hasError={errorOf("vectors") !== undefined}>
            <Field inDialog id={`${id}-map`} label={<>Translate <span className="font-mono text-xs font-normal text-muted-foreground">vector_map</span></>} help="One per line: its name=the name in prefixd" error={errorOf("vectors")}>
              <Textarea id={`${id}-map`} aria-describedby={`${id}-map-help`} spellCheck={false} className="h-20 font-mono text-[0.8125rem]" value={map} placeholder={"UDP_FLOOD=udp_flood\nSYN_FLOOD=syn_flood"} onChange={(event) => setMap(event.target.value)} />
            </Field>
            <TextField label="If the kind is missing or has no translation" code="default_vector" mono value={form.default_vector ?? ""} help="For example unknown" onChange={(value) => set({ default_vector: value || null })} />
          </More>
          <More title="Shape of the message" set={[form.root_path ? "several reports" : "", scale ? `confidence of ${scale}` : "", form.source_id_prefix ? "prefix" : ""].filter(Boolean).join(", ")} hasError={["root", "scale", "prefix"].some((field) => errorOf(field) !== undefined)}>
            <TextField label="List of reports in one message" code="root_path" mono value={form.root_path ?? ""} error={errorOf("root")} help="For example $.alerts[*]. Empty: a message is one report." onChange={(value) => set({ root_path: value || null })} />
            <TextField label="Highest confidence it sends" code="confidence_scale" number value={scale} error={errorOf("scale")} help="100 when it counts from 0 to 100. Empty: from 0 to 1." onChange={setScale} />
            <TextField label="Before each ID" code="source_id_prefix" mono value={form.source_id_prefix ?? ""} error={errorOf("prefix")} help="For example radware-" onChange={(value) => set({ source_id_prefix: value || null })} />
          </More>
        </>
      )}
    </EditorDialog>
  )
}

const NEW_WEBHOOK: WebhookAdapter = {
  name: "",
  description: "",
  enabled: true,
  auth: { type: "hmac", secret_env: "", header: "X-Signature-SHA256", algorithm: "sha256" },
  root_path: null,
  fields: { victim_ip: "$.victim_ip", vector: null, timestamp: null, bps: null, pps: null, confidence: null, source_id: null, top_dst_ports: null, top_src_ports: null, action: null },
  vector_map: {},
  default_vector: null,
  confidence_scale: null,
  source_id_prefix: null,
}

function defaultAuth(type: WebhookAuth["type"]): WebhookAuth {
  return type === "hmac" ? NEW_WEBHOOK.auth : { type }
}

const vectorMapToText = (map: Record<string, string> = {}) => Object.entries(map).map(([key, value]) => `${key}=${value}`).join("\n")

function textToVectorMap(text: string): Record<string, string> {
  return Object.fromEntries(text.split("\n").flatMap((line) => {
    const [key, ...rest] = line.split("=")
    const [from, to] = [key.trim(), rest.join("=").trim()]

    return from && to && !from.startsWith("#") ? [[from, to]] : []
  }))
}

/** The rules of the controller, so that an error shows before anything is sent. */
export function validateAdapter(adapter: WebhookAdapter, existingNames: string[], isNew: boolean): string[] {
  const errors: string[] = []
  const { auth, fields, confidence_scale: scale } = adapter

  if (!NAME_PATTERN.test(adapter.name)) errors.push("name must match ^[a-z0-9][a-z0-9-]{0,63}$")

  if (isNew && existingNames.includes(adapter.name)) errors.push(`name '${adapter.name}' is already in use`)

  if (!fields.victim_ip) errors.push("fields.victim_ip is required")

  if (auth.type === "hmac" && !auth.secret_env) errors.push("auth.secret_env is required for HMAC")
  else if (auth.type === "hmac" && !isSecretEnv(auth.secret_env)) errors.push(`auth.secret_env must be ${SECRET_ENV_PREFIX} followed by one or more of A-Z, 0-9 or _`)

  // The controller skips this check for a disabled adapter until it is enabled.
  if (adapter.enabled && auth.type === "hmac" && fields.action && !fields.source_id) {
    errors.push("fields.source_id is required when an HMAC adapter maps fields.action, so a replayed signed unban is recognized")
  }

  if (scale != null && !(scale > 0)) errors.push("confidence_scale must be > 0")

  return errors
}
