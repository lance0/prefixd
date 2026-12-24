"use client"

import { useId, useState } from "react"
import { Choice, Field, FieldError } from "@/components/dashboard/form-parts"
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { useHealth } from "@/hooks/use-api"
import type { MatchDimension, SourceConfig, SourceMode } from "@/lib/api"
import { DIMENSIONS, shownNumber, weightWords } from "@/lib/detectors"
import { EditorDialog, TextField, type EditorProps, type FieldPatterns } from "./editor-dialog"

const ROLES = [
  { value: "primary", label: "Can start a rule", sentence: "It reports attacks on an address." },
  { value: "corroborating", label: "Only confirms others", sentence: "It never starts a rule." },
] as const

const PATTERNS: FieldPatterns = [
  [/^(Source name|name|heartbeat watch source name)\b/, "name"], [/^weight\b/i, "weight"],
  [/^(match_dimensions|Corroborating sources|mode)\b/, "dimensions"], [/^heartbeat_interval_seconds\b/, "gap"],
  [/^heartbeat_traffic\b/, "traffic"], [/^[Hh]eartbeat watch needs\b/, "heartbeat"],
]
const KINDS = new Set(["detector", "telemetry", "manual"])
const ALL_DIMENSIONS: MatchDimension[] = ["customer_id", "pop", "service_id", "interface"]
const HEARTBEAT_MIN_SECONDS = 60
const HEARTBEAT_MAX_SECONDS = 86_400
const TOKEN_SOURCE_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/

export interface SourceDraft { name: string; settings: SourceConfig }

interface SourceDialogProps extends EditorProps<SourceDraft> {
  name: string
  /** What is saved for it, or nothing. */
  saved: SourceConfig | undefined
  defaultWeight: number
  existing: string[]
}

/** How prefixd takes the reports of one detector. */
export function SourceDialog({ name: known, saved, defaultWeight, existing, ...editor }: SourceDialogProps) {
  const id = useId()
  const { data: health } = useHealth()
  const [name, setName] = useState(known)
  const [begin] = useState(String(shownNumber(saved?.weight ?? defaultWeight)))
  const [weight, setWeight] = useState(begin)
  const [type, setType] = useState(saved?.type || "detector")
  const [mode, setMode] = useState<SourceMode>(saved?.mode ?? "primary")
  const [dimensions, setDimensions] = useState<MatchDimension[]>(saved?.match_dimensions ?? [])
  const [tellsEnd, setTellsEnd] = useState(saved?.reports_end === true)
  const beginGap = saved?.heartbeat_interval_seconds === undefined ? "" : String(saved.heartbeat_interval_seconds)
  const [gap, setGapValue] = useState(beginGap)
  const [traffic, setTraffic] = useState(saved?.heartbeat_traffic === true)
  const isConfirming = mode === "corroborating"
  const own = name.trim()
  const heartbeatGap = gap.trim() === "" ? undefined : Number(gap)
  const heartbeatTraffic = heartbeatGap === undefined
    ? (gap === beginGap ? saved?.heartbeat_traffic : undefined)
    : traffic ? true : saved?.heartbeat_traffic === true ? false : saved?.heartbeat_traffic
  const setGap = (value: string) => {
    setGapValue(value)
    if (value.trim() === "") setTraffic(false)
  }
  const settings: SourceConfig = {
    ...saved,
    weight: weight === begin ? saved?.weight ?? defaultWeight : weight.trim() === "" ? Number.NaN : Number(weight),
    type,
    confidence_mapping: saved?.confidence_mapping ?? {},
    mode,
    match_dimensions: isConfirming ? dimensions : [],
    // A detector that only confirms others cannot have it.
    reports_end: isConfirming ? undefined : tellsEnd === (saved?.reports_end === true) ? saved?.reports_end : tellsEnd,
    heartbeat_interval_seconds: heartbeatGap,
    heartbeat_traffic: heartbeatTraffic,
  }

  const needed = [...(own ? [] : ["a name"]), ...(isConfirming && dimensions.length === 0 ? ["what it matches by"] : [])]
  const isTaken = known === "" && existing.includes(own)

  const errors = isTaken ? [`name "${own}" already has settings. Edit those instead.`]
    : needed.length > 0 ? [] : validateSourceConfig(own, settings, health?.auth_mode)

  return (
    <EditorDialog
      {...editor}
      title={saved ? `Edit ${known}` : known ? `Set up ${known}` : "Add a detector"}
      description={saved ? undefined : "For one that sends its reports itself, like FastNetMon or a script. prefixd takes them also without settings."}
      draft={{ name: own, settings }}
      typed={JSON.stringify([name, weight, type, mode, dimensions, tellsEnd, gap, traffic])}
      errors={errors}
      needed={needed}
      prefix={`source '${own}': `}
      patterns={PATTERNS}
      saveLabel={saved ? "Save" : "Add"}
    >
      {(errorOf) => (
        <>
          {known ? null : <TextField label="Name" mono value={name} error={errorOf("name")} help="Exactly as its reports name their source, for example fastnetmon." onChange={setName} />}
          <Choice legend="What it can do" value={mode} options={ROLES} disabled={editor.busy} onChange={setMode} />
          {isConfirming ? (
            <fieldset aria-describedby={`${id}-dimensions-help${errorOf("dimensions") ? ` ${id}-dimensions-error` : ""}`}>
              <legend className="mb-1.5 font-medium">It confirms an attack on the same</legend>
              <div className="flex flex-wrap gap-x-5 gap-y-2">
                {ALL_DIMENSIONS.map((dimension) => (
                  <div key={dimension} className="flex items-center gap-2">
                    <Checkbox
                      id={`${id}-${dimension}`}
                      checked={dimensions.includes(dimension)}
                      disabled={editor.busy}
                      onCheckedChange={(checked) => setDimensions((now) => (checked ? [...now, dimension] : now.filter((other) => other !== dimension)))}
                    />
                    <Label htmlFor={`${id}-${dimension}`} className="font-normal">{DIMENSIONS[dimension]}</Label>
                  </div>
                ))}
              </div>
              <p id={`${id}-dimensions-help`} className="mt-1.5 text-xs text-muted-foreground">One of them is enough. Its reports must say at least one.</p>
              <FieldError inDialog id={`${id}-dimensions`} message={errorOf("dimensions")} />
            </fieldset>
          ) : (
            <div>
              <div className="flex items-center gap-2">
                <Checkbox id={`${id}-end`} aria-describedby={`${id}-end-help`} checked={tellsEnd} disabled={editor.busy} onCheckedChange={setTellsEnd} />
                <Label htmlFor={`${id}-end`} className="font-normal">Tells when an attack ends</Label>
              </div>
              <p id={`${id}-end-help`} className="mt-1.5 text-xs text-muted-foreground">prefixd then shows an attack as open until its end, extends its FlowSpec rules up to their limits, and warns when it has no rule.</p>
            </div>
          )}
          <fieldset aria-describedby={`${id}-heartbeat-help`} className="space-y-3.5 border-t pt-3">
            <legend className="float-left mb-1 font-medium">Heartbeat</legend>
            <p id={`${id}-heartbeat-help`} className="clear-both text-xs text-pretty text-muted-foreground">Opens an incident when a detector stops calling in. This never changes rules.</p>
            {known ? <FieldError inDialog id={`${id}-watch-name`} message={errorOf("name")} /> : null}
            <div className="grid gap-3.5 @md:grid-cols-2">
              <TextField label="Longest gap (seconds)" number value={gap} error={errorOf("gap")} help="Allow 60 to 86400 seconds between beats. Leave blank to turn off the watch." onChange={setGap} />
              <div>
                <div className="flex items-center gap-2">
                  <Checkbox id={`${id}-traffic`} aria-describedby={`${id}-traffic-help${errorOf("traffic") ? ` ${id}-traffic-error` : ""}`} aria-invalid={errorOf("traffic") !== undefined} checked={traffic} disabled={editor.busy || gap.trim() === ""} onCheckedChange={(checked) => setTraffic(Boolean(checked))} />
                  <Label htmlFor={`${id}-traffic`} className="font-normal">Expects traffic counters</Label>
                </div>
                <p id={`${id}-traffic-help`} className="mt-1.5 text-xs text-pretty text-muted-foreground">Opens an incident if counters stop advancing for the same interval. Leave off for quiet links.</p>
                <FieldError inDialog id={`${id}-traffic`} message={errorOf("traffic")} />
              </div>
            </div>
            <FieldError inDialog id={`${id}-heartbeat`} message={errorOf("heartbeat")} />
          </fieldset>
          <div className="grid gap-3.5 @md:grid-cols-2">
            <TextField label="Weight" number value={weight} error={errorOf("weight")} help={`Its confidence counts: ${settings.weight >= 0 ? weightWords(settings.weight).toLowerCase() : "not known"}. 1 is in full, 0.5 is half.`} onChange={setWeight} />
            <Field inDialog id={`${id}-type`} label="Kind" help="Only a word for people.">
              <NativeSelect id={`${id}-type`} className="w-full" aria-describedby={`${id}-type-help`} value={type} onChange={(event) => setType(event.target.value)}>
                {KINDS.has(type) ? null : <NativeSelectOption value={type}>{type}</NativeSelectOption>}
                <NativeSelectOption value="detector">Detector</NativeSelectOption>
                <NativeSelectOption value="telemetry">Telemetry</NativeSelectOption>
                <NativeSelectOption value="manual">Manual</NativeSelectOption>
              </NativeSelect>
            </Field>
          </div>
        </>
      )}
    </EditorDialog>
  )
}

/** The rules of the controller, so that an error shows before anything is sent. */
export function validateSourceConfig(name: string, { weight, mode = "primary", match_dimensions: dimensions = [], heartbeat_interval_seconds: gap, heartbeat_traffic: traffic }: SourceConfig, authMode?: string): string[] {
  const watching = gap !== undefined || traffic === true
  const validGap = gap === undefined || (Number.isInteger(gap) && gap >= HEARTBEAT_MIN_SECONDS && gap <= HEARTBEAT_MAX_SECONDS)

  return [
    ...(name.trim() ? [] : ["Source name is required"]),
    ...(Number.isFinite(weight) && weight >= 0 ? [] : ["Weight must be a non-negative number"]),
    ...(mode === "primary" && dimensions.length > 0 ? ["match_dimensions is only valid for mode=corroborating — clear it or switch modes"] : []),
    ...(mode === "corroborating" && dimensions.length === 0 ? ["Corroborating sources require at least one match_dimension"] : []),
    ...(validGap ? [] : [`heartbeat_interval_seconds must be a whole number from ${HEARTBEAT_MIN_SECONDS} to ${HEARTBEAT_MAX_SECONDS} seconds`]),
    ...(traffic === true && gap === undefined ? ["heartbeat_traffic requires heartbeat_interval_seconds"] : []),
    ...(watching && !TOKEN_SOURCE_PATTERN.test(name.trim()) ? ["heartbeat watch source name must match ^[a-z0-9][a-z0-9_-]{0,63}$, the token source pattern"] : []),
    ...(watching && authMode !== undefined && authMode !== "credentials" ? [`Heartbeat watch needs http.auth.mode credentials; mode ${authMode} supplies no detector identity`] : []),
  ]
}
