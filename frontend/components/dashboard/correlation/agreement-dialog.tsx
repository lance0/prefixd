"use client"

import { useState } from "react"
import { Users } from "lucide-react"
import { Statement } from "@/components/dashboard/details"
import { Choice, More } from "@/components/dashboard/form-parts"
import type { CorrelationConfig } from "@/lib/api"
import { agreementWords, shownNumber, weightWords } from "@/lib/detectors"
import { secondsWords } from "@/lib/playbook-words"
import { EditorDialog, TextField, type EditorProps, type FieldPatterns } from "./editor-dialog"

const WAYS = [
  { value: "on", label: "Detectors must agree", sentence: "Reports of one attack count together." },
  { value: "off", label: "One report is enough", sentence: "Correlation is off." },
] as const

const PATTERNS: FieldPatterns = [
  [/^window_seconds\b/, "window"], [/^min_sources\b/, "min"], [/^confidence_threshold\b/, "threshold"],
  [/^default_weight\b/, "weight"], [/^confidence_decay_half_life_seconds\b/, "halfLife"],
]

/** The settings for all detectors together. The numbers are kept as they are typed. */
export function AgreementDialog({ config, ...editor }: EditorProps<CorrelationConfig> & { config: CorrelationConfig }) {
  const [begin] = useState(() => ({
    enabled: config.enabled,
    window: String(config.window_seconds),
    min: String(config.min_sources),
    threshold: String(shownNumber(config.confidence_threshold * 100)),
    weight: String(shownNumber(config.default_weight)),
    halfLife: config.confidence_decay_half_life_seconds ? String(config.confidence_decay_half_life_seconds) : "",
  }))

  const [form, setForm] = useState(begin)
  const set = (changed: Partial<typeof form>) => setForm((now) => ({ ...now, ...changed }))
  // What was not typed goes back exactly as it came.
  const numberOf = (field: "window" | "min" | "threshold" | "weight", saved: number, scale = 1) => (form[field] === begin[field] ? saved : form[field].trim() === "" ? Number.NaN : shownNumber(Number(form[field]) / scale))

  const draft: CorrelationConfig = {
    ...config,
    enabled: form.enabled,
    window_seconds: numberOf("window", config.window_seconds),
    min_sources: numberOf("min", config.min_sources),
    confidence_threshold: numberOf("threshold", config.confidence_threshold, 100),
    default_weight: numberOf("weight", config.default_weight),
    ...(form.halfLife === begin.halfLife ? null : { confidence_decay_half_life_seconds: Number(form.halfLife || 0) }),
  }

  const errors = validateAgreement(draft)
  const words = errors.length === 0 ? agreementWords(draft) : null

  return (
    <EditorDialog {...editor} title="When detectors agree" draft={draft} typed={JSON.stringify(form)} errors={errors} patterns={PATTERNS}>
      {(errorOf) => (
        <>
          <Choice legend="Before there is a rule" value={form.enabled ? "on" : "off"} options={WAYS} disabled={editor.busy} onChange={(way) => set({ enabled: way === "on" })} />
          <div className="grid gap-3.5 @md:grid-cols-3">
            <TextField label="Detectors" number value={form.min} error={errorOf("min")} help="How many must agree" onChange={(min) => set({ min })} />
            <TextField label="Confidence" number unit="%" value={form.threshold} error={errorOf("threshold")} help="All of them together" onChange={(threshold) => set({ threshold })} />
            <TextField label="Time (seconds)" number value={form.window} error={errorOf("window")} help={Number(form.window) >= 1 ? `${secondsWords(Number(form.window))} from the first report` : "From the first report"} onChange={(window) => set({ window })} />
          </div>
          <div role="status" className="rounded-lg bg-muted/60 p-3">
            {words ? <Statement icon={<Users aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-muted-foreground" />} lead={words.lead} rest={words.rest.join(" ")} /> : <p className="text-muted-foreground">Correct the numbers to see what they mean.</p>}
          </div>
          <More title="Older reports and unknown detectors" set={[...(form.halfLife && form.halfLife !== "0" ? [`half after ${secondsWords(Number(form.halfLife))}`] : []), ...(form.weight === "1" ? [] : [`weight ${form.weight}`])].join(", ")} hasError={errors.length > 0 && Boolean(errorOf("weight") ?? errorOf("halfLife"))}>
            <TextField label="Half-life (seconds)" number value={form.halfLife} error={errorOf("halfLife")} help="After this time a report counts half as much. Empty: its age does not matter." onChange={(halfLife) => set({ halfLife })} />
            <TextField label="Weight without settings" number value={form.weight} error={errorOf("weight")} help={`How much a detector counts that is not set up. Now: ${Number(form.weight) >= 0 && form.weight ? weightWords(Number(form.weight)).toLowerCase() : "not known"}.`} onChange={(weight) => set({ weight })} />
          </More>
        </>
      )}
    </EditorDialog>
  )
}

/** The rules of the controller, so that an error shows before anything is sent. */
export function validateAgreement(config: CorrelationConfig): string[] {
  const { window_seconds: window, min_sources: min, confidence_threshold: threshold, default_weight: weight, confidence_decay_half_life_seconds: halfLife = 0 } = config
  const isWhole = (value: number, least: number) => Number.isInteger(value) && value >= least

  return [
    ...(isWhole(window, 1) ? [] : ["window_seconds must be a whole number of 1 or more"]),
    ...(isWhole(min, 1) ? [] : ["min_sources must be a whole number of 1 or more"]),
    ...(threshold >= 0 && threshold <= 1 ? [] : ["confidence_threshold must be between 0% and 100%"]),
    ...(Number.isFinite(weight) && weight >= 0 ? [] : ["default_weight must be 0 or more"]),
    ...(!isWhole(halfLife, 0) ? ["confidence_decay_half_life_seconds must be a whole number"]
      : isWhole(window, 1) && halfLife > window * 10 ? [`confidence_decay_half_life_seconds must be at most 10 times the time window, ${window * 10}`] : []),
  ]
}
