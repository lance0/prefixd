"use client"

import { useEffect, useEffectEvent, useId, useState, type ReactNode } from "react"
import { Loader2 } from "lucide-react"
import { FieldError } from "@/components/dashboard/form-parts"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { confirmDiscard, useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { serverErrors } from "@/lib/api"

/** What a dialog needs from the editor of the detectors. */
export interface EditorProps<T> {
  busy: boolean
  saveBlocked: boolean
  notice: string | null
  /** Conflicts between this draft and the controller. */
  alerts: (draft: T) => ReactNode
  /** Saves the draft; throws the refusal of the controller. */
  onSave: (draft: T) => Promise<boolean>
  /** A changed draft ends the review of the old one. */
  onChange: () => void
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

/** A message that starts like this belongs to the field. */
export type FieldPatterns = readonly (readonly [RegExp, string])[]

/** Splits messages into those of a field and the rest. `prefix` is how the controller names what is edited. */
export function splitErrors(messages: string[], prefix: string, patterns: FieldPatterns): { byField: Map<string, string>; rest: string[] } {
  const byField = new Map<string, string>()
  const rest: string[] = []

  for (const message of messages) {
    const own = prefix !== "" && message.startsWith(prefix) ? message.slice(prefix.length) : message
    const field = patterns.find(([pattern]) => pattern.test(own))?.[1]

    if (field && !byField.has(field)) byField.set(field, own)
    else rest.push(message)
  }

  return { byField, rest }
}

interface EditorDialogProps<T> extends EditorProps<T> {
  title: string
  description?: ReactNode
  draft: T
  /** What is typed, as text. The form has changes when it differs from how it began. */
  typed: string
  /** What is wrong with it here, before the controller sees it. */
  errors: string[]
  /** What has to be filled in first: "a name". */
  needed?: string[]
  /** How the controller names what is edited: "source 'x': ". */
  prefix?: string
  patterns: FieldPatterns
  saveLabel?: string
  children: (errorOf: (field: string) => string | undefined) => ReactNode
}

/** The frame of each form: conflicts above it, errors at their field, and the rest of them below it. */
export function EditorDialog<T>({ title, description, draft, typed, errors, needed = [], prefix = "", patterns, saveLabel = "Save", busy, saveBlocked, notice, alerts, onSave, onChange, onClose, finalFocus, children }: EditorDialogProps<T>) {
  const [initial] = useState(typed)
  const [refused, setRefused] = useState<string[]>([])
  const isDirty = typed !== initial
  const local = splitErrors(errors, "", patterns)
  const answer = splitErrors(refused, prefix, patterns)
  const endReview = useEffectEvent(onChange)
  useUnsavedChanges(isDirty)
  useEffect(() => { endReview() }, [typed])

  const close = () => { if (!busy && (!isDirty || confirmDiscard())) onClose() }

  const save = async () => {
    setRefused([])

    try {
      await onSave(draft)
    } catch (error) {
      setRefused(error instanceof Error ? serverErrors(error) : ["The change failed"])
    }
  }

  return (
    <Dialog open onOpenChange={(next, details) => { if (busy) details.cancel(); else if (!next) close() }}>
      <DialogContent finalFocus={finalFocus} className="@container">
        <DialogHeader>
          <DialogTitle className="pr-8">{title}</DialogTitle>
          {description ? <DialogDescription className="text-pretty">{description}</DialogDescription> : null}
        </DialogHeader>
        {notice ? <p role="status" className="text-muted-foreground">{notice}</p> : null}
        {alerts(draft)}
        <fieldset disabled={busy} className="min-w-0 space-y-3.5 disabled:pointer-events-none">
          {children((field) => local.byField.get(field) ?? answer.byField.get(field))}
        </fieldset>
        {answer.rest.length > 0 ? <div role="alert" className="space-y-0.5 text-destructive wrap-anywhere">{answer.rest.map((message) => <p key={message}>{message}</p>)}</div>
          : refused.length > 0 ? <p className="text-destructive">The controller refused this, so nothing was saved. What is wrong stands at its field.</p> : null}
        {local.rest.map((message) => <p key={message} className="text-destructive">{message}</p>)}
        <DialogFooter className="items-center max-md:flex-wrap">
          {needed.length > 0 ? <p className="mr-auto min-w-0 text-pretty text-muted-foreground max-md:flex-[1_0_100%]!">Still needed: {needed.join(", ")}</p> : null}
          <Button variant="outline" onClick={close} disabled={busy}>Cancel</Button>
          <Button onClick={() => { void save() }} disabled={busy || saveBlocked || errors.length > 0 || needed.length > 0}>
            {busy ? <Loader2 className="animate-spin motion-reduce:animate-none" aria-hidden="true" /> : null}{busy ? "Saving…" : saveLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

interface TextFieldProps {
  label: string
  /** The name in the file, for those who know it. */
  code?: string
  help?: ReactNode
  error?: string
  value: string
  onChange: (value: string) => void
  mono?: boolean
  number?: boolean
  /** Stands after the number. */
  unit?: string
  /** A password: not shown, and what a password manager may do with it. */
  secret?: "new-password" | "current-password"
  disabled?: boolean
}

/** One line of text or a number. */
export function TextField({ label, code, help, error, value, onChange, mono = false, number = false, unit, secret, disabled }: TextFieldProps) {
  const id = useId()

  return (
    <div className="grid min-w-0 content-start gap-1.5">
      <Label htmlFor={id} className="flex-wrap gap-x-2">{label}{code ? <span className="font-mono text-xs font-normal text-muted-foreground">{code}</span> : null}</Label>
      <div className="flex items-center gap-2">
        <Input
          id={id}
          type={number ? "number" : secret ? "password" : "text"}
          {...(number ? { min: 0, step: "any", inputMode: "decimal" as const } : { autoComplete: secret ?? "off", spellCheck: false })}
          value={value}
          disabled={disabled}
          aria-invalid={error !== undefined}
          aria-describedby={[error ? `${id}-error` : null, help ? `${id}-help` : null].filter(Boolean).join(" ") || undefined}
          onChange={(event) => onChange(event.target.value)}
          className={`${mono ? "font-mono text-[0.8125rem]" : ""} ${number ? "tabular-nums" : ""}`}
        />
        {unit ? <span aria-hidden="true" className="shrink-0 text-muted-foreground">{unit}</span> : null}
      </div>
      {help ? <p id={`${id}-help`} className="text-xs text-pretty text-muted-foreground">{help}</p> : null}
      <FieldError inDialog id={id} message={error} />
    </div>
  )
}
