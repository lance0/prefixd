"use client"

import { useEffect, useId, useRef, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Field } from "@/components/dashboard/form-parts"
import { destLabel, envOf, type DestType, type SecretField } from "@/lib/alert-destinations"
import { NEVER_SENT, NEWS, newsLabel, newsWords, otherNews } from "@/lib/alert-news"
import type { AlertingDestination } from "@/lib/api"
import { cn } from "@/lib/utils"

export type DraftDestination = AlertingDestination & {
  _id: string
  // Position in the saved configuration, which a test runs and its results name.
  // Absent for one that was added in this draft: the saved configuration has no
  // such destination, so no result belongs to it.
  _source?: number
  /** As it was loaded, so that a secret can be kept after typing over it. */
  _saved?: AlertingDestination
}

interface NewsFieldsProps {
  events: string[]
  onChange: (events: string[]) => void
}

/** A choice of news. What is stored and not offered any more can still be taken out. */
export function NewsFields({ events, onChange }: NewsFieldsProps) {
  const id = useId()
  const others = otherNews(events)
  const groups = others.length > 0 ? [...NEWS, { group: "Others", news: others.map((event) => ({ event, label: newsLabel(event), help: NEVER_SENT.has(event) ? "prefixd never sends it" : undefined })) }] : NEWS

  return (
    <div className="grid gap-x-8 gap-y-4 @xl:grid-cols-2">
      {groups.map(({ group, news }) => (
        <div key={group} role="group" aria-labelledby={`${id}-${group}`}>
          <p id={`${id}-${group}`} className="mb-2 text-muted-foreground">{group}</p>
          <ul className="space-y-2.5">
            {news.map(({ event, label, help }) => (
              <li key={event} className="flex items-start gap-2.5">
                <Checkbox
                  id={`${id}-${event}`}
                  className="mt-0.5"
                  checked={events.includes(event)}
                  aria-describedby={help ? `${id}-${event}-help` : undefined}
                  onCheckedChange={(checked) => onChange(checked ? [...events, event] : events.filter((other) => other !== event))}
                />
                <div className="min-w-0">
                  <Label htmlFor={`${id}-${event}`} className="flex-wrap gap-x-2 gap-y-0 font-normal">{label === event ? null : label}<span className="font-mono text-xs text-muted-foreground">{event}</span></Label>
                  {help ? <p id={`${id}-${event}-help`} className="text-xs text-pretty text-muted-foreground">{help}</p> : null}
                </div>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  )
}

interface FieldSpec { field: keyof AlertingDestination; label: string; example?: string; help?: string; isOptional?: boolean }

const FIELDS: Record<DestType, FieldSpec[]> = {
  slack: [
    { field: "webhook_url", label: "Webhook URL", example: "https://hooks.slack.com/services/…" },
    { field: "channel", label: "Channel (legacy only)", example: "#ddos-alerts", help: "Kept for legacy Slack integrations. An app's incoming webhook always posts to the channel it was created for and ignores this." },
  ],
  discord: [{ field: "webhook_url", label: "Webhook URL", example: "https://discord.com/api/webhooks/…" }],
  teams: [{ field: "webhook_url", label: "Webhook URL", example: "https://prod-XX.westus.logic.azure.com/…" }],
  telegram: [{ field: "bot_token", label: "Bot token", example: "123456:ABC-DEF…" }, { field: "chat_id", label: "Chat ID", example: "-100123456789" }],
  pagerduty: [{ field: "routing_key", label: "Routing key" }, { field: "events_url", label: "Events URL" }],
  opsgenie: [{ field: "api_key", label: "API Key" }, { field: "region", label: "Region" }],
  generic: [{ field: "url", label: "URL", example: "https://example.com/webhook" }, { field: "secret", label: "HMAC Secret (optional)", isOptional: true }],
}

const SECRETS = new Set<string>(["webhook_url", "bot_token", "routing_key", "api_key", "url", "secret"] satisfies SecretField[])

// SAFETY: only names from the list above are in the set.
const isSecret = (field: string): field is SecretField => SECRETS.has(field)

interface DestinationFieldProps {
  spec: FieldSpec
  dest: DraftDestination
  error?: string
  /** Someone saved newer alerts, so this draft cannot be saved. */
  isOutdated: boolean
  onChange: (value: string) => void
}

/** A saved secret is never here, so its field is empty and says what is known about it. */
function DestinationField({ spec: { field, label, example, help, isOptional }, dest, error, isOutdated, onChange }: DestinationFieldProps) {
  const id = useId()
  // SAFETY: the fields of the list above are texts.
  const value = (dest[field] as string | undefined) ?? ""
  const env = isSecret(field) ? envOf(dest, field) : null
  const kept = isSecret(field) ? dest._saved?.[field] ?? "" : ""
  const canKeep = dest._source !== undefined && kept !== ""
  const isKept = canKeep && value === kept
  const lostKept = dest._source === undefined && isSecret(field) && value === "***"

  if (env) {
    return (
      <div className="grid content-start gap-1.5">
        <p className="font-medium">{label}</p>
        <p className={cn("wrap-anywhere", dest._source === undefined ? "text-destructive" : "text-muted-foreground")}>
          {dest._source === undefined
            ? <>Saved alerts changed; reload the saved configuration to keep reading from <span className="font-mono text-[0.8125rem]">{env}</span>.</>
            : <>The controller reads it from its variable <span className="font-mono text-[0.8125rem]">{env}</span>. Change that in the file.</>}
        </p>
      </div>
    )
  }

  if (field === "region") {
    return (
      <Field id={id} label={label} error={error}>
        <NativeSelect id={id} className="w-full" aria-describedby={error ? `${id}-error` : undefined} value={value || "us"} onChange={(event) => onChange(event.target.value)}>
          <NativeSelectOption value="us">US</NativeSelectOption>
          <NativeSelectOption value="eu">EU</NativeSelectOption>
        </NativeSelect>
      </Field>
    )
  }

  const state = lostKept && isOutdated
    ? "The saved alerts changed. Load the newer version; this draft cannot be saved."
    : lostKept ? isOptional
      ? "Saved alerts changed; enter a new secret or remove it before saving."
      : "Saved alerts changed; enter this secret again before saving."
    : isKept
      ? isOptional
        ? "The controller does not tell whether one is set. Leave it empty to change nothing."
        : "Set. Leave it empty to keep it."
      : canKeep && value === ""
        ? "It will be removed when you save."
        : help

  return (
    <Field id={id} label={label} help={state} error={error}>
      <div className="flex items-center gap-2">
        <Input
          id={id}
          className="font-mono text-[0.8125rem]"
          autoComplete="off"
          spellCheck={false}
          placeholder={isKept || lostKept ? undefined : example}
          aria-invalid={error !== undefined || lostKept}
          aria-describedby={[error ? `${id}-error` : null, state ? `${id}-help` : null].filter(Boolean).join(" ") || undefined}
          value={isKept || lostKept ? "" : value}
          onChange={(event) => onChange(event.target.value === "" && canKeep ? kept : event.target.value)}
        />
        {isOptional && (canKeep || lostKept) ? <Button variant="outline" aria-label={value === "" ? "Keep the secret" : "Remove the secret"} onClick={() => onChange(value === "" ? kept : "")}>{value === "" ? "Keep" : "Remove"}</Button> : null}
      </div>
    </Field>
  )
}

interface DestinationFormProps {
  dest: DraftDestination
  index: number
  itemId: string
  saving: boolean
  isOutdated: boolean
  /** What those get that did not choose. */
  common: string[]
  errorOf: (field: string) => string | undefined
  /** What else the controller had against it. */
  errors: ReactNode
  onChange: (dest: DraftDestination) => void
  onDone: () => void
}

/** One destination as a form, in the place of its row. */
export function DestinationForm({ dest, index, itemId, saving, isOutdated, common, errorOf, errors, onChange, onDone }: DestinationFormProps) {
  const id = useId()
  const form = useRef<HTMLElement>(null)
  const own = dest.events ?? []

  useEffect(() => { form.current?.focus() }, [])

  // Unchecked removes the key, so that an untouched destination stays as it was.
  const setOperations = (checked: boolean) => {
    const { operations: _previous, ...rest } = dest
    onChange(checked ? { ...rest, operations: true } : rest)
  }

  return (
    <section ref={form} tabIndex={-1} data-item={itemId} aria-label={`Edit ${destLabel(dest)} destination ${index + 1}`} className="@container scroll-mt-32 border-t bg-foreground/3 px-4 pt-4 pb-4 outline-none">
      <fieldset disabled={saving} className="min-w-0 space-y-4">
        <div className="grid gap-x-4 gap-y-3.5 @xl:grid-cols-2">
          {(FIELDS[dest.type] ?? []).map((spec) => <DestinationField key={spec.field} spec={spec} dest={dest} error={errorOf(spec.field)} isOutdated={isOutdated} onChange={(value) => onChange({ ...dest, [spec.field]: value })} />)}
        </div>
        {dest.headers && Object.keys(dest.headers).length > 0 ? (
          <p className={dest._source === undefined && Object.values(dest.headers).some((v) => v === "***") ? "text-destructive" : "text-muted-foreground"}>
            It also sends the header {Object.keys(dest.headers).map((name, place) => <span key={name}>{place > 0 ? ", " : ""}<span className="font-mono text-[0.8125rem]">{name}</span></span>)}. {dest._source === undefined && Object.values(dest.headers).some((v) => v === "***") ? "Saved alerts changed; reload the saved configuration to keep redacted headers." : "Change that in the file."}
          </p>
        ) : null}
        <fieldset aria-describedby={`${id}-news`} className="border-t pt-3">
          <legend className="float-left font-medium">Its own choice of news</legend>
          <p id={`${id}-news`} className="clear-both mb-3 text-pretty text-muted-foreground">{own.length === 0 ? `Nothing is chosen, so it gets what all destinations get: ${newsWords(common).replace(/^./, (letter) => letter.toLowerCase())}.` : "It gets only these, whatever is chosen for all."}</p>
          <NewsFields events={own} onChange={(events) => onChange({ ...dest, events })} />
        </fieldset>
        <div className="flex items-start gap-2.5 border-t pt-4">
          <Checkbox id={`${id}-operations`} className="mt-0.5" checked={dest.operations === true} aria-describedby={`${id}-operations-help`} onCheckedChange={(checked) => setOperations(checked === true)} />
          <div className="min-w-0">
            <Label htmlFor={`${id}-operations`}>Problems in prefixd itself</Label>
            <p id={`${id}-operations-help`} className="text-xs text-pretty text-muted-foreground">Rules that could not be removed, a speaker that does not answer, a router session that stays down, checks of the rules that fail, and when that is over. The choice above does not matter for them. <span className="font-mono">operations.degraded</span>, <span className="font-mono">operations.recovered</span></p>
          </div>
        </div>
        {errors}
        <div className="border-t pt-4"><Button variant="secondary" size="sm" onClick={onDone}>Done</Button></div>
      </fieldset>
    </section>
  )
}
