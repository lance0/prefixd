"use client"

import { useEffect, useId, useRef, type ReactNode } from "react"
import { ChevronRight, Plus, Trash2 } from "lucide-react"
import { TestButton } from "@/components/dashboard/playbook-list"
import type { PlaybookTest } from "@/components/dashboard/playbook-test"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import type { ConfigCustomer, ConfigPlaybook, PlaybookRule, PlaybookStep } from "@/lib/api"
import { formatBps } from "@/lib/format"
import { MODE_SENTENCES, PLAYBOOK_ACTIONS, PLAYBOOK_MODES, playbookMode, VECTORS } from "@/lib/playbook-mode"
import { partWords, secondsWords } from "@/lib/playbook-words"
import { vectorName } from "@/lib/rule-row"
import { Field } from "./form-parts"
import { MoreFields, SizeFields, moreConditions, type FloorText } from "./playbook-match"

export type DraftStep = PlaybookStep & { _id: string }

export type DraftPlaybook = Omit<ConfigPlaybook, "steps"> & { _id: string; _floors: FloorText; steps: DraftStep[] }

const ACTION_WORDS: Record<typeof PLAYBOOK_ACTIONS[number], string> = { police: "Limit to a rate", discard: "Drop", blackhole: "Blackhole the address" }

/** What is seldom set. It is open when something in it is, and its closed line names that. */
function More({ title, set, isOpen = set !== "", children }: { title: string; set: string; isOpen?: boolean; children: ReactNode }) {
  const wasOpen = useRef(isOpen)

  return (
    <details open={wasOpen.current} className="group border-t pt-3">
      <summary className="flex w-fit max-w-full cursor-pointer list-none items-center gap-1.5 rounded-sm font-medium [&::-webkit-details-marker]:hidden">
        <ChevronRight aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90 motion-reduce:transition-none" />
        {title}<span className="truncate font-normal text-muted-foreground group-open:hidden">{set}</span>
      </summary>
      <div className="space-y-3.5 pt-3.5 pb-1">{children}</div>
    </details>
  )
}

function Rules({ rules }: { rules: PlaybookRule[] }) {
  return (
    <div className="min-w-0 space-y-1 @xl:col-span-2">
      <p className="font-medium">{rules.length} {rules.length === 1 ? "rule" : "rules"} for each attack</p>
      <ul className="space-y-0.5 text-muted-foreground">{rules.map((rule, index) => <li key={index} className="wrap-anywhere">{partWords(rule)}</li>)}</ul>
      <p className="text-xs text-muted-foreground">Change them in the YAML view. This form keeps them as they are.</p>
    </div>
  )
}

interface StepFieldsProps {
  step: DraftStep
  index: number
  saving: boolean
  /** Says of a later step that it never happens. */
  describedBy?: string
  onChange: (step: DraftStep) => void
}

function StepFields({ step, index, saving, describedBy, onChange }: StepFieldsProps) {
  const id = useId()
  const isFirst = index === 0
  const number = (value: string) => (value ? Number(value) : undefined)

  return (
    <div className="grid gap-x-4 gap-y-3.5 @xl:grid-cols-3">
      {step.rules?.length ? <Rules rules={step.rules} /> : (
        <Field id={`${id}-action`} label="Action">
          <NativeSelect
            id={`${id}-action`}
            className="w-full"
            disabled={saving}
            aria-label={`Step ${index + 1} action`}
            value={step.action ?? ""}
            onChange={(event) => {
              const action = event.target.value

              if (action === "police") onChange({ ...step, action, rate_bps: step.rate_bps ?? 5_000_000 })

              if (action === "discard" || action === "blackhole") onChange({ ...step, action, rate_bps: undefined })
            }}
          >
            <NativeSelectOption value="" disabled />
            {PLAYBOOK_ACTIONS.map((action) => <NativeSelectOption key={action} value={action}>{ACTION_WORDS[action]}</NativeSelectOption>)}
          </NativeSelect>
        </Field>
      )}
      {step.action === "police" ? (
        <Field id={`${id}-rate`} label="Rate (bps)" help={step.rate_bps && step.rate_bps > 0 ? formatBps(step.rate_bps) : undefined}>
          <Input id={`${id}-rate`} type="number" min={1} readOnly={saving} aria-invalid={!step.rate_bps || step.rate_bps < 0 || undefined} value={step.rate_bps ?? ""} aria-describedby={`${id}-rate-help`} onChange={(event) => onChange({ ...step, rate_bps: number(event.target.value) })} />
        </Field>
      ) : null}
      <Field id={`${id}-ttl`} label="TTL (seconds)" help={step.ttl_seconds > 0 ? secondsWords(step.ttl_seconds) : undefined}>
        <Input id={`${id}-ttl`} type="number" min={1} max={86400} readOnly={saving} aria-invalid={!(step.ttl_seconds >= 1 && step.ttl_seconds <= 86400) || undefined} aria-label={`Step ${index + 1} TTL (seconds)`} aria-describedby={`${id}-ttl-help`} value={step.ttl_seconds} onChange={(event) => onChange({ ...step, ttl_seconds: Number(event.target.value) || 0 })} />
      </Field>
      {isFirst ? null : (
        <>
          <Field id={`${id}-confidence`} label="Minimum confidence (0–1)">
            <Input id={`${id}-confidence`} type="number" min={0} max={1} step={0.1} placeholder="Any" readOnly={saving} aria-describedby={describedBy} value={step.require_confidence_at_least ?? ""} onChange={(event) => onChange({ ...step, require_confidence_at_least: number(event.target.value) })} />
          </Field>
          <Field id={`${id}-persistence`} label="After an attack of (seconds)">
            <Input id={`${id}-persistence`} type="number" min={0} placeholder="Any" readOnly={saving} aria-describedby={describedBy} value={step.require_persistence_seconds ?? ""} onChange={(event) => onChange({ ...step, require_persistence_seconds: number(event.target.value) })} />
          </Field>
        </>
      )}
    </div>
  )
}

function ModeFields({ playbook, saving, onChange }: Pick<PlaybookFormProps, "playbook" | "saving" | "onChange">) {
  const id = useId()

  return (
    <fieldset>
      <legend className="mb-1.5 font-medium">Mode</legend>
      <div className="grid gap-2 @xl:grid-cols-2">
        {PLAYBOOK_MODES.map((option) => (
          <label key={option} htmlFor={`${id}-${option}`} className="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 hover:bg-foreground/3 has-checked:border-foreground/40 has-checked:bg-foreground/3">
            <input
              id={`${id}-${option}`}
              type="radio"
              name={`${id}-mode`}
              checked={playbookMode(playbook) === option}
              disabled={saving}
              aria-labelledby={`${id}-${option}-name`}
              aria-describedby={`${id}-${option}-sentence`}
              onChange={() => onChange({ ...playbook, mode: option })}
              className="mt-0.5 size-4 shrink-0 accent-primary"
            />
            <span className="min-w-0">
              <span id={`${id}-${option}-name`} className="block font-medium">{option === "observe" ? "Observe" : "Enforce"}</span>
              <span id={`${id}-${option}-sentence`} className="block text-pretty text-muted-foreground">{MODE_SENTENCES[option]}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}

interface PlaybookFormProps {
  playbook: DraftPlaybook
  /** Its ID in the list. The form gets the focus in the place of its row. */
  itemId: string
  saving: boolean
  /** It can be closed: a wrong number would no longer be seen. */
  canClose: boolean
  test?: PlaybookTest
  customers?: ConfigCustomer[]
  inventoryLoading?: boolean
  sources: string[]
  newStep: () => DraftStep
  onChange: (playbook: DraftPlaybook) => void
  onDone: () => void
  /** Why the controller refused it. */
  errors: ReactNode
}

/** One playbook as a form, at its place in the order: what is usual first, the rest on demand. */
export function PlaybookForm({ playbook, itemId, saving, canClose, test, customers, inventoryLoading, sources, newStep, onChange, onDone, errors }: PlaybookFormProps) {
  const id = useId()
  const form = useRef<HTMLElement>(null)
  const { match, steps } = playbook
  const [first, ...later] = steps
  const setStep = (changed: DraftStep) => onChange({ ...playbook, steps: steps.map((step) => (step._id === changed._id ? changed : step)) })
  const hasOther = playbook.unban_hold_seconds != null || Object.values(playbook.correlation ?? {}).some((value) => value != null)

  useEffect(() => { form.current?.focus() }, [])

  return (
    <section ref={form} tabIndex={-1} data-item={itemId} aria-label={`Edit ${playbook.name || "the new playbook"}`} className="@container scroll-mt-32 space-y-4 border-t bg-foreground/3 px-4 pt-4 pb-4 outline-none">
      <div className="grid gap-x-4 gap-y-3.5 @xl:grid-cols-2">
        <Field id={`${id}-name`} label="Name">
          <Input id={`${id}-name`} readOnly={saving} value={playbook.name} placeholder="udp_flood_limit" autoComplete="off" spellCheck={false} className="scroll-mt-32 font-mono" onChange={(event) => onChange({ ...playbook, name: event.target.value })} />
        </Field>
        <Field id={`${id}-vector`} label="Attack">
          <NativeSelect id={`${id}-vector`} className="w-full" disabled={saving} value={match.vector} onChange={(event) => onChange({ ...playbook, match: { ...match, vector: event.target.value } })}>
            {VECTORS.map((vector) => <NativeSelectOption key={vector} value={vector}>{vectorName(vector)}</NativeSelectOption>)}
          </NativeSelect>
        </Field>
      </div>
      <SizeFields saving={saving} match={match} text={playbook._floors} onChange={(changed, _floors) => onChange({ ...playbook, match: changed, _floors })} />
      {first ? <StepFields step={first} index={0} saving={saving} onChange={setStep} /> : null}
      <ModeFields playbook={playbook} saving={saving} onChange={onChange} />
      <More title="More conditions" set={moreConditions(match).join(", ")}>
        <MoreFields saving={saving} match={match} customers={customers} loading={inventoryLoading} sources={sources} onChange={(changed) => onChange({ ...playbook, match: changed })} />
        {match.scope === "prefix" ? <p className="text-muted-foreground">It answers reports about a whole network, not one address. Change that in the YAML view.</p> : null}
      </More>
      <More title="Later steps" set={later.length > 0 ? `${later.length}, not used today` : ""}>
        <p id={`${id}-not-used`} className="text-pretty text-muted-foreground"><strong className="font-medium text-warning">Not used today.</strong> prefixd runs only the first step of a playbook. Others are checked and kept, but never happen.</p>
        <ol className="space-y-3.5">
          {later.map((step, place) => (
            <li key={step._id} className="flex items-start gap-3 border-t pt-3.5 first:border-t-0 first:pt-0">
              <div className="min-w-0 flex-1"><StepFields step={step} index={place + 1} saving={saving} describedBy={`${id}-not-used`} onChange={setStep} /></div>
              <Button variant="ghost" size="icon-sm" className="mt-6.5 text-muted-foreground" disabled={saving} aria-label={`Remove step ${place + 2}`} onClick={() => onChange({ ...playbook, steps: steps.filter(({ _id }) => _id !== step._id) })}><Trash2 aria-hidden="true" /></Button>
            </li>
          ))}
        </ol>
        <Button variant="outline" size="sm" disabled={saving} onClick={() => onChange({ ...playbook, steps: [...steps, newStep()] })}><Plus aria-hidden="true" />Add step</Button>
        {later.length > 0 ? <Button variant="ghost" size="sm" disabled={saving} onClick={() => onChange({ ...playbook, steps: later.map((step, place) => (place === 0 ? { ...step, require_confidence_at_least: undefined, require_persistence_seconds: undefined } : step)) })}>Remove step 1, so that step 2 is used</Button> : null}
      </More>
      {hasOther ? <p className="border-t pt-3 text-pretty text-muted-foreground">It has its own settings for detectors, confidence or the hold after an attack. They are kept; change them in the YAML view.</p> : null}
      {errors}
      <div className="flex items-center gap-2 border-t pt-4">
        <Button variant="secondary" size="sm" disabled={saving || !canClose} onClick={onDone}>Done</Button>
        {test ? <TestButton test={test} from="test:form" size="sm" variant="ghost">Test this draft</TestButton> : null}
      </div>
    </section>
  )
}
