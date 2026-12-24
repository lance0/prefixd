"use client"

import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react"
import { Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useCorrelationConfig } from "@/hooks/use-api"
import { useReloadBoundary } from "@/hooks/use-config-draft"
import {
  formatRoutingScope, previewEvent, requestOutcomeUnknown, serverErrors,
  type AttackVector, type ConfigPlaybooksResponse, type EventPreview, type PreviewAttempt, type PreviewPolicy,
  type PreviewRule, type SampleBan,
} from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { detectorSources } from "@/lib/detector-sources"
import { isAttackVector, VECTORS } from "@/lib/playbook-mode"
import { secondsWords, thenWords } from "@/lib/playbook-words"
import { vectorName } from "@/lib/rule-row"
import { PanelFrame, type PanelProps } from "./details"
import { describeMatch } from "./flowspec-preview"
import { Field } from "./form-parts"
import type { EditorDraft } from "./playbook-editor"

type Kind = PreviewPolicy["kind"]

const TESTED = {
  draft: "Tested your draft",
  loaded: "Tested the loaded playbooks",
} as const

interface Outcome {
  /** null when the answer was dropped or the test failed. */
  report: EventPreview | null
  errors: string[]
  stale: boolean
}

const EMPTY = {
  source: "", victim_ip: "", vector: "udp_flood" as AttackVector, bps: "", pps: "", confidence: "",
  top_dst_ports: "", top_src_ports: "",
}

type SampleText = typeof EMPTY

/** The form's `required` and `pattern` checks ran first, so every filled number parses. */
function toSample(text: SampleText): SampleBan {
  const sample: SampleBan = { source: text.source.trim(), victim_ip: text.victim_ip.trim(), vector: text.vector }

  for (const key of ["bps", "pps", "confidence"] as const) {
    if (text[key].trim()) sample[key] = Number(text[key])
  }

  for (const key of ["top_dst_ports", "top_src_ports"] as const) {
    if (text[key].trim()) sample[key] = text[key].split(",").map(Number)
  }

  return sample
}

/** The button that opened the test, which gets the focus back. A playbook has no such name in the list. */
export type TestOpener = "test:page" | "test:form"

export interface PlaybookTest {
  /** Null while it is closed. */
  openFrom: TestOpener | null
  setOpenFrom: (from: TestOpener | null) => void
  text: SampleText
  edit: (patch: Partial<SampleText>) => void
  kind: Kind
  setKind: (kind: Kind) => void
  /** Whether a draft can be tested, or only what is loaded. */
  hasDraft: boolean
  outcome: Outcome | null
  pending: boolean
  busy: boolean
  submit: (event: FormEvent) => void
  /** The draft changed: mark the result out of date and drop any answer still on its way. */
  invalidate: () => void
}

/**
 * The test of a sample report against the draft or the loaded playbooks. `draft` is read only
 * when Test is pressed; leave it out for someone who cannot edit, who then tests the loaded ones.
 * The page keeps it, so the sample and its answer are still there when the panel opens again.
 */
export function usePlaybookTest({ draft, loaded, busy = false }: { draft?: () => EditorDraft | null; loaded: ConfigPlaybooksResponse | undefined; busy?: boolean }): PlaybookTest {
  const [kind, setKind] = useState<Kind>(draft ? "draft" : "loaded")
  const [openFrom, setOpenFrom] = useState<TestOpener | null>(null)
  const [text, setText] = useState(EMPTY)
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const [pending, setPending] = useState(false)
  // The test on screen. Compared by identity: an edit made and undone still ends it.
  const running = useRef<object | null>(null)

  const invalidate = useCallback(() => {
    if (running.current) {
      running.current = null
      setPending(false)
      setOutcome({ report: null, errors: [], stale: true })
    } else {
      setOutcome((previous) => previous && !previous.stale ? { ...previous, stale: true } : previous)
    }
  }, [])

  // Another person's save or reload, once this page reads it.
  useEffect(invalidate, [invalidate, loaded?.revision, loaded?.loaded_at])
  useReloadBoundary(invalidate)

  function edit(patch: Partial<SampleText>) {
    setText((previous) => ({ ...previous, ...patch }))
    invalidate()
  }

  async function submit(event: FormEvent) {
    event.preventDefault()

    if (pending || busy) return
    let policy: PreviewPolicy = { kind: "loaded" }

    if (kind === "draft") {
      const current = draft?.()

      if (!current?.save) {
        setOutcome({ report: null, errors: ["Your draft has errors, so it was not tested:", ...(current?.errors ?? [])], stale: false })

        return
      }

      policy = { kind: "draft", playbooks: current.save }
    }

    const run = {}
    running.current = run
    setPending(true)
    setOutcome(null)
    let next: Outcome

    try {
      const report = await previewEvent(toSample(text), policy)

      next = report.policy.kind === kind
        ? { report, errors: [], stale: false }
        : { report: null, errors: ["The controller did not say it tested the playbooks you chose, so its answer is not shown."], stale: false }
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error(String(error_))

      next = {
        report: null,
        errors: requestOutcomeUnknown(error)
          ? ["The controller did not answer. A test changes nothing, so you can try again."]
          : ["The controller could not run this test:", ...serverErrors(error)],
        stale: false,
      }
    }

    if (running.current !== run) return
    running.current = null
    setPending(false)
    setOutcome(next)
  }

  return {
    openFrom, text, edit, kind, hasDraft: draft !== undefined, outcome, pending, busy, invalidate,
    setOpenFrom: (next) => {
      setOpenFrom(next)

      if (next !== "test:form" || kind === "draft") return
      setKind("draft")
      invalidate()
    },
    setKind: (next) => { setKind(next); invalidate() },
    submit: (event) => { void submit(event) },
  }
}

/** In the details: a sample report, and which playbook answers it. */
export function PlaybookTestPanel({ test, ...props }: PanelProps & { test: PlaybookTest }) {
  const { text, edit, kind, setKind, hasDraft, outcome, pending, busy, submit } = test
  const id = useId()
  const { data: correlation } = useCorrelationConfig()

  const field = (key: keyof SampleText, label: string, props: React.ComponentProps<"input">) => (
    <Field id={`${id}-${key}`} label={label}>
      <Input id={`${id}-${key}`} value={text[key]} onChange={(event) => edit({ [key]: event.target.value })} autoComplete="off" spellCheck={false} {...props} />
    </Field>
  )

  const amount = { inputMode: "numeric", pattern: "[0-9]{1,15}", title: "Digits only, for example 5000000", placeholder: "Not reported" } as const
  const ports = { pattern: String.raw`\s*[0-9]{1,5}(\s*,\s*[0-9]{1,5})*\s*`, title: "Port numbers separated by commas, for example 53, 123", placeholder: "Not reported" } as const

  return (
    <PanelFrame {...props} title="Test a report" isAddress={false} note="A made-up one, to see what would answer it. Nothing is saved or sent.">
      <form aria-label="Sample report" onSubmit={submit} className="space-y-4">
        {hasDraft ? (
          <fieldset className="flex rounded-lg bg-muted p-[3px]">
            <legend className="sr-only">Playbooks to test</legend>
            {(["draft", "loaded"] as const).map((target) => (
              <label key={target} className="flex h-7 flex-1 cursor-pointer items-center justify-center rounded-md font-medium text-muted-foreground hover:text-foreground has-checked:bg-background has-checked:text-foreground has-checked:shadow-xs has-focus-visible:ring-3 has-focus-visible:ring-ring/50 max-md:h-9 dark:has-checked:bg-foreground/12">
                <input type="radio" name={`${id}-kind`} className="sr-only" checked={kind === target} onChange={() => setKind(target)} />
                {target === "draft" ? "Your draft" : "Loaded playbooks"}
              </label>
            ))}
          </fieldset>
        ) : (
          <p className="text-muted-foreground">Tests the loaded playbooks.</p>
        )}
        <div className="grid grid-cols-2 gap-x-3 gap-y-3.5">
          {field("victim_ip", "Address or network", { required: true, placeholder: "203.0.113.10" })}
          {field("source", "Detector", { required: true, list: `${id}-sources`, placeholder: "fastnetmon" })}
          <datalist id={`${id}-sources`}>
            {detectorSources(correlation?.config).matchSources.map((source) => <option key={source} value={source} />)}
          </datalist>
          <Field id={`${id}-vector`} label="Attack">
            <NativeSelect id={`${id}-vector`} className="w-full" value={text.vector} onChange={(event) => {
              if (isAttackVector(event.target.value)) edit({ vector: event.target.value })
            }}>
              {VECTORS.map((vector) => <NativeSelectOption key={vector} value={vector}>{vectorName(vector)}</NativeSelectOption>)}
            </NativeSelect>
          </Field>
          {field("confidence", "Confidence (0–1)", { type: "number", min: 0, max: 1, step: "any", placeholder: "Not reported" })}
          {field("bps", "Bits/s (bps)", amount)}
          {field("pps", "Packets/s (pps)", amount)}
          {field("top_dst_ports", "Destination ports", ports)}
          {field("top_src_ports", "Source ports", ports)}
        </div>
        <Button type="submit" disabled={busy} aria-disabled={pending || undefined} className="w-full aria-disabled:opacity-50">
          {pending && <Loader2 className="animate-spin motion-reduce:animate-none" aria-hidden="true" />}
          Test
        </Button>
      </form>
      <div role="status" className="space-y-2 empty:hidden">
        {pending ? <p className="text-muted-foreground">Testing…</p> : outcome && <Verdict {...outcome} />}
      </div>
      {outcome?.report && <Report report={outcome.report} />}
    </PanelFrame>
  )
}

const words = (code: string) => code.replaceAll("_", " ")

/** The short answer, which screen readers hear. The details follow it outside the live region. */
function Verdict({ report, errors, stale }: Outcome) {
  return (
    <>
      {stale ? <p className="text-pretty text-warning"><strong className="font-medium">Out of date.</strong> {report || errors.length ? "Something changed since this test. Test again." : "Something changed while this test ran, so its answer was dropped. Test again."}</p> : null}
      {errors.map((error, index) => (
        <p key={`${error}-${index}`} className={`text-destructive wrap-anywhere ${index ? "font-mono text-[0.8125rem]" : "font-medium"}`}>{error}</p>
      ))}
      {report ? (
        <div className={stale ? "text-muted-foreground" : undefined}>
          <p className="text-base font-medium text-pretty wrap-anywhere">{headline(report)}</p>
          <p className="mt-0.5 text-muted-foreground">{TESTED[report.policy.kind]}</p>
        </div>
      ) : null}
    </>
  )
}

function headline({ policy, inventory }: EventPreview): ReactNode {
  if (policy.status === "outgoing_only") return "This sample is an outgoing attack, so no playbook was tried."

  const attempt = policy.attempts.at(-1)
  const winner = attempt?.selected ? attempt.entries[attempt.selected - 1] : undefined
  const refused = policy.rules.filter((rule) => rule.check === "refused").length
  const rules = `${policy.rules.length} ${policy.rules.length === 1 ? "rule" : "rules"}`

  if (policy.status === "no_match") {
    // An amplification playbook can match and still have no reflector ports to act on.
    const matched = policy.attempts.find((tried) => tried.selected)

    return matched?.selected
      ? <>No rule. <span className="font-mono">{matched.entries[matched.selected - 1].playbook}</span> matches, but {FALLBACKS.no_reflector_ports}, and no {vectorName(attempt?.vector ?? "")} playbook matches.</>
      : "No playbook matches this attack, so there is no rule."
  }

  if (policy.status === "not_reached") {
    if (policy.corroborating_only) return "This source only backs up other detectors. It cannot ask for a rule, so no playbook was tried."

    if (inventory.status === "unowned") return "The victim is not in the inventory, so no playbook was tried."

    if (inventory.status === "prefix_conflict") return "No single customer owns this prefix, so no playbook was tried."

    return `Refused before any playbook was tried: ${words(policy.code ?? "no reason given")}.`
  }

  const name = winner ? <><span className="font-mono">{winner.playbook}</span> wins</> : "A playbook wins"

  if (policy.code === "no_allowed_ports") {
    return <>{name}, but this service&apos;s inventory allows none of the sample&apos;s destination ports for {policy.disallowed_protocol?.toUpperCase()}. prefixd refuses such a ban. It never makes a rule for all ports instead.</>
  }

  if (policy.status === "refused") return <>{name}, but its rules are refused: {words(policy.code ?? "no reason given")}.</>

  return <>{name} with {rules}{refused ? `, ${refused === policy.rules.length ? "all" : refused} refused` : ""}.</>
}

function Report({ report }: { report: EventPreview }) {
  const { formatTime } = useTimeFormat()
  const { policy, inventory } = report

  return (
    <div className="space-y-6">
      {policy.rules.length > 0 || policy.omitted_dst_ports.length > 0 || policy.disallowed_dst_ports.length > 0 || policy.port_zero_reported ? (
        <div className="space-y-2">
          {policy.rules.length > 0 ? <Rules label="Rules" rules={policy.rules} /> : null}
          {policy.omitted_dst_ports.length > 0 ? (
            <p className="text-pretty text-warning wrap-anywhere">Destination ports left out, over the limit: {policy.omitted_dst_ports.join(", ")}</p>
          ) : null}
          {policy.disallowed_dst_ports.length > 0 ? (
            <p className="text-pretty text-warning wrap-anywhere">Destination ports not allowed for {policy.disallowed_protocol?.toUpperCase()} by this service&apos;s inventory: {policy.disallowed_dst_ports.join(", ")}</p>
          ) : null}
          {policy.port_zero_reported ? <PortZero /> : null}
        </div>
      ) : null}
      <ObservedSection observed={policy.observed ?? []} />
      {policy.attempts.map((attempt, index) => (
        <Attempt key={attempt.vector} attempt={attempt} abandoned={index < policy.attempts.length - 1} />
      ))}
      <div className="space-y-1 border-t pt-4 text-pretty text-muted-foreground wrap-anywhere">
        <p className="text-foreground">{report.notice}</p>
        {policy.correlation_enabled && policy.thresholds ? (
          <p>
            Correlation is on. This playbook needs {policy.thresholds.min_sources} {policy.thresholds.min_sources === 1 ? "source" : "sources"} and{" "}
            {formatConfidence(policy.thresholds.confidence_threshold)} confidence. Not checked here.
          </p>
        ) : null}
        <p>Not checked: {report.not_checked.map(words).join(", ")}.</p>
        <p>
          {inventory.customer_id ? <>Customer {inventory.customer_id}{inventory.service_id ? `, service ${inventory.service_id}` : null}. </> : null}
          POP {report.pop}, {report.mode} mode, {formatTime(report.read_at)}.
        </p>
      </div>
    </div>
  )
}

/** In the words of the details of a report. */
function PortZero() {
  return <p className="text-pretty text-warning">Port 0 was reported (fragments or unknown ports). <span className="block text-muted-foreground">Rules with destination ports don&apos;t cover later fragments.</span></p>
}

function ObservedSection({ observed }: { observed: NonNullable<EventPreview["policy"]["observed"]> }) {
  const id = useId()

  if (observed.length === 0) return null

  return (
    <section aria-labelledby={id}>
      <h3 id={id} className="mb-2 font-medium">Would have answered if enforced</h3>
      <div className="divide-y">
        {observed.map((entry) => (
          <div key={entry.playbook} className="space-y-1 py-2.5 first:pt-0">
            <h4 className="font-mono text-[0.8125rem] wrap-anywhere">{entry.playbook}</h4>
            {entry.status === "too_large" ? <p className="text-pretty text-warning">Too large to list: its rules would take this answer over the 256-rule preview limit, so they are left out.</p> : null}
            {entry.status === "refused" ? <p className="text-warning">Refused: {words(entry.code ?? "no reason given")}.</p> : null}
            {entry.status === "selected" && entry.rules.length === 0 ? <p className="text-muted-foreground">Would make no rules.</p> : null}
            {entry.rules.length > 0 ? <Rules label={`Rules if ${entry.playbook} were enforced`} rules={entry.rules} /> : null}
            {entry.omitted_dst_ports.length > 0 ? <p className="text-pretty text-warning wrap-anywhere">Destination ports left out, over the limit: {entry.omitted_dst_ports.join(", ")}</p> : null}
            {entry.port_zero_reported ? <PortZero /> : null}
          </div>
        ))}
      </div>
    </section>
  )
}

const CHECKS = {
  passed: { className: "text-muted-foreground", label: "Configuration checks passed" },
  refused: { className: "text-destructive", label: "Refused as a new rule" },
  not_run: { className: "text-warning", label: "Not checked" },
} as const

function Rules({ label, rules }: { label: string; rules: PreviewRule[] }) {
  return (
    <ol aria-label={label} className="space-y-2">
      {rules.map((rule, index) => {
        const { scope, ...match } = rule.match_criteria
        // An unknown value is never shown as a pass.
        const check = CHECKS[rule.check] ?? CHECKS.not_run

        return (
          <li key={index} className="rounded-lg border px-3 py-2.5">
            <p className="font-medium">{thenWords({ steps: [{ action: rule.action_type, rate_bps: rule.rate_bps, ttl_seconds: rule.ttl_seconds }] })}</p>
            <p className="font-mono text-[0.8125rem] wrap-anywhere">{match.dst_prefix} {describeMatch({ ...match, action_type: rule.action_type })}</p>
            {rule.rate_bps === null ? null : <p className="text-muted-foreground tabular-nums">{rule.rate_bps.toLocaleString("en-US")} bps</p>}
            {rule.unban_hold_seconds > 0 ? <p className="text-muted-foreground">If the attack ends, it stays for {secondsWords(rule.unban_hold_seconds)} after the last report, but not past its own time</p> : null}
            {scope ? <p className="text-muted-foreground wrap-anywhere">{formatRoutingScope(scope)}</p> : null}
            <p className={check.className}>{check.label}{rule.code ? `: ${words(rule.code)}` : null}</p>
          </li>
        )
      })}
    </ol>
  )
}

const FAILURES = new Map([
  ["vector", "other vector"],
  ["scope", "other scope (host or prefix)"],
  ["require_top_ports", "needs top destination ports"],
  ["source", "other source"],
  ["customer_id", "other customer"],
  ["service_id", "other service"],
  ["missing_pps", "needs a packet rate, and the sample has none"],
  ["min_pps", "packet rate below its minimum"],
  ["missing_bps", "needs a bit rate, and the sample has none"],
  ["min_bps", "bit rate below its minimum"],
])

const FALLBACKS = {
  no_matching_playbook: "no amplification playbook matched",
  no_reflector_ports: "the sample has no known reflector ports",
} as const

/** `abandoned`: another attempt followed, so a match here made no rule. */
function Attempt({ attempt, abandoned }: { attempt: PreviewAttempt; abandoned: boolean }) {
  const id = useId()

  return (
    <section aria-labelledby={id}>
      <h3 id={id} className="mb-1 font-medium">
        {attempt.fallback_reason ? `Tried again as ${vectorName(attempt.vector)}: ${FALLBACKS[attempt.fallback_reason]}` : `Playbooks tried for ${vectorName(attempt.vector)}`}
      </h3>
      <ol className="divide-y">
        {attempt.entries.map((entry, index) => {
          const failure = entry.failure && (FAILURES.get(entry.failure) ?? words(entry.failure))

          return (
            <li key={index} className="py-1.5 wrap-anywhere">
              <span className="block font-mono text-[0.8125rem]">{index + 1}. {entry.playbook}</span>
              <span className={entry.result === "selected" && !abandoned ? "font-medium" : "text-muted-foreground"}>
                {entry.result === "selected" ? abandoned ? "Matches, but makes no rule" : "Wins"
                  : entry.result === "shadowed" ? `Would match, but #${entry.shadowed_by} comes first`
                    : entry.result === "not_reached" ? `After the winner. No match either: ${failure}`
                      : entry.result === "observing" ? "Observing; skipped for real decisions"
                        : `No match: ${failure}`}
              </span>
            </li>
          )
        })}
      </ol>
    </section>
  )
}
