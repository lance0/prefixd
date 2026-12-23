"use client"

import { useEffect, useId, useImperativeHandle, useRef, useState, type FormEvent, type ReactNode, type Ref } from "react"
import { Loader2 } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useCorrelationConfig } from "@/hooks/use-api"
import { useReloadBoundary } from "@/hooks/use-config-draft"
import {
  formatRoutingScope, previewEvent, requestOutcomeUnknown, serverErrors,
  type ConfigPlaybooksResponse, type EventPreview, type PreviewAttempt, type PreviewPolicy, type PreviewRule, type SampleBan,
} from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { detectorSources } from "@/lib/detector-sources"
import { ActionBadge } from "./action-badge"
import { describeMatch } from "./flowspec-preview"
import { VECTORS, type EditorDraft } from "./playbook-editor"
import { StatusPill } from "./status-pill"

type Kind = PreviewPolicy["kind"]

export interface PlaybookTestHandle {
  /** The draft changed: mark the result out of date and drop any answer still on its way. */
  invalidate: () => void
}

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

const EMPTY = { source: "", victim_ip: "", vector: "udp_flood", bps: "", pps: "", confidence: "", top_dst_ports: "", top_src_ports: "" }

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

/**
 * Tests a sample attack against the draft or the loaded playbooks. `draft` is read only when
 * Test is pressed; leave it out for someone who cannot edit, who then tests the loaded ones.
 */
export function PlaybookTest({ draft, loaded, busy = false, ref }: {
  draft?: () => EditorDraft | null
  loaded: ConfigPlaybooksResponse
  busy?: boolean
  ref?: Ref<PlaybookTestHandle>
}) {
  const id = useId()
  const { data: correlation } = useCorrelationConfig()
  const [open, setOpen] = useState(false)
  const [kind, setKind] = useState<Kind>(draft ? "draft" : "loaded")
  const [text, setText] = useState(EMPTY)
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const [pending, setPending] = useState(false)
  // The test on screen. Compared by identity: an edit made and undone still ends it.
  const running = useRef<object | null>(null)

  function invalidate() {
    if (running.current) {
      running.current = null
      setPending(false)
      setOutcome({ report: null, errors: [], stale: true })
    } else {
      setOutcome((previous) => previous && !previous.stale ? { ...previous, stale: true } : previous)
    }
  }

  useImperativeHandle(ref, () => ({ invalidate }), [])
  // Another person's save or reload, once this page reads it.
  useEffect(invalidate, [loaded.revision, loaded.loaded_at])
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

  const field = (key: keyof SampleText, label: string, props: React.ComponentProps<"input">) => (
    <div className="min-w-0 space-y-1">
      <Label htmlFor={`${id}-${key}`} className="text-muted-foreground">{label}</Label>
      <Input id={`${id}-${key}`} value={text[key]} onChange={(event) => edit({ [key]: event.target.value })} className="h-8 font-mono text-xs" autoComplete="off" {...props} />
    </div>
  )

  const amount = { inputMode: "numeric", pattern: "[0-9]{1,15}", title: "Digits only, for example 5000000", placeholder: "Not reported" } as const
  const ports = { pattern: String.raw`\s*[0-9]{1,5}(\s*,\s*[0-9]{1,5})*\s*`, title: "Port numbers separated by commas, for example 53, 123", placeholder: "Not reported" } as const

  return (
    <details className="rounded-md border bg-card" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer rounded-md px-4 py-3 text-sm font-medium focus-visible:ring-2 focus-visible:ring-ring">
        Test a sample attack
      </summary>
      {open && <div className="space-y-4 border-t p-4">
        <form aria-label="Sample attack" onSubmit={(event) => { void submit(event) }} className="space-y-3">
          {draft ? (
            <fieldset className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
              <legend className="sr-only">Playbooks to test</legend>
              {(["draft", "loaded"] as const).map((target) => (
                <label key={target} className="flex min-h-8 items-center gap-2">
                  <input type="radio" name={`${id}-kind`} className="accent-primary" checked={kind === target} onChange={() => { setKind(target); invalidate() }} />
                  {target === "draft" ? "Your draft" : "Loaded playbooks"}
                </label>
              ))}
            </fieldset>
          ) : (
            <p className="text-xs text-muted-foreground">Tests the loaded playbooks.</p>
          )}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {field("source", "Source", { required: true, list: `${id}-sources`, placeholder: "fastnetmon" })}
            <datalist id={`${id}-sources`}>
              {detectorSources(correlation?.config).matchSources.map((source) => <option key={source} value={source} />)}
            </datalist>
            {field("victim_ip", "Victim IP or prefix", { required: true, placeholder: "203.0.113.10" })}
            <div className="min-w-0 space-y-1">
              <Label htmlFor={`${id}-vector`} className="text-muted-foreground">Vector</Label>
              <NativeSelect
                id={`${id}-vector`}
                size="sm"
                className="w-full"
                value={text.vector}
                onChange={(event) => edit({ vector: event.target.value })}
              >
                {VECTORS.map((vector) => <NativeSelectOption key={vector} value={vector}>{vector}</NativeSelectOption>)}
              </NativeSelect>
            </div>
            {field("confidence", "Confidence (0–1)", { type: "number", min: 0, max: 1, step: "any", placeholder: "Not reported" })}
            {field("bps", "Bits/s (bps)", amount)}
            {field("pps", "Packets/s (pps)", amount)}
            {field("top_dst_ports", "Top destination ports", ports)}
            {field("top_src_ports", "Top source ports", ports)}
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" size="sm" disabled={busy} aria-disabled={pending || undefined} className="aria-disabled:opacity-50">
              {pending && <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
              Test
            </Button>
            <p className="min-w-0 flex-1 basis-56 text-xs text-muted-foreground">This is only a test. Nothing is saved or sent.</p>
          </div>
        </form>
        <div role="status" className="space-y-2">
          {pending ? <p className="text-sm text-muted-foreground">Testing…</p> : outcome && <Verdict {...outcome} />}
        </div>
        {outcome?.report && <Report report={outcome.report} />}
      </div>}
    </details>
  )
}

const words = (code: string) => code.replaceAll("_", " ")

/** The short answer, which screen readers hear. The details follow it outside the live region. */
function Verdict({ report, errors, stale }: Outcome) {
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        {stale && <StatusPill tone="warning">Out of date</StatusPill>}
        {report && <StatusPill tone="neutral">{TESTED[report.policy.kind]}</StatusPill>}
      </div>
      {stale && <p className="text-sm">{report || errors.length ? "Something changed since this test. Test again." : "Something changed while this test ran, so its answer was dropped. Test again."}</p>}
      {errors.map((error, index) => (
        <p key={`${error}-${index}`} className={`text-xs text-destructive [overflow-wrap:anywhere] ${index ? "font-mono" : "font-medium"}`}>{error}</p>
      ))}
      {report && <p className="text-base font-medium [overflow-wrap:anywhere]">{headline(report)}</p>}
    </>
  )
}

function headline({ policy, inventory }: EventPreview): ReactNode {
  const attempt = policy.attempts.at(-1)
  const winner = attempt?.selected ? attempt.entries[attempt.selected - 1] : undefined
  const refused = policy.rules.filter((rule) => rule.check === "refused").length
  const rules = `${policy.rules.length} ${policy.rules.length === 1 ? "rule" : "rules"}`

  if (policy.status === "no_match") {
    // An amplification playbook can match and still have no reflector ports to act on.
    const matched = policy.attempts.find((tried) => tried.selected)

    return matched?.selected
      ? <>No rule. <span className="font-mono">{matched.entries[matched.selected - 1].playbook}</span> matches, but {FALLBACKS.no_reflector_ports}, and no {attempt?.vector} playbook matches.</>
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
    <div className="space-y-4 text-sm">
      {policy.rules.length > 0 && (
        <ol aria-label="Rules" className="space-y-2">
          {policy.rules.map((rule, index) => <Rule key={index} rule={rule} />)}
        </ol>
      )}
      {policy.omitted_dst_ports.length > 0 && (
        <p className="text-warning [overflow-wrap:anywhere]">Destination ports left out, over the limit: {policy.omitted_dst_ports.join(", ")}</p>
      )}
      {policy.disallowed_dst_ports.length > 0 && (
        <p className="text-warning [overflow-wrap:anywhere]">Destination ports not allowed for {policy.disallowed_protocol?.toUpperCase()} by this service&apos;s inventory: {policy.disallowed_dst_ports.join(", ")}</p>
      )}
      {policy.port_zero_reported && (
        <p className="text-warning [overflow-wrap:anywhere]">Port 0 was reported (fragments or unknown ports); destination-port rules do not cover non-first fragments.</p>
      )}
      <div className="space-y-1 text-xs text-muted-foreground [overflow-wrap:anywhere]">
        <p className="text-foreground">{report.notice}</p>
        {policy.correlation_enabled && policy.thresholds && (
          <p>
            Correlation is on. This playbook needs {policy.thresholds.min_sources} {policy.thresholds.min_sources === 1 ? "source" : "sources"} and{" "}
            {formatConfidence(policy.thresholds.confidence_threshold)} confidence. Not checked here.
          </p>
        )}
        <p>Not checked: {report.not_checked.map(words).join(", ")}.</p>
        <p>
          {inventory.customer_id && <>Customer {inventory.customer_id}{inventory.service_id && `, service ${inventory.service_id}`}. </>}
          POP {report.pop}, {report.mode} mode, {formatTime(report.read_at)}.
        </p>
      </div>
      {policy.attempts.map((attempt, index) => (
        <Attempt key={attempt.vector} attempt={attempt} abandoned={index < policy.attempts.length - 1} />
      ))}
      <ObservedSection observed={policy.observed ?? []} />
    </div>
  )
}

function ObservedSection({ observed }: { observed: NonNullable<EventPreview["policy"]["observed"]> }) {
  const id = useId()

  if (observed.length === 0) return null

  return (
    <section aria-labelledby={id} className="space-y-2 border-t pt-3">
      <h3 id={id} className="text-xs font-medium">Would have answered if enforced</h3>
      {observed.map((entry) => (
        <div key={entry.playbook} className="space-y-1 rounded-md bg-muted/40 px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="font-mono text-xs font-medium [overflow-wrap:anywhere]">{entry.playbook}</h4>
            {entry.status === "selected" && <StatusPill tone="neutral">Would answer</StatusPill>}
            {entry.status === "too_large" && <StatusPill tone="warning">Too large</StatusPill>}
          </div>
          {entry.status === "too_large" ? (
            <p className="text-xs text-warning">
              Too large to list: its rules would take this answer over the 256-rule preview limit, so they are left out.
            </p>
          ) : null}
          {entry.status === "refused" ? (
            <p className="text-xs text-warning">Refused: {words(entry.code ?? "no reason given")}.</p>
          ) : null}
          {entry.status === "selected" && entry.rules.length === 0 ? (
            <p className="text-xs text-muted-foreground">Would make no rules.</p>
          ) : null}
          {entry.rules.length > 0 ? (
            <ol aria-label={`Rules if ${entry.playbook} were enforced`} className="space-y-2">
              {entry.rules.map((rule, index) => <Rule key={index} rule={rule} />)}
            </ol>
          ) : null}
          {entry.omitted_dst_ports.length > 0 ? (
            <p className="text-xs text-warning [overflow-wrap:anywhere]">
              Destination ports left out, over the limit: {entry.omitted_dst_ports.join(", ")}
            </p>
          ) : null}
          {entry.port_zero_reported ? (
            <p className="text-xs text-warning [overflow-wrap:anywhere]">Port 0 was reported (fragments or unknown ports); destination-port rules do not cover non-first fragments.</p>
          ) : null}
        </div>
      ))}
    </section>
  )
}

const CHECKS = {
  passed: { tone: "neutral", label: "Configuration checks passed" },
  refused: { tone: "danger", label: "Refused as a new rule" },
  not_run: { tone: "warning", label: "Not checked" },
} as const

function Rule({ rule }: { rule: PreviewRule }) {
  const { scope, ...match } = rule.match_criteria
  // An unknown value is never shown as a pass.
  const check = CHECKS[rule.check] ?? CHECKS.not_run

  return (
    <li className="space-y-1 rounded-md bg-muted/40 px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <ActionBadge actionType={rule.action_type} rateBps={rule.rate_bps} />
        <code className="min-w-0 font-mono text-sm [overflow-wrap:anywhere]">{match.dst_prefix} {describeMatch({ ...match, action_type: rule.action_type })}</code>
      </div>
      <p className="text-xs text-muted-foreground tabular-nums [overflow-wrap:anywhere]">
        {[
          rule.rate_bps !== null && `${rule.rate_bps.toLocaleString("en-US")} bps`,
          `TTL ${rule.ttl_seconds} s`,
          rule.unban_hold_seconds > 0 && `unban hold ${rule.unban_hold_seconds} s`,
          scope && formatRoutingScope(scope),
        ].filter(Boolean).join(" · ")}
      </p>
      <StatusPill tone={check.tone}>{check.label}{rule.code && `: ${words(rule.code)}`}</StatusPill>
    </li>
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
      <h3 id={id} className="text-xs font-medium">
        {attempt.fallback_reason ? `Tried again as ${attempt.vector}: ${FALLBACKS[attempt.fallback_reason]}` : `Playbooks tried for ${attempt.vector}`}
      </h3>
      <ol className="mt-1 divide-y text-xs">
        {attempt.entries.map((entry, index) => {
          const failure = entry.failure && (FAILURES.get(entry.failure) ?? words(entry.failure))

          return (
            <li key={index} className="grid gap-x-3 py-1.5 [overflow-wrap:anywhere] sm:grid-cols-2">
              <span className="font-mono">{index + 1}. {entry.playbook}</span>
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
