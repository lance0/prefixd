"use client"

import { useCallback, useLayoutEffect, useMemo, useState } from "react"
import * as yaml from "js-yaml"
import { Card, CardContent } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { StatusPill } from "@/components/dashboard/status-pill"
import { AlertCircle, Undo2 } from "lucide-react"
import { isText, serverErrors, type ConfigPlaybook, type JsonValue } from "@/lib/api"
import { toYaml } from "@/lib/config-revision"
import { MODE_SENTENCES, PlaybookSaveButton, SaveErrors, validatePlaybooks, type EditorProps } from "@/components/dashboard/playbook-editor"
import { playbookMode, withExplicitModes } from "@/lib/playbook-mode"

/**
 * Whether a decimal literal has a fraction that its parsed number lost, as 9007199254740991.4
 * does. The controller refuses fractions and integers it cannot trust, but would accept this one.
 */
function lostFraction(source: string, value: number): boolean {
  if (!Number.isInteger(value)) return false
  const [mantissa, exponent = "0"] = source.toLowerCase().split("e")
  const [whole, fraction = ""] = mantissa.split(".")
  const decimals = fraction.length - Number(exponent)

  return decimals > 0 && /[1-9]/.test((whole + fraction).slice(-decimals))
}

const exactFloatTag = yaml.defineScalarTag<number>(yaml.floatCoreTag.tagName, {
  ...yaml.floatCoreTag,
  resolve: (source, isExplicit, tagName) => {
    const value = yaml.floatCoreTag.resolve(source, isExplicit, tagName)

    if (value !== yaml.NOT_RESOLVED && lostFraction(source, value)) throw new Error(`${source} cannot be represented exactly`)

    return value
  },
})

// Preserve merge keys accepted by the editor while keeping YAML 1.2 core types.
const PLAYBOOK_YAML_SCHEMA = yaml.CORE_SCHEMA.withTags(yaml.mergeTag, exactFloatTag)

type YamlMapping = { [key: string]: JsonValue }

function isMapping(value: JsonValue | undefined): value is YamlMapping {
  return value instanceof Object && !Array.isArray(value)
}

// Every field the API sent is written out, including `rules` steps and keys this editor
// does not know, so applying an untouched or edited document never drops one. Null
// fields, which the API sends for unset options, are left out.
const playbooksToYaml = (playbooks: ConfigPlaybook[]) => toYaml({ playbooks: withExplicitModes(playbooks) })

interface ParsedPlaybooks {
  playbooks?: ConfigPlaybook[]
  fitsForm?: boolean
  error?: string
}

/**
 * Checks only what the form validation reads; every other field is sent as written, and the
 * controller, which owns the schema, refuses an invalid one with its reason.
 */
function parseYaml(text: string): ParsedPlaybooks {
  let document: JsonValue | undefined

  try {
    // SAFETY: CORE_SCHEMA constructs only null, booleans, numbers, strings, sequences and
    // mappings (merge keys only combine mappings); an empty document loads as undefined.
    document = yaml.load(text, { schema: PLAYBOOK_YAML_SCHEMA }) as JsonValue | undefined
  } catch (error) {
    return { error: `YAML parse error: ${error instanceof Error ? error.message : String(error)}` }
  }

  // Only `playbooks` is sent, so any other top-level key would be dropped without a word.
  const unknown = isMapping(document) ? Object.keys(document).find((key) => key !== "playbooks") : undefined

  if (unknown !== undefined) return { error: `unknown top-level key \`${unknown}\`; only 'playbooks' is allowed` }

  const entries = isMapping(document) ? document.playbooks : undefined

  if (!Array.isArray(entries)) {
    return { error: "YAML must contain a top-level 'playbooks' array" }
  }

  for (const [i, entry] of entries.entries()) {
    const ctx = `Playbook #${i + 1}`

    if (!isMapping(entry)) return { error: `${ctx} must be a mapping` }

    if (entry.mode === undefined || entry.mode === null) {
      return { error: `${ctx}: Say mode: enforce or mode: observe.` }
    }

    if (!isMapping(entry.match)) return { error: `${ctx}: match must be a mapping` }

    if (!Array.isArray(entry.steps) || !entry.steps.every((step) => isMapping(step))) {
      return { error: `${ctx}: steps must be a list of mappings` }
    }
  }

  // Each entry was checked above for the fields the form validation reads. A JSON copy
  // passes the rest through unchanged (CORE_SCHEMA values are all JSON values), and the
  // controller validates it on save.
  const playbooks = JSON.parse(JSON.stringify(entries)) as ConfigPlaybook[]

  return { playbooks, fitsForm: entries.every(fitsForm) }
}

// Apply still sends the parsed document to the controller. Switching is stricter:
// serialization omits nulls and the form owns internal keys. Accept only shapes
// that the form can display and return intact, never repair a rejected draft.
function fields(value: JsonValue, allowed: Record<string, (v: JsonValue) => boolean>) {
  return isMapping(value) && Object.entries(value).every(([key, v]) =>
    v !== null && Object.hasOwn(allowed, key) && allowed[key](v))
}

function integer(value: JsonValue) {
  return Number.isSafeInteger(value) && Number(value) >= 0
}

function matcher(value: JsonValue) {
  return isText(value) && value.trim() !== ""
}

function fitsRule(rule: JsonValue) {
  return isMapping(rule) && isText(rule.action) && isMapping(rule.match) && fields(rule, {
    action: (v) => v === "police" || v === "discard",
    rate_bps: integer,
    match: (match) => fields(match, {
      src_ports: (ports) => ports === "from_event" || Array.isArray(ports) && ports.every(integer),
      fragment: (v) => v === "non_first",
      packet_length: (range) => isMapping(range) && integer(range.min) && integer(range.max) &&
        fields(range, { min: integer, max: integer }),
    }),
  })
}

function fitsForm(entry: JsonValue) {
  return fields(entry, {
    name: isText,
    mode: (v) => v === "enforce" || v === "observe",
    unban_hold_seconds: integer,
    match: (match) => isMapping(match) && !(match.scope === "prefix" && match.service_id !== undefined) && fields(match, {
      vector: isText,
      scope: (v) => v === "host" || v === "prefix",
      require_top_ports: (v) => v === true || v === false,
      source: matcher,
      customer_id: matcher,
      service_id: matcher,
      min_pps: integer,
      min_bps: integer,
    }),
    correlation: (overrides) => fields(overrides, {
      min_sources: integer,
      confidence_threshold: Number.isFinite,
      confidence_decay_half_life_seconds: integer,
    }),
    steps: (steps) => Array.isArray(steps) && steps.every((step) => fields(step, {
      action: isText,
      ttl_seconds: integer,
      rate_bps: integer,
      require_confidence_at_least: Number.isFinite,
      require_persistence_seconds: integer,
      rules: (rules) => Array.isArray(rules) && rules.every(fitsRule),
    })),
  })
}

/** Enforced playbooks that were observing before or are new in a YAML draft. */
function enforcedPromotions(loaded: ConfigPlaybook[], draft: ConfigPlaybook[]): string[] {
  const before = new Map(loaded.map((playbook) => [playbook.name, playbook]))
  const promoted: string[] = []

  for (const playbook of draft) {
    if (playbookMode(playbook) !== "enforce") continue
    const previous = before.get(playbook.name)

    if (!previous || playbookMode(previous) === "observe") promoted.push(playbook.name || "unnamed")
  }

  return promoted
}

export function PlaybookYamlEditor({ playbooks: initialPlaybooks, seed, onDraft, onDirtyChange, onSave, saving, saveBlocked = false, discardBlocked = false, alerts, saveButtonRef }: EditorProps) {
  const initialYaml = useMemo(() => playbooksToYaml(initialPlaybooks), [initialPlaybooks])
  const [text, setText] = useState(() => seed ? playbooksToYaml(seed) : initialYaml)
  const [saveErrors, setSaveErrors] = useState<string[]>([])

  const hasChanges = text !== initialYaml

  const { playbooks: parsed, error, fitsForm: compatible } = useMemo(() => parseYaml(text), [text])
  const allErrors = useMemo(() => error ? [error] : parsed ? validatePlaybooks(parsed) : [], [error, parsed])
  const transferable = compatible && !allErrors.length && parsed ? parsed : null

  const enforceNotice = useMemo(
    () => parsed ? enforcedPromotions(withExplicitModes(initialPlaybooks), parsed).length > 0 : false,
    [initialPlaybooks, parsed],
  )

  useLayoutEffect(() => {
    onDraft?.({ save: !allErrors.length && parsed ? parsed : null, errors: allErrors, transfer: transferable })
    // Every edit counts, even one that leaves the same error.
  }, [allErrors, onDraft, parsed, text, transferable])
  useLayoutEffect(() => onDirtyChange?.(hasChanges), [hasChanges, onDirtyChange])

  const handleDiscard = useCallback(() => {
    setText(initialYaml)
    setSaveErrors([])
  }, [initialYaml])

  const handleSave = useCallback(async () => {
    if (!parsed) return
    setSaveErrors([])

    try {
      await onSave(parsed)
    } catch (error_) {
      setSaveErrors(error_ instanceof Error ? serverErrors(error_) : ["Failed to save playbooks"])
    }
  }, [parsed, onSave])

  return (
    <div className="space-y-3">
      {onDraft && !compatible && !allErrors.length && (
        <p role="alert" className="text-xs text-warning">The form cannot preserve this YAML. Check for blank values, unknown keys or incorrect field types.</p>
      )}
      <div className="flex flex-wrap items-center justify-end gap-2">
        {hasChanges && (
          <StatusPill tone="warning">Unsaved changes</StatusPill>
        )}
        <Button variant="ghost" size="sm" onClick={handleDiscard} disabled={!hasChanges || saving || discardBlocked}>
          <Undo2 className="h-3.5 w-3.5 mr-1.5" />
          Discard
        </Button>
        <PlaybookSaveButton yaml saving={saving} disabled={!hasChanges || allErrors.length > 0 || saveBlocked} onSave={handleSave} buttonRef={saveButtonRef} />
      </div>

       {alerts?.(() => text)}

       {enforceNotice && <p role="status" className="text-xs text-warning">{MODE_SENTENCES.enforce}</p>}

       <SaveErrors errors={saveErrors} />

      {/* Errors */}
      {allErrors.length > 0 && hasChanges && (
        <Card className="border-destructive/50 bg-destructive/5">
          <CardContent>
            <div className="flex items-start gap-2">
              <AlertCircle className="h-4 w-4 text-destructive shrink-0 mt-0.5" />
              <div className="space-y-1">
                {allErrors.map((err, i) => (
                  <p key={i} className="text-xs text-destructive">{err}</p>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* YAML textarea */}
      <textarea
        value={text}
        readOnly={saving}
        onChange={saving ? undefined : (e) => setText(e.target.value)}
        spellCheck={false}
        aria-label="Playbooks YAML"
        className={
          "w-full min-h-[400px] bg-secondary/50 border border-input-border rounded-md p-4 " +
          "text-xs font-mono text-foreground resize-y focus:outline-none focus:ring-1 focus:ring-primary"
        }
      />
    </div>
  )
}
