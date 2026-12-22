"use client"

import { useCallback, useLayoutEffect, useMemo, useRef, useState, useId, type ReactNode } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Badge } from "@/components/ui/badge"
import { ActionBadge } from "@/components/dashboard/action-badge"
import { StatusPill } from "@/components/dashboard/status-pill"
import { EmptyState } from "@/components/dashboard/states"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Checkbox } from "@/components/ui/checkbox"
import { ArrowUp, ArrowDown, Pencil, Trash2, Plus, GripVertical, Save, Undo2, AlertCircle } from "lucide-react"
import { serverErrors, type ConfigCustomer, type ConfigPlaybook, type PlaybookRule, type PlaybookStep } from "@/lib/api"
import { MatchFields, MatchSummary, inventoryMismatch, validFloor, type FloorText } from "./playbook-match"

const VECTORS = ["udp_flood", "udp_amplification", "syn_flood", "ack_flood", "icmp_flood", "unknown"] as const
const ACTIONS = ["police", "discard", "blackhole"] as const

export interface PlaybookSaveResult {
  ok: boolean
  conflict?: boolean
  errors?: string[]
}

export interface EditorProps {
  seed?: ConfigPlaybook[]
  onDraft?: (current: ConfigPlaybook[] | null) => void
  onDirtyChange?: (dirty: boolean) => void
  playbooks: ConfigPlaybook[]
  onSave: (playbooks: ConfigPlaybook[]) => Promise<PlaybookSaveResult | void> | PlaybookSaveResult | void
  saving: boolean
  saveBlocked?: boolean
  resetToken?: number
  revisionAlerts?: ReactNode
  onRequestDiscard?: () => void
}

type DraftStep = PlaybookStep & { _id: string }

type DraftPlaybook = Omit<ConfigPlaybook, "steps"> & { _id: string; _floors: FloorText; steps: DraftStep[] }

function createId(): string {
  // randomUUID is exposed only in secure contexts; plain-HTTP dashboards fall back.
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID()
  }

  return `pb-${Math.random().toString(36).slice(2, 10)}`
}

function emptyStep(): DraftStep {
  return { _id: createId(), action: "police", rate_bps: 5_000_000, ttl_seconds: 120 }
}

function emptyPlaybook(): DraftPlaybook {
  return {
    _id: createId(),
    _floors: {},
    name: "",
    match: { vector: "udp_flood" },
    steps: [emptyStep()],
  }
}

// Keep every field the API sent (for example `correlation`), so an untouched draft
// equals the loaded playbooks and saving never drops settings this form does not edit.
function toDraft(playbooks: ConfigPlaybook[]): DraftPlaybook[] {
  return playbooks.map((playbook) => ({
    ...playbook,
    _id: createId(),
    _floors: {},
    steps: playbook.steps.map((step) => ({ ...step, _id: createId() })),
  }))
}

// null and an absent key mean the same thing to the API; compare them as equal.
export function samePlaybooks(a: ConfigPlaybook[], b: ConfigPlaybook[]): boolean {
  return JSON.stringify(a, (_key, value) => value ?? undefined) === JSON.stringify(b, (_key, value) => value ?? undefined)
}

function toApiPlaybooks(playbooks: DraftPlaybook[]): ConfigPlaybook[] {
  return playbooks.map(({ _id: _playbookId, _floors, steps, ...rest }) => ({
    ...rest,
    steps: steps.map(({ _id: _stepId, ...step }) => step),
  }))
}

function validatePlaybooks(playbooks: ConfigPlaybook[]): string[] {
  const errors: string[] = []
  const names = new Set<string>()

  if (playbooks.length === 0) {
    errors.push("At least one playbook is required")

    return errors
  }

  for (let i = 0; i < playbooks.length; i++) {
    const pb = playbooks[i]
    // A YAML draft may carry any scalar here; the controller refuses a non-string name.
    const name = pb.name == null ? "" : String(pb.name)
    const ctx = `Playbook "${name || `#${i + 1}`}"`

    if (!name.trim()) {
      errors.push(`${ctx}: name is required`)
    } else if (new TextEncoder().encode(name).length > 128) {
      errors.push(`${ctx}: name exceeds 128 bytes`)
    } else if (names.has(name)) {
      errors.push(`${ctx}: duplicate name`)
    }

    names.add(name)

    if (!VECTORS.some((vector) => vector === pb.match.vector)) {
      errors.push(`${ctx}: vector must be one of ${VECTORS.join(", ")}`)
    }

    if (pb.steps.length === 0) {
      errors.push(`${ctx}: at least one step is required`)
      continue
    }

    const first = pb.steps[0]

    if (first.require_confidence_at_least != null || first.require_persistence_seconds != null) {
      errors.push(`${ctx}: first step must not have escalation requirements`)
    }

    for (let j = 0; j < pb.steps.length; j++) {
      const step = pb.steps[j]
      const sctx = `${ctx} step ${j + 1}`
      const hasRules = Array.isArray(step.rules) && step.rules.length > 0

      // Rule details (ports, fragment, length, opt-ins) are left to the controller.
      if (hasRules) {
        if (step.action != null) errors.push(`${sctx}: a step has an action or rules, not both`)

        if (pb.match.vector !== "udp_amplification") errors.push(`${sctx}: rules are valid only in udp_amplification playbooks`)
      } else if (step.action == null) {
        errors.push(`${sctx}: a step needs an action or rules`)
      } else if (!ACTIONS.some((action) => action === step.action)) {
        errors.push(`${sctx}: action must be one of ${ACTIONS.join(", ")}`)
      } else if (step.action === "blackhole") {
        if (pb.match.vector === "udp_amplification") errors.push(`${sctx}: a blackhole step is not valid in udp_amplification playbooks`)

        if (step.rate_bps != null) errors.push(`${sctx}: a blackhole step takes no rate`)
      }

      if (!Number.isFinite(step.ttl_seconds) || step.ttl_seconds < 1 || step.ttl_seconds > 86400) {
        errors.push(`${sctx}: TTL must be 1-86400 seconds`)
      }

      if (
        step.action === "police" &&
        (!Number.isFinite(step.rate_bps ?? NaN) || !step.rate_bps || step.rate_bps <= 0)
      ) {
        errors.push(`${sctx}: police action requires rate > 0`)
      }

      if (
        step.require_confidence_at_least != null &&
        (!Number.isFinite(step.require_confidence_at_least) ||
          step.require_confidence_at_least < 0 ||
          step.require_confidence_at_least > 1)
      ) {
        errors.push(`${sctx}: confidence must be 0.0-1.0`)
      }

      if (
        step.require_persistence_seconds != null &&
        (!Number.isFinite(step.require_persistence_seconds) || step.require_persistence_seconds < 0)
      ) {
        errors.push(`${sctx}: persistence must be >= 0 seconds`)
      }
    }
  }

  return errors
}

function formatRate(bps: number): string {
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(1)} Gbps`

  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(0)} Mbps`

  if (bps >= 1_000) return `${(bps / 1_000).toFixed(0)} Kbps`

  return `${bps} bps`
}

/** One rule of a `rules` step, for example "UDP src from event → discard". */
function describeRule(rule: PlaybookRule): string {
  const match = rule.match ?? {}
  const parts = ["UDP"]

  if (match.src_ports === "from_event") parts.push("src from event")
  else if (Array.isArray(match.src_ports)) parts.push(`src ${match.src_ports.join(", ")}`)

  if (match.fragment === "non_first") parts.push("non-first fragments")

  if (match.packet_length) parts.push(`length ${match.packet_length.min}–${match.packet_length.max} B`)

  const action = rule.action === "police" && rule.rate_bps ? `police ${formatRate(rule.rate_bps)}` : rule.action

  return `${parts.join(" ")} → ${action}`
}

/** Read-only `rules` list: the form keeps them as sent, and the YAML view edits them. */
function RulesSummary({ rules }: { rules: PlaybookRule[] }) {
  return (
    <ul className="space-y-0.5">
      {rules.map((rule, index) => (
        <li key={index} className="break-words font-mono">{describeRule(rule)}</li>
      ))}
    </ul>
  )
}

/** One step in the card views: its action and rate, or its rules. */
function StepSummary({ step, index }: { step: PlaybookStep; index: number }) {
  return (
    <div className="flex flex-wrap items-start gap-x-3 gap-y-1 rounded-sm bg-muted/40 px-3 py-2 text-xs">
      <span className="text-muted-foreground w-4">{index + 1}.</span>
      {index > 0 ? <Badge variant="outline" className="border-warning/40 text-warning">not executed</Badge> : null}
      {step.rules?.length ? (
        <div className="min-w-0 flex-1 basis-56">
          <span className="text-muted-foreground">{step.rules.length} rules, each its own mitigation</span>
          <RulesSummary rules={step.rules} />
        </div>
      ) : (
        <>
          <ActionBadge actionType={step.action ?? "unknown"} />
          {step.rate_bps ? <span className="text-muted-foreground">{formatRate(step.rate_bps)}</span> : null}
        </>
      )}
      <span className="text-muted-foreground">TTL {formatTtl(step.ttl_seconds)}</span>
      {step.require_confidence_at_least != null ? (
        <span className="text-muted-foreground">confidence ≥ {step.require_confidence_at_least}</span>
      ) : null}
      {step.require_persistence_seconds != null ? (
        <span className="text-muted-foreground">persist {formatTtl(step.require_persistence_seconds)}</span>
      ) : null}
    </div>
  )
}

function formatTtl(seconds: number): string {
  if (seconds >= 3600) return `${(seconds / 3600).toFixed(1)}h`

  if (seconds >= 60) return `${(seconds / 60).toFixed(0)}m`

  return `${seconds}s`
}

function StepEditor({
  step,
  index,
  isFirst,
  saving,
  onChange,
  onRemove,
}: {
  saving: boolean
  step: DraftStep
  index: number
  isFirst: boolean
  onChange: (step: DraftStep) => void
  onRemove: () => void
}) {
  const id = useId()

  return (
    <div className="flex flex-wrap items-start gap-3 bg-secondary/50 px-3 py-2.5 rounded-md">
      <div className="flex items-center gap-1 text-muted-foreground pt-2">
        <GripVertical className="h-3.5 w-3.5" />
        <span className="text-xs w-4">{index + 1}.</span>
      </div>

      {step.rules?.length ? (
        <div className="min-w-0 flex-1 basis-full space-y-1 text-xs sm:basis-64">
          <span className="text-muted-foreground">Rules ({step.rules.length}, each its own mitigation)</span>
          <RulesSummary rules={step.rules} />
          <p className="text-muted-foreground">Edit rules in the YAML view. This form keeps them unchanged.</p>
        </div>
      ) : (
        <div className="space-y-1">
          <Label htmlFor={`${id}-action`} className="text-muted-foreground">Action</Label>
          <Select
            disabled={saving}
            value={step.action ?? undefined}
            onValueChange={(v) => {
              if (v === "police") onChange({ ...step, action: v, rate_bps: step.rate_bps ?? 5_000_000 })

              if (v === "discard" || v === "blackhole") onChange({ ...step, action: v, rate_bps: undefined })
            }}
          >
            <SelectTrigger id={`${id}-action`} className="w-28 h-8" aria-label={`Step ${index + 1} action`}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ACTIONS.map((a) => (
                <SelectItem key={a} value={a}>{a}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}

      {step.action === "police" && (
        <div className="space-y-1">
          <Label htmlFor={`${id}-rate`} className="text-muted-foreground">Rate (bps)</Label>
          <Input
            readOnly={saving}
            id={`${id}-rate`}
            type="number"
            min={1}
            value={step.rate_bps ?? ""}
            onChange={(e) => onChange({ ...step, rate_bps: e.target.value ? Number(e.target.value) : undefined })}
            className="w-32 h-8 text-xs"
          />
        </div>
      )}

      <div className="space-y-1">
        <Label htmlFor={`${id}-ttl`} className="text-muted-foreground">TTL (seconds)</Label>
        <Input
          readOnly={saving}
          id={`${id}-ttl`}
          type="number"
          min={1}
          max={86400}
          value={step.ttl_seconds}
          onChange={(e) => onChange({ ...step, ttl_seconds: Number(e.target.value) || 0 })}
          aria-label={`Step ${index + 1} TTL (seconds)`}
          className="w-24 h-8 text-xs"
        />
      </div>

      {!isFirst && (
        <>
          <div className="space-y-1">
            <Label htmlFor={`${id}-confidence`} className="text-muted-foreground">Min confidence</Label>
            <Input
              readOnly={saving}
              id={`${id}-confidence`}
              type="number"
              min={0}
              max={1}
              step={0.1}
              value={step.require_confidence_at_least ?? ""}
              aria-describedby={`${id}-not-executed`}
              onChange={(e) => onChange({ ...step, require_confidence_at_least: e.target.value ? Number(e.target.value) : undefined })}
              className="w-24 h-8 text-xs"
              placeholder="optional"
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor={`${id}-persistence`} className="text-muted-foreground">Min persist (s)</Label>
            <Input
              readOnly={saving}
              id={`${id}-persistence`}
              type="number"
              min={0}
              value={step.require_persistence_seconds ?? ""}
              aria-describedby={`${id}-not-executed`}
              onChange={(e) => onChange({ ...step, require_persistence_seconds: e.target.value ? Number(e.target.value) : undefined })}
              className="w-24 h-8 text-xs"
              placeholder="optional"
            />
          </div>
        </>
      )}

      <div className="pt-5">
        <Button variant="ghost" size="icon" className="h-8 w-8 text-destructive hover:text-destructive" disabled={saving} onClick={onRemove} aria-label={`Remove step ${index + 1}`}>
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      </div>

      {!isFirst ? (
        <p id={`${id}-not-executed`} className="basis-full text-xs text-muted-foreground">
          <span className="font-medium text-warning">Not executed:</span> prefixd runs only the first step of a
          playbook today, so this step is saved and validated but never selected.
        </p>
      ) : null}
    </div>
  )
}

function ReadOnlyPlaybookCard({ playbook, actions, errors = [], customers }: {
  playbook: ConfigPlaybook
  actions?: React.ReactNode
  errors?: string[]
  customers?: ConfigCustomer[]
}) {
  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="min-w-0 [overflow-wrap:anywhere]">{playbook.name || "unnamed"}</CardTitle>
          <Badge variant="outline">{playbook.match.vector}</Badge>
          {playbook.match.scope === "prefix" && <Badge variant="secondary">prefix</Badge>}
          {playbook.match.require_top_ports && (
            <Badge variant="secondary">top ports required</Badge>
          )}
          {actions}
        </div>
        <MatchSummary match={playbook.match} />
        {customers && inventoryMismatch(playbook.match, customers) && (
          <p className="text-xs text-warning">No inventory match. This playbook matches nothing until inventory changes.</p>
        )}
        <SaveErrors errors={errors} />
      </CardHeader>
      <CardContent>
        <div className="space-y-1.5">
          {playbook.steps.map((step, i) => (
            <StepSummary key={i} step={step} index={i} />
          ))}
        </div>
      </CardContent>
    </Card>
  )
}

export function PlaybookEditor({ playbooks: initialPlaybooks, seed, onDraft, onDirtyChange, onSave, saving, saveBlocked = false, resetToken = 0, revisionAlerts, onRequestDiscard, customers, inventoryLoading, sources = [] }: EditorProps & {
  customers?: ConfigCustomer[]
  inventoryLoading?: boolean
  sources?: string[]
}) {
  const id = useId()
  const [draft, setDraft] = useState<DraftPlaybook[]>(() => toDraft(seed ?? initialPlaybooks))
  const [editingIndex, setEditingIndex] = useState<number | null>(null)
  const [refusal, setRefusal] = useState<{ draft: DraftPlaybook[]; errors: string[] }>()
  // Only indexed coverage errors become misleading after the draft changes.
  const saveErrors = refusal?.errors.filter((error) => refusal.draft === draft || coverageIndex(error) === Infinity) ?? []
  const invalidFloor = draft.some((item) => Object.values(item._floors).some((raw) => !validFloor(raw)))

  const apiDraft = useMemo(() => toApiPlaybooks(draft), [draft])
  const hasChanges = invalidFloor || !samePlaybooks(apiDraft, initialPlaybooks)

  const errors = useMemo(() => validatePlaybooks(apiDraft), [apiDraft])

  const draftRef = useRef(draft)
  draftRef.current = draft
  const initialRef = useRef(initialPlaybooks)
  const resetRef = useRef(resetToken)

  useLayoutEffect(() => {
    const initialChanged = initialRef.current !== initialPlaybooks
    const resetChanged = resetRef.current !== resetToken

    if (!initialChanged && !resetChanged) return

    const wasDirty = draftRef.current.some((item) => Object.values(item._floors).some((raw) => !validFloor(raw))) ||
      !samePlaybooks(toApiPlaybooks(draftRef.current), initialRef.current)

    initialRef.current = initialPlaybooks
    resetRef.current = resetToken

    if (resetChanged || !wasDirty) {
      setDraft(toDraft(initialPlaybooks))
      setRefusal(undefined)
    }

    if (resetChanged) setEditingIndex(null)
  }, [initialPlaybooks, resetToken])

  useLayoutEffect(() => onDraft?.(invalidFloor ? null : apiDraft), [apiDraft, invalidFloor, onDraft])
  useLayoutEffect(() => onDirtyChange?.(hasChanges), [hasChanges, onDirtyChange])

  const updatePlaybook = useCallback((index: number, updated: DraftPlaybook) => {
    if (!saving) setDraft((prev) => prev.map((p, i) => (i === index ? updated : p)))
  }, [saving])

  const removePlaybook = useCallback((index: number) => {
    setDraft((prev) => prev.filter((_, i) => i !== index))
    setEditingIndex(null)
  }, [])

  const addPlaybook = useCallback(() => {
    setDraft((prev) => [...prev, emptyPlaybook()])
    setEditingIndex(draft.length)
  }, [draft.length])

  const handleDiscard = useCallback(() => {
    if (onRequestDiscard) {
      onRequestDiscard()

      return
    }

    setDraft(toDraft(initialPlaybooks))
    setRefusal(undefined)
    setEditingIndex(null)
  }, [initialPlaybooks, onRequestDiscard])

  function move(index: number, target: number) {
    if (saving || target < 0 || target >= draft.length) return
    const next = draft.slice()
    next[index] = draft[target]
    next[target] = draft[index]
    setDraft(next)

    if (editingIndex === target) setEditingIndex(index)
  }

  const handleSave = useCallback(async () => {
    setRefusal(undefined)

    try {
      const result = await onSave(apiDraft)

      if (!result || result.ok) {
        setEditingIndex(null)
        setRefusal(undefined)
      } else if (!result.conflict) {
        setRefusal({ draft, errors: result.errors ?? ["Failed to save playbooks"] })
      }
    } catch (e) {
      setRefusal({ draft, errors: e instanceof Error ? serverErrors(e) : ["Failed to save playbooks"] })
    }
  }, [apiDraft, draft, onSave])

  return (
    <div className="space-y-3">
      {revisionAlerts}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button variant="outline" size="sm" onClick={addPlaybook} disabled={invalidFloor || saving}>
          <Plus className="h-3.5 w-3.5 mr-1.5" />
          Add playbook
        </Button>
        <div className="flex w-full flex-wrap items-center justify-end gap-2 sm:w-auto">
          <span className={`min-w-32 ${hasChanges ? "" : "invisible"}`} aria-live="polite">
            <StatusPill tone="warning">{hasChanges ? "Unsaved changes" : "No changes"}</StatusPill>
          </span>
          <Button variant="ghost" size="sm" onClick={handleDiscard} disabled={!hasChanges || saving}>
            <Undo2 className="h-3.5 w-3.5 mr-1.5" />
            Discard
          </Button>
          <PlaybookSaveButton saving={saving} disabled={!hasChanges || invalidFloor || errors.length > 0 || saveBlocked} onSave={handleSave} />
        </div>
      </div>

      <SaveErrors errors={saveErrors.filter((error) => coverageIndex(error) >= draft.length)} />

      {/* Validation errors */}
      {errors.length > 0 && hasChanges && (
        <Card role="alert" className="border-destructive/50 bg-destructive/5">
          <CardContent>
            <div className="flex items-start gap-2">
              <AlertCircle className="h-4 w-4 text-destructive shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1">
                {errors.map((err, i) => (
                  <p key={`${err}-${i}`} className="text-xs text-destructive">{err}</p>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Playbook cards */}
      {draft.length === 0 ? (
        <Card>
          <EmptyState
            title="No playbooks configured"
            description="Without playbooks, events are recorded but no mitigation is proposed. Choose “Add playbook” to create one."
          />
        </Card>
      ) : (
        draft.map((playbook, index) => {
          const isEditing = editingIndex === index
          const errorsHere = saveErrors.filter((error) => coverageIndex(error) === index)
          const label = playbook.name || index + 1

          if (!isEditing) {
            return (
              <ReadOnlyPlaybookCard key={playbook._id} playbook={playbook} customers={customers} errors={errorsHere} actions={
                <div className="ml-auto flex items-center gap-1 [&_[aria-disabled=true]]:opacity-40">
                  <Button variant="ghost" size="icon" className="size-8" aria-disabled={saving || index === 0} onClick={() => move(index, index - 1)} aria-label={`Move ${label} up`}>
                    <ArrowUp aria-hidden="true" />
                  </Button>
                  <Button variant="ghost" size="icon" className="size-8" aria-disabled={saving || index === draft.length - 1} onClick={() => move(index, index + 1)} aria-label={`Move ${label} down`}>
                    <ArrowDown aria-hidden="true" />
                  </Button>
                  <Button variant="ghost" size="icon" className="size-8" disabled={invalidFloor || saving} onClick={() => setEditingIndex(index)} aria-label={`Edit playbook ${label}`}>
                    <Pencil aria-hidden="true" />
                  </Button>
                  <Button variant="ghost" size="icon" className="size-8 text-destructive hover:text-destructive" disabled={invalidFloor || saving} onClick={() => removePlaybook(index)} aria-label={`Remove playbook ${label}`}>
                    <Trash2 aria-hidden="true" />
                  </Button>
                </div>
              } />
            )
          }

          // Edit mode
          return (
            <Card key={playbook._id} className="border-primary/30 ring-1 ring-primary/10">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-muted-foreground">Editing {playbook.match.scope === "prefix" ? "prefix" : "host"} playbook</span>
                  <Button variant="ghost" size="sm" disabled={invalidFloor || saving} onClick={() => setEditingIndex(null)}>
                    Done
                  </Button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mt-2">
                  <div className="space-y-1">
                    <Label htmlFor={`${id}-${playbook._id}-name`} className="text-muted-foreground">Name</Label>
                    <Input
                      readOnly={saving}
                      id={`${id}-${playbook._id}-name`}
                      value={playbook.name}
                      onChange={(e) => updatePlaybook(index, { ...playbook, name: e.target.value })}
                      className="h-8 text-xs font-mono"
                      placeholder="e.g. udp_flood_police_first"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor={`${id}-${playbook._id}-vector`} className="text-muted-foreground">Vector</Label>
                    <Select disabled={saving} value={playbook.match.vector} onValueChange={(v) => updatePlaybook(index, { ...playbook, match: { ...playbook.match, vector: v } })}>
                      <SelectTrigger id={`${id}-${playbook._id}-vector`} className="h-8">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {VECTORS.map((v) => (
                          <SelectItem key={v} value={v}>{v}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex items-end gap-2 pb-0.5">
                    <Checkbox
                      disabled={saving}
                      checked={playbook.match.require_top_ports ?? false}
                      onCheckedChange={(checked) => updatePlaybook(index, { ...playbook, match: { ...playbook.match, require_top_ports: checked === true } })}
                      id={`ports-${playbook._id}`}
                    />
                    <Label htmlFor={`ports-${playbook._id}`} className="text-muted-foreground cursor-pointer">Require top ports</Label>
                  </div>
                </div>
                <MatchFields saving={saving} match={playbook.match} text={playbook._floors} customers={customers} loading={inventoryLoading} sources={sources}
                  onChange={(match, _floors) => updatePlaybook(index, { ...playbook, match, _floors })} />
                <SaveErrors errors={errorsHere} />
              </CardHeader>
              <CardContent role="group" aria-labelledby={`steps-${playbook._id}`} className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label id={`steps-${playbook._id}`} className="text-muted-foreground font-medium">Steps</Label>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-7"
                    disabled={saving}
                    onClick={() => updatePlaybook(index, { ...playbook, steps: [...playbook.steps, emptyStep()] })}
                  >
                    <Plus className="h-3 w-3 mr-1" /> Add step
                  </Button>
                </div>
                {playbook.steps.map((step, stepIdx) => (
                  <StepEditor
                    key={step._id}
                    step={step}
                    index={stepIdx}
                    isFirst={stepIdx === 0}
                    saving={saving}
                    onChange={(updated) => {
                      const newSteps = playbook.steps.map((s, si) => (si === stepIdx ? updated : s))
                      updatePlaybook(index, { ...playbook, steps: newSteps })
                    }}
                    onRemove={() => {
                      if (playbook.steps.length <= 1) return
                      const newSteps = playbook.steps.filter((_, si) => si !== stepIdx)
                      updatePlaybook(index, { ...playbook, steps: newSteps })
                    }}
                  />
                ))}
              </CardContent>
            </Card>
          )
        })
      )}
    </div>
  )
}

// Keep the focused button mounted and reserve space for both labels.
export function PlaybookSaveButton({ saving, disabled, onSave, yaml = false }: {
  saving: boolean
  disabled: boolean
  onSave: () => void
  yaml?: boolean
}) {
  return (
    <Button size="sm" onClick={saving ? undefined : onSave} disabled={disabled}
      aria-disabled={saving || undefined} className="text-xs aria-disabled:opacity-50">
      <Save className="h-3.5 w-3.5 mr-1.5" />
      <span className="grid" aria-live="polite">
        <span aria-hidden={saving} className={`col-start-1 row-start-1 ${saving ? "invisible" : ""}`}>{yaml ? "Apply" : "Save all"}</span>
        <span aria-hidden={!saving} className={`col-start-1 row-start-1 ${saving ? "" : "invisible"}`}>{yaml ? "Applying…" : "Saving…"}</span>
      </span>
    </Button>
  )
}

// The controller reports zero-based file positions. Never infer coverage from the draft.
function coverageIndex(error: string) {
  const index = /^playbook\[(\d+)\] .* can never be selected:/.exec(error)

  return index ? Number(index[1]) : Infinity
}

/** The controller's refusal of the last save, shown as sent. */
export function SaveErrors({ errors }: { errors: string[] }) {
  if (errors.length === 0) return null

  return (
    <Card role="alert" className="border-destructive/50 bg-destructive/5">
      <CardContent>
        <div className="flex items-start gap-2">
          <AlertCircle className="h-4 w-4 text-destructive shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0 space-y-1">
            <p className="text-xs font-medium text-destructive">The controller refused the save:</p>
            {errors.map((err, i) => (
              <p key={`${err}-${i}`} className="break-words font-mono text-xs text-destructive">{err}</p>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  )
}

export { ReadOnlyPlaybookCard, validatePlaybooks }
