"use client"

import { useCallback, useMemo, useState, useId, useRef, useEffect, useLayoutEffect } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { StatusPill } from "@/components/dashboard/status-pill"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Checkbox } from "@/components/ui/checkbox"
import { Loader2, Send, CheckCircle2, XCircle, AlertCircle, Plus, Trash2, Pencil, Save, Undo2 } from "lucide-react"
import { useAlertingConfig } from "@/hooks/use-api"
import { useConfigDraft, useReloadBoundary } from "@/hooks/use-config-draft"
import { useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { usePermissions } from "@/hooks/use-permissions"
import { toYaml } from "@/lib/config-revision"
import { alertingReview, configSignature } from "@/lib/config-change-review"
import { ConfigAlerts, HIDDEN_SECRET, type DraftText } from "@/components/dashboard/config-alerts"
import { useConfigSaveReview } from "@/components/dashboard/config-save-review"
import { apiErrorMessage, getAlertingConfig, serverErrors, testAlerting, updateAlertingConfig, type AlertingDestination, type AlertingTestResult } from "@/lib/api"
import { toast } from "@/components/ui/toast"
import { cn } from "@/lib/utils"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"

const DEST_TYPES = ["slack", "discord", "teams", "telegram", "pagerduty", "opsgenie", "generic"] as const

type DestType = (typeof DEST_TYPES)[number]

// config.reloaded and guardrail.rejected are never sent as alerts, so they
// are not offered. Stored filters that still list them are kept on save and
// shown as badges. mitigation.escalated was removed and is refused on load or
// save with guidance, so it cannot appear in a loaded configuration.
const EVENT_TYPES = [
  "mitigation.created",
  "mitigation.withdrawn",
  "mitigation.expired",
  "event.not_owned",
  "event.outgoing_only",
  "attack.unprotected",
] as const

const DEST_LABELS: Record<DestType, string> = {
  slack: "Slack",
  discord: "Discord",
  teams: "Microsoft Teams",
  telegram: "Telegram",
  pagerduty: "PagerDuty",
  opsgenie: "OpsGenie",
  generic: "Generic webhook",
}

// Third-party brand colours identify each destination as a small swatch beside its name.
const DEST_COLORS: Record<DestType, string> = {
  slack: "bg-[#4A154B]",
  discord: "bg-[#5865F2]",
  teams: "bg-[#6264A7]",
  telegram: "bg-[#0088CC]",
  pagerduty: "bg-[#06AC38]",
  opsgenie: "bg-[#2684FF]",
  generic: "bg-muted-foreground",
}

interface DraftDestination extends AlertingDestination {
  _id: string
  // Position in the saved configuration, which Test runs and its results name.
  // Absent for a card added in this draft: the saved configuration has no
  // such destination, so no result belongs to it.
  _source?: number
}

function newId(): string {
  return Math.random().toString(36).slice(2, 10)
}

function emptyDest(type: DestType): DraftDestination {
  const base: DraftDestination = { type, _id: newId() }

  switch (type) {
    case "slack": return { ...base, webhook_url: "", channel: "" }
    case "discord": return { ...base, webhook_url: "" }
    case "teams": return { ...base, webhook_url: "" }
    case "telegram": return { ...base, bot_token: "", chat_id: "" }
    case "pagerduty": return { ...base, routing_key: "", events_url: "https://events.pagerduty.com/v2/enqueue" }
    case "opsgenie": return { ...base, api_key: "", region: "us" }
    case "generic": return { ...base, url: "", secret: "" }
  }
}

function toDraft(d: AlertingDestination, source: number): DraftDestination {
  return { ...d, _id: newId(), _source: source }
}

function stripDraftId(d: DraftDestination): AlertingDestination {
  const { _id, _source, ...rest } = d

  return rest
}

// Destinations as JSON with each destination's keys sorted, so a field the
// draft removed and added again compares equal wherever its key now sits.
// The editor never reorders nested `headers` or `events`.
function canonicalDestinations(destinations: AlertingDestination[]): string {
  return JSON.stringify(destinations.map((dest) => Object.fromEntries(Object.entries(dest).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))))
}

const SECRET_FIELDS = [
  ["webhook_url", "webhook URL"],
  ["bot_token", "bot token"],
  ["routing_key", "routing key"],
  ["api_key", "API key"],
  ["url", "URL"],
  ["secret", "signing secret"],
] as const

/** The configuration as text, without the secrets typed into it. The controller masks saved ones. */
function alertingText({ destinations, events }: { destinations: AlertingDestination[]; events: string[] }): DraftText {
  const retype: string[] = []

  const shown = destinations.map((dest, index) => {
    const hide = (value: string, field: string) => {
      if (value === "" || value === "***") return value
      retype.push(`${DEST_LABELS[dest.type] ?? dest.type} ${index + 1} ${field}`)

      return HIDDEN_SECRET
    }

    const copy = { ...dest }

    for (const [field, label] of SECRET_FIELDS) {
      const value = dest[field]

      if (value) copy[field] = hide(value, label)
    }

    if (dest.headers) {
      copy.headers = Object.fromEntries(Object.entries(dest.headers).map(([name, value]) => [name, hide(value, `${name} header`)]))
    }

    return copy
  })

  return { text: toYaml({ destinations: shown, events }), retype }
}

function destSummary(d: AlertingDestination): string {
  if (d.type === "slack" && d.channel) return d.channel

  if (d.type === "telegram" && d.chat_id) return `chat ${d.chat_id}`

  if (d.type === "pagerduty" && d.events_url) return d.events_url

  if (d.type === "opsgenie" && d.region) return `${d.region.toUpperCase()} region`

  if (d.type === "generic" && d.url) return d.url

  return ""
}

function DestinationEventsFilter({ dest, onChange }: { dest: DraftDestination; onChange: (d: DraftDestination) => void }) {
  const destEvents = dest.events ?? []
  const labelId = useId()

  const toggleDestEvent = (event: string) => {
    const next = destEvents.includes(event) ? destEvents.filter((e) => e !== event) : [...destEvents, event]
    onChange({ ...dest, events: next })
  }

  return (
    <div role="group" aria-labelledby={labelId} className="mt-3 pt-3 border-t border-border/50">
      <Label id={labelId} className="text-muted-foreground">Per-Destination Events</Label>
      <p className="text-xs text-muted-foreground mb-1.5">Override global filters for this destination. Empty = uses global.</p>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-1.5">
        {EVENT_TYPES.map((event) => (
          <div key={event} className="flex items-center gap-1.5">
            <Checkbox
              checked={destEvents.includes(event)}
              onCheckedChange={() => toggleDestEvent(event)}
              id={`dest-event-${dest._id}-${event}`}
            />
            <Label htmlFor={`dest-event-${dest._id}-${event}`} className="cursor-pointer">{event}</Label>
          </div>
        ))}
      </div>
      {destEvents.length === 0 && (
        <p className="text-xs text-muted-foreground mt-1">Using global events</p>
      )}
    </div>
  )
}

// The only switch for operational incident alerts. Unchecked removes the key,
// so an untouched destination round-trips unchanged.
function DestinationOperationsToggle({ dest, onChange }: { dest: DraftDestination; onChange: (d: DraftDestination) => void }) {
  const id = useId()

  const toggle = (checked: boolean) => {
    const { operations: _previous, ...rest } = dest
    onChange(checked ? { ...rest, operations: true } : rest)
  }

  return (
    <div className="mt-3 pt-3 border-t border-border/50">
      <div className="flex items-center gap-1.5">
        <Checkbox
          id={`${id}-operations`}
          checked={dest.operations === true}
          onCheckedChange={(checked) => toggle(checked === true)}
          aria-describedby={`${id}-operations-help`}
        />
        <Label htmlFor={`${id}-operations`} className="cursor-pointer">Operational incidents</Label>
      </div>
      <p id={`${id}-operations-help`} className="text-xs text-muted-foreground mt-1">
        Send operations.degraded when the controller detects pending withdrawals, an unreadable speaker or failing reconciliation, and operations.recovered when it clears. Event filters do not apply.
      </p>
    </div>
  )
}

function DestinationForm({ dest, onChange }: { dest: DraftDestination; onChange: (d: DraftDestination) => void }) {
  const id = useId()
  const update = (field: string, value: string) => onChange({ ...dest, [field]: value })

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-2">
      {dest.type === "slack" && (
        <>
          <div className="space-y-1 sm:col-span-2">
            <Label htmlFor={`${id}-webhook-url`} className="text-muted-foreground">Webhook URL</Label>
            <Input
              id={`${id}-webhook-url`}
              type={dest.webhook_url === "***" ? "password" : "text"}
              value={dest.webhook_url ?? ""}
              onChange={(e) => update("webhook_url", e.target.value)}
              placeholder={dest.webhook_url === "***" ? "Leave as *** to keep existing" : "https://hooks.slack.com/services/…"}
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-channel`} className="text-muted-foreground">Channel (legacy only)</Label>
            <Input id={`${id}-channel`} value={dest.channel ?? ""} onChange={(e) => update("channel", e.target.value)} placeholder="#ddos-alerts" aria-describedby={`${id}-channel-help`} className="h-8 text-xs font-mono" />
            <p id={`${id}-channel-help`} className="text-xs text-muted-foreground">
              Kept for legacy Slack integrations. An app&apos;s incoming webhook always posts to the channel it was created for and ignores this.
            </p>
          </div>
        </>
      )}
      {dest.type === "discord" && (
        <div className="space-y-1 sm:col-span-2">
          <Label htmlFor={`${id}-webhook-url`} className="text-muted-foreground">Webhook URL</Label>
          <Input
            id={`${id}-webhook-url`}
            type={dest.webhook_url === "***" ? "password" : "text"}
            value={dest.webhook_url ?? ""}
            onChange={(e) => update("webhook_url", e.target.value)}
            placeholder="https://discord.com/api/webhooks/…"
            className="h-8 text-xs font-mono"
          />
        </div>
      )}
      {dest.type === "teams" && (
        <div className="space-y-1 sm:col-span-2">
          <Label htmlFor={`${id}-webhook-url`} className="text-muted-foreground">Webhook URL</Label>
          <Input
            id={`${id}-webhook-url`}
            type={dest.webhook_url === "***" ? "password" : "text"}
            value={dest.webhook_url ?? ""}
            onChange={(e) => update("webhook_url", e.target.value)}
            placeholder="https://prod-XX.westus.logic.azure.com/…"
            className="h-8 text-xs font-mono"
          />
        </div>
      )}
      {dest.type === "telegram" && (
        <>
          <div className="space-y-1">
            <Label htmlFor={`${id}-bot-token`} className="text-muted-foreground">Bot token</Label>
            <Input
              id={`${id}-bot-token`}
              type={dest.bot_token === "***" ? "password" : "text"}
              value={dest.bot_token ?? ""}
              onChange={(e) => update("bot_token", e.target.value)}
              placeholder={dest.bot_token === "***" ? "Leave as *** to keep existing" : "123456:ABC-DEF…"}
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-chat-id`} className="text-muted-foreground">Chat ID</Label>
            <Input id={`${id}-chat-id`} value={dest.chat_id ?? ""} onChange={(e) => update("chat_id", e.target.value)} placeholder="-100123456789" className="h-8 text-xs font-mono" />
          </div>
        </>
      )}
      {dest.type === "pagerduty" && (
        <>
          <div className="space-y-1">
            <Label htmlFor={`${id}-routing-key`} className="text-muted-foreground">Routing key</Label>
            <Input
              id={`${id}-routing-key`}
              type={dest.routing_key === "***" ? "password" : "text"}
              value={dest.routing_key ?? ""}
              onChange={(e) => update("routing_key", e.target.value)}
              placeholder={dest.routing_key === "***" ? "Leave as *** to keep existing" : "routing-key"}
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-events-url`} className="text-muted-foreground">Events URL</Label>
            <Input id={`${id}-events-url`} value={dest.events_url ?? ""} onChange={(e) => update("events_url", e.target.value)} className="h-8 text-xs font-mono" />
          </div>
        </>
      )}
      {dest.type === "opsgenie" && (
        <>
          <div className="space-y-1">
            <Label htmlFor={`${id}-api-key`} className="text-muted-foreground">API Key</Label>
            <Input
              id={`${id}-api-key`}
              type={dest.api_key === "***" ? "password" : "text"}
              value={dest.api_key ?? ""}
              onChange={(e) => update("api_key", e.target.value)}
              placeholder={dest.api_key === "***" ? "Leave as *** to keep existing" : "api-key"}
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-region`} className="text-muted-foreground">Region</Label>
            <NativeSelect
              id={`${id}-region`}
              size="sm"
              value={dest.region ?? "us"}
              onChange={(event) => update("region", event.target.value)}
            >
              <NativeSelectOption value="us">US</NativeSelectOption>
              <NativeSelectOption value="eu">EU</NativeSelectOption>
            </NativeSelect>
          </div>
        </>
      )}
      {dest.type === "generic" && (
        <>
          <div className="space-y-1 sm:col-span-2">
            <Label htmlFor={`${id}-url`} className="text-muted-foreground">URL</Label>
            <Input id={`${id}-url`} value={dest.url ?? ""} onChange={(e) => update("url", e.target.value)} placeholder="https://example.com/webhook" className="h-8 text-xs font-mono" />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-secret`} className="text-muted-foreground">HMAC Secret (optional)</Label>
            <Input
              id={`${id}-secret`}
              type={dest.secret === "***" ? "password" : "text"}
              value={dest.secret ?? ""}
              onChange={(e) => update("secret", e.target.value)}
              placeholder={dest.secret === "***" ? "Leave as *** to keep existing" : "hmac-secret"}
              className="h-8 text-xs font-mono"
            />
          </div>
        </>
      )}
      <div className="sm:col-span-2">
        <DestinationEventsFilter dest={dest} onChange={onChange} />
        <DestinationOperationsToggle dest={dest} onChange={onChange} />
      </div>
    </div>
  )
}

function ReadOnlyDestCard({ dest, testResult }: { dest: AlertingDestination; testResult?: AlertingTestResult }) {
  const summary = destSummary(dest)

  return (
    <div className="bg-secondary/50 px-3 py-2.5">
      <div className="flex items-center gap-3">
        <span aria-hidden="true" className={cn("size-2.5 shrink-0 rounded-sm", DEST_COLORS[dest.type] || DEST_COLORS.generic)} />
        <div className="flex-1 min-w-0">
          <span className="text-xs font-medium">{DEST_LABELS[dest.type] ?? dest.type}</span>
          {summary ? <span className="break-all text-xs font-mono text-muted-foreground ml-2">{summary}</span> : null}
        </div>
        {testResult && (
          testResult.status === "ok" ? (
            <CheckCircle2 className="h-4 w-4 text-success shrink-0" />
          ) : (
            <div className="flex items-center gap-1 shrink-0">
              <XCircle className="h-4 w-4 text-destructive" />
              {testResult.error ? <span className="text-xs text-destructive max-w-[150px] truncate">{testResult.error}</span> : null}
            </div>
          )
        )}
      </div>
      {((dest.events && dest.events.length > 0) || dest.operations) && (
        <div className="flex flex-wrap gap-1 mt-1.5 ml-11">
          {dest.events?.map((e) => (
            <Badge key={e} variant="outline" className="py-0">{e}</Badge>
          ))}
          {dest.operations ? <Badge variant="outline" className="py-0">operational incidents</Badge> : null}
        </div>
      )}
    </div>
  )
}

export function AlertingConfigPanel({ onDirtyChange }: { onDirtyChange?: (dirty: boolean) => void }) {
  const response = useAlertingConfig()
  const { data, error, isLoading, mutate: mutateAlerting } = response
  const doc = useConfigDraft("alerting", response, getAlertingConfig)
  const { base, start, end, busy } = doc
  const { canEditAlerting, canReloadConfig } = usePermissions()
  const [testing, setTesting] = useState(false)
  const [testResults, setTestResults] = useState<AlertingTestResult[] | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const testGeneration = useRef(0)

  // Draft state for editing
  const [draft, setDraft] = useState<DraftDestination[] | null>(null)
  const [draftEvents, setDraftEvents] = useState<string[] | null>(null)
  const [editingIndex, setEditingIndex] = useState<number | null>(null)
  const [addingType, setAddingType] = useState<DestType | null>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const baseRevision = useRef<string | undefined>(undefined)
  baseRevision.current = base?.revision

  const draftPayload = draft !== null && draftEvents !== null
    ? { destinations: draft.map(stripDraftId), events: draftEvents }
    : data ? { destinations: data.destinations, events: data.events } : null

  const review = useConfigSaveReview<{ destinations: AlertingDestination[]; events: string[] }>({
    staleKey: `${data?.revision ?? ""}\u0000${base?.revision ?? ""}`,
    draftKey: configSignature(draftPayload),
    currentRevision: () => baseRevision.current,
  })

  useReloadBoundary(review.close)

  const configIdentity = JSON.stringify(data)
  useEffect(() => {
    testGeneration.current += 1
    setTestResults(null)
    setTestError(null)
    // The saved configuration changed under an open draft, so its cards'
    // saved positions may now name other destinations. Keep the edits, but
    // treat every card like an added one: no result until a new draft.
    setDraft((prev) => prev?.map((dest) => ({ ...dest, _source: undefined })) ?? null)
  }, [configIdentity])

  const isEditing = draft !== null

  const initDraft = useCallback(() => {
    if (!data) return
    setDraft(data.destinations.map(toDraft))
    setDraftEvents([...data.events])
    setEditingIndex(null)
    start()
  }, [data, start])

  const discardDraft = useCallback(() => {
    setDraft(null)
    setDraftEvents(null)
    setEditingIndex(null)
    setAddingType(null)
    end()
  }, [end])

  const hasChanges = useMemo(() => {
    if (!draft || !draftEvents || !base) return false
    const strippedDraft = draft.map(stripDraftId)

    return canonicalDestinations(strippedDraft) !== canonicalDestinations(base.destinations) ||
      JSON.stringify(draftEvents) !== JSON.stringify(base.events)
  }, [draft, draftEvents, base])

  useUnsavedChanges(hasChanges)
  useLayoutEffect(() => onDirtyChange?.(hasChanges), [hasChanges, onDirtyChange])

  // An editor without changes follows the controller.
  const follow = doc.newer !== null && !hasChanges
  useEffect(() => {
    if (follow) initDraft()
  }, [follow, initDraft])

  const handleSave = async () => {
    if (!draft || !draftEvents || !base) return
    const payload = { destinations: draft.map(stripDraftId), events: draftEvents }

    const reviewData = alertingReview(
      { destinations: base.destinations, events: base.events },
      payload,
      {
        before: base.destinations.map((_, index) => `saved:${index}`),
        after: draft.map((dest) => dest._source === undefined ? `new:${dest._id}` : `saved:${dest._source}`),
      },
    )

    if (!reviewData.changed) {
      review.noChange()

      return
    }

    try {
      await review.request({
        ...reviewData,
        revision: base.revision,
        payload,
        returnFocus: saveButton,
        save: async (next) => {
          testGeneration.current += 1
          setTestResults(null)
          setTestError(null)

          const saved = await doc.save((revision) => updateAlertingConfig({
            destinations: next.destinations,
            events: next.events,
            revision,
          }))

          if (!saved) return { saved: false }
          // Results name positions in the configuration that was just replaced.
          setTestResults(null)
          discardDraft()
          toast.success("Alerting config saved and reloaded", { subject: "alerting" })

          return { saved: true }
        },
      })
    } catch (error_) {
      const error = error_ instanceof Error ? error_ : new Error("Failed to save alerting config")

      toast.error(serverErrors(error).join("; "), { subject: "alerting" })
    }
  }

  const handleTest = async () => {
    const generation = ++testGeneration.current
    setTesting(true)
    setTestResults(null)
    setTestError(null)

    try {
      const response = await testAlerting()

      if (generation === testGeneration.current) setTestResults(response.results)
    } catch (error_) {
      if (generation === testGeneration.current) setTestError(error_ instanceof Error ? apiErrorMessage(error_) : "Test failed")
    } finally {
      setTesting(false)
    }
  }

  const addDest = useCallback((type: DestType) => {
    setDraft((prev) => {
      const current = prev ?? []
      const next = [...current, emptyDest(type)]
      setEditingIndex(current.length)

      return next
    })
    setAddingType(null)
  }, [])

  const removeDest = useCallback((index: number) => {
    setDraft((prev) => (prev ?? []).filter((_, i) => i !== index))

    if (editingIndex === index) setEditingIndex(null)
    else if (editingIndex !== null && editingIndex > index) setEditingIndex(editingIndex - 1)
  }, [editingIndex])

  const updateDest = useCallback((index: number, updated: DraftDestination) => {
    setDraft((prev) => (prev ?? []).map((d, i) => (i === index ? updated : d)))
  }, [])

  const toggleEvent = useCallback((event: string) => {
    setDraftEvents((prev) => {
      if (!prev) return prev

      return prev.includes(event) ? prev.filter((e) => e !== event) : [...prev, event]
    })
  }, [])

  const readOnlyDestinations = useMemo(() => {
    if (!data) return []

    return data.destinations.map((dest, i) => ({
      ...dest,
      _id: `readonly-${dest.type}-${destSummary(dest)}-${i}`,
      _source: i,
    }))
  }, [data])

  if (isLoading && !error) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Alert destinations</CardTitle>
        </CardHeader>
        <LoadingRows label="Loading alerting configuration" rows={2} />
      </Card>
    )
  }

  if (error && !data) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Alert destinations</CardTitle>
        </CardHeader>
        <ErrorState
          title="Unable to load alerting configuration"
          detail={apiErrorMessage(error, "Alerts keep using the running configuration; retry, or check that the controller is reachable.")}
          onRetry={() => { void mutateAlerting() }}
        />
      </Card>
    )
  }

  if (!data) return null

  // Read-only mode
  if (!canEditAlerting) {
    return (
      <div className="space-y-3">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>Alert destinations</CardTitle>
              {canReloadConfig ? (
                <Button variant="outline" size="sm" onClick={handleTest} disabled={testing || busy}>
                  {testing ? <Loader2 className="h-3 w-3 mr-1.5 animate-spin" /> : <Send className="h-3 w-3 mr-1.5" />}
                  Send test alert
                </Button>
              ) : null}
            </div>
          </CardHeader>
          {data.destinations.length === 0 ? (
            <EmptyState
              title="No alert destinations configured"
              description="Alerts are not being delivered anywhere. An operator with alerting access can add a destination."
            />
          ) : (
            <CardContent className="space-y-2">
              {/* Results are keyed by configuration position, not result order. */}
              {data.destinations.map((dest, i) => (
                <ReadOnlyDestCard key={`${dest.type}-${i}`} dest={dest} testResult={testResults?.find((result) => result.index === i)} />
              ))}
            </CardContent>
          )}
        </Card>
        {data.events.length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle>Event filters</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-1.5">
                {data.events.map((event) => (
                  <Badge key={event} variant="outline">{event}</Badge>
                ))}
              </div>
            </CardContent>
          </Card>
        )}
        {testError && (
          <div className="flex items-center gap-2 p-3 bg-destructive/10 border border-destructive/50 text-sm">
            <AlertCircle className="h-4 w-4 text-destructive shrink-0" />
            <span className="text-destructive text-xs">{testError}</span>
          </div>
        )}
      </div>
    )
  }

  // Editable mode
  const destinations = isEditing ? draft : readOnlyDestinations
  const events = isEditing && draftEvents ? draftEvents : data.events

  return (
    <fieldset disabled={busy} className="min-w-0 space-y-3 disabled:pointer-events-none">
      {review.notice ? <p role="status" className="text-xs text-muted-foreground">{review.notice}</p> : null}
      {review.dialog}
      {doc.protectionDialog}
      {/* Action bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {!isEditing ? (
            <Button variant="outline" size="sm" onClick={initDraft}>
              <Pencil className="h-3.5 w-3.5 mr-1.5" />
              Edit
            </Button>
          ) : (
            addingType === null ? (
              <div className="relative">
                <Plus className="pointer-events-none absolute top-1/2 left-3 z-10 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
                <NativeSelect
                  aria-label="Add destination"
                  className="w-44 [&_select]:pl-9 [&_select]:text-foreground"
                  size="sm"
                  value=""
                  onChange={(event) => {
                    const type = DEST_TYPES.find((t) => t === event.target.value)

                    if (type) addDest(type)
                  }}
                >
                  <NativeSelectOption value="" disabled>Add destination</NativeSelectOption>
                  {DEST_TYPES.map((t) => (
                    <NativeSelectOption key={t} value={t}>{DEST_LABELS[t]}</NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
            ) : null
          )}
          <Button variant="outline" size="sm" onClick={handleTest} disabled={testing || busy}>
            {testing ? <Loader2 className="h-3 w-3 mr-1.5 animate-spin" /> : <Send className="h-3 w-3 mr-1.5" />}
            Test
          </Button>
        </div>
        {isEditing && (
          <div className="flex flex-wrap items-center gap-2">
            {hasChanges && (
              <StatusPill tone="warning">Unsaved changes</StatusPill>
            )}
            <Button variant="ghost" size="sm" onClick={discardDraft} disabled={doc.conflict === "version_changed"}>
              <Undo2 className="h-3.5 w-3.5 mr-1.5" />
              Discard
            </Button>
            <Button ref={saveButton} size="sm" onClick={handleSave} disabled={!hasChanges || doc.saveBlocked}>
              <Save className="h-3.5 w-3.5 mr-1.5" />
              {busy ? "Saving…" : "Save"}
            </Button>
          </div>
        )}
      </div>

      <ConfigAlerts
        draft={doc}
        toText={(saved) => alertingText(saved).text}
        mine={() => alertingText({ destinations: destinations.map(stripDraftId), events })}
        note="Use the copy of your draft as a reference while you make the change again."
        onLoad={initDraft}
      />

      {/* Destinations */}
      <Card>
        <CardHeader>
          <CardTitle>Alert destinations</CardTitle>
        </CardHeader>
        <CardContent className={cn("space-y-2", destinations.length === 0 && "p-0")}>
          {destinations.length === 0 ? (
            <EmptyState
              title={isEditing ? "No destinations in this draft" : "No alert destinations configured"}
              description={isEditing
                ? "Use “Add destination” above, or discard the draft. Saving with none stops alert delivery."
                : "Alerts are not being delivered anywhere. Choose Edit to add a destination."}
            />
          ) : (
            destinations.map((dest, i) => {
              const isEditingThis = isEditing && editingIndex === i

              // Match the saved-configuration position the card came from:
              // filter skips shift the results array, and draft removals and
              // additions shift card positions, so neither names this card.
              const result = dest._source === undefined
                ? undefined
                : testResults?.find((entry) => entry.index === dest._source)

              if (isEditingThis) {
                return (
                  <Card key={dest._id} className="border-primary/30 ring-1 ring-primary/10">
                    <CardContent>
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <span aria-hidden="true" className={cn("size-2.5 shrink-0 rounded-sm", DEST_COLORS[dest.type] || DEST_COLORS.generic)} />
                          <span className="text-xs font-medium">{DEST_LABELS[dest.type]}</span>
                        </div>
                        <div className="flex items-center gap-1">
                          <Button variant="ghost" size="sm" className="h-7" onClick={() => setEditingIndex(null)}>Done</Button>
                          <Button variant="ghost" size="icon" className="h-7 w-7 text-destructive hover:text-destructive" onClick={() => removeDest(i)} aria-label={`Remove ${DEST_LABELS[dest.type] ?? dest.type} destination ${i + 1}`}>
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </div>
                      <DestinationForm dest={dest} onChange={(d) => updateDest(i, d)} />
                    </CardContent>
                  </Card>
                )
              }

              return (
                <div key={dest._id} className="flex items-center gap-3 bg-secondary/50 px-3 py-2.5">
                  <span aria-hidden="true" className={cn("size-2.5 shrink-0 rounded-sm", DEST_COLORS[dest.type] || DEST_COLORS.generic)} />
                  <div className="flex-1 min-w-0">
                    <span className="text-xs font-medium">{DEST_LABELS[dest.type] ?? dest.type}</span>
                    {destSummary(dest) ? <span className="break-all text-xs font-mono text-muted-foreground ml-2">{destSummary(dest)}</span> : null}
                  </div>
                  {result && (
                    result.status === "ok" ? (
                      <CheckCircle2 className="h-4 w-4 text-success shrink-0" />
                    ) : (
                      <div className="flex items-center gap-1 shrink-0">
                        <XCircle className="h-4 w-4 text-destructive" />
                        {result.error ? (
                          <span className="text-xs text-destructive max-w-[150px] truncate">
                            {result.error}
                          </span>
                        ) : null}
                      </div>
                    )
                  )}
                  {isEditing ? (
                    <div className="flex items-center gap-1 shrink-0">
                      <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => setEditingIndex(i)} aria-label={`Edit ${DEST_LABELS[dest.type] ?? dest.type} destination ${i + 1}`}>
                        <Pencil className="h-3.5 w-3.5" />
                      </Button>
                      <Button variant="ghost" size="icon" className="h-7 w-7 text-destructive hover:text-destructive" onClick={() => removeDest(i)} aria-label={`Remove ${DEST_LABELS[dest.type] ?? dest.type} destination ${i + 1}`}>
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  ) : null}
                </div>
              )
            })
          )}
        </CardContent>
      </Card>

      {/* Event filters */}
      <Card>
        <CardHeader>
          <CardTitle>Event filters</CardTitle>
          <p className="text-xs text-muted-foreground mt-0.5">
            {isEditing ? "Select which events trigger alerts (empty = all events)" : "Events that trigger alerts (empty = all)"}
          </p>
        </CardHeader>
        <CardContent>
          {isEditing ? (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              {EVENT_TYPES.map((event) => (
                <div key={event} className="flex items-center gap-2">
                  <Checkbox
                    checked={events.includes(event)}
                    onCheckedChange={() => toggleEvent(event)}
                    id={`event-${event}`}
                  />
                  <Label htmlFor={`event-${event}`} className="cursor-pointer">{event}</Label>
                </div>
              ))}
            </div>
          ) : events.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {events.map((event) => (
                <Badge key={event} variant="outline">{event}</Badge>
              ))}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">All events (no filter)</p>
          )}
        </CardContent>
      </Card>

      {testError && (
        <div className="flex items-center gap-2 p-3 bg-destructive/10 border border-destructive/50 text-sm">
          <AlertCircle className="h-4 w-4 text-destructive shrink-0" />
          <span className="text-destructive text-xs">{testError}</span>
        </div>
      )}
    </fieldset>
  )
}
