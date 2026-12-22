"use client"

import { useCallback, useMemo, useState, useId, useRef, useEffect } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { StatusPill } from "@/components/dashboard/status-pill"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Checkbox } from "@/components/ui/checkbox"
import { Loader2, Send, CheckCircle2, XCircle, AlertCircle, Plus, Trash2, Pencil, Save, Undo2 } from "lucide-react"
import { useAlertingConfig } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { useConfigRevision, useUnsavedChangesWarning } from "@/hooks/use-config-revision"
import {
  apiErrorMessage,
  serverErrors,
  testAlerting,
  updateAlertingConfig,
  type AlertingConfigResponse,
  type AlertingDestination,
  type AlertingTestResult,
} from "@/lib/api"
import {
  alertingChanges,
  alertingMissingSecretIndices,
  stableEqual,
} from "@/lib/config-revision"
import { toast } from "sonner"
import { cn } from "@/lib/utils"
import { EmptyState, ErrorState, LoadingRows } from "@/components/dashboard/states"
import {
  ConfigRevisionAlerts,
  ConfigSyncError,
  DiscardDraftDialog,
} from "@/components/dashboard/config-revision"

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
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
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

function secretValueFor(dest: AlertingDestination): string | undefined {
  switch (dest.type) {
    case "slack":
    case "discord":
    case "teams":
      return dest.webhook_url
    case "telegram":
      return dest.bot_token
    case "pagerduty":
      return dest.routing_key
    case "opsgenie":
      return dest.api_key
    case "generic":
      return dest.secret
  }
}

function DestinationForm({
  dest,
  onChange,
  requiresSecretReentry = false,
}: {
  dest: DraftDestination
  onChange: (d: DraftDestination) => void
  requiresSecretReentry?: boolean
}) {
  const id = useId()
  const update = (field: string, value: string) => onChange({ ...dest, [field]: value })
  const secretValue = secretValueFor(dest)

  const secretPlaceholder = (fallback: string) => (
    secretValue === "***"
      ? requiresSecretReentry ? "Enter the secret again" : "Leave as *** to keep existing"
      : fallback
  )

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
              placeholder={secretPlaceholder("https://hooks.slack.com/services/…")}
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
              placeholder={secretPlaceholder("123456:ABC-DEF…")}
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
              placeholder={secretPlaceholder("routing-key")}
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
              placeholder={secretPlaceholder("api-key")}
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-region`} className="text-muted-foreground">Region</Label>
            <Select value={dest.region ?? "us"} onValueChange={(v) => update("region", v)}>
              <SelectTrigger id={`${id}-region`} className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="us">US</SelectItem>
                <SelectItem value="eu">EU</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </>
      )}
      {dest.type === "generic" && (
        <>
          <div className="space-y-1 sm:col-span-2">
            <Label htmlFor={`${id}-url`} className="text-muted-foreground">URL</Label>
            <Input
              id={`${id}-url`}
              type={dest.url === "***" ? "password" : "text"}
              value={dest.url ?? ""}
              onChange={(e) => update("url", e.target.value)}
              placeholder={dest.url === "***"
                ? requiresSecretReentry ? "Enter the secret again" : "Leave as *** to keep existing"
                : "https://example.com/webhook"}
              className="h-8 text-xs font-mono"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-secret`} className="text-muted-foreground">HMAC Secret (optional)</Label>
            <Input
              id={`${id}-secret`}
              type={dest.secret === "***" ? "password" : "text"}
              value={dest.secret ?? ""}
              onChange={(e) => update("secret", e.target.value)}
              placeholder={secretPlaceholder("hmac-secret")}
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
          {summary ? <span className="text-xs font-mono text-muted-foreground ml-2">{summary}</span> : null}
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

interface AlertingSnapshot {
  destinations: AlertingDestination[]
  events: string[]
}

const alertingSnapshot = (response: AlertingConfigResponse): AlertingSnapshot => ({
  destinations: response.destinations,
  events: response.events,
})

const alertingEquals = (a: AlertingSnapshot, b: AlertingSnapshot) => stableEqual(a, b)

export function AlertingConfigPanel() {
  const { data, error, isLoading, mutate: mutateAlerting } = useAlertingConfig()
  const { canEditAlerting, canReloadConfig } = usePermissions()
  const [testing, setTesting] = useState(false)
  const [testResults, setTestResults] = useState<AlertingTestResult[] | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [discarding, setDiscarding] = useState(false)
  const [toolbarDiscardOpen, setToolbarDiscardOpen] = useState(false)
  const testGeneration = useRef(0)

  // Draft state for editing
  const [draft, setDraft] = useState<DraftDestination[] | null>(null)
  const [draftEvents, setDraftEvents] = useState<string[] | null>(null)
  const [editingIndex, setEditingIndex] = useState<number | null>(null)
  const [addingType, setAddingType] = useState<DestType | null>(null)

  const draftSnapshot = useMemo<AlertingSnapshot | null>(() => (
    draft && draftEvents ? { destinations: draft.map(stripDraftId), events: draftEvents } : null
  ), [draft, draftEvents])

  const revision = useConfigRevision<AlertingConfigResponse, AlertingSnapshot>({
    server: data,
    error,
    mutate: mutateAlerting,
    extract: alertingSnapshot,
    equals: alertingEquals,
    draft: draftSnapshot,
    onFollow: (snapshot) => {
      setDraft(snapshot.destinations.map(toDraft))
      setDraftEvents([...snapshot.events])
    },
  })

  const latest = revision.latestSnapshot
  const base = revision.baseSnapshot
  const display = latest ?? base ?? (data ? alertingSnapshot(data) : null)
  const latestFingerprint = useMemo(() => JSON.stringify(latest ?? null), [latest])
  const latestReady = useRef(false)
  const latestSeen = useRef(latestFingerprint)

  useEffect(() => {
    if (!latest) return

    if (!latestReady.current) {
      latestReady.current = true
      latestSeen.current = latestFingerprint

      return
    }

    if (latestSeen.current === latestFingerprint) return
    latestSeen.current = latestFingerprint
    testGeneration.current += 1
    setTestResults(null)
    setTestError(null)
    // The saved configuration changed under an open draft, so its cards'
    // saved positions may now name other destinations. Keep the edits, but
    // treat every card like an added one: no result until a new draft.
    setDraft((prev) => prev?.map((dest) => ({ ...dest, _source: undefined })) ?? null)
  }, [latest, latestFingerprint])

  const isEditing = draft !== null
  const hasChanges = revision.dirty

  useUnsavedChangesWarning(hasChanges)

  const exitDraft = useCallback(() => {
    setDraft(null)
    setDraftEvents(null)
    setEditingIndex(null)
    setAddingType(null)
  }, [])

  const initDraft = useCallback(() => {
    const snapshot = base ?? latest ?? (data ? alertingSnapshot(data) : null)

    if (!snapshot) return
    revision.clearConflict()
    setDraft(snapshot.destinations.map(toDraft))
    setDraftEvents([...snapshot.events])
    setEditingIndex(null)
    setAddingType(null)
  }, [base, latest, data, revision])

  const handleDiscard = useCallback(async () => {
    setDiscarding(true)

    try {
      const fresh = await revision.discardDraft()

      if (fresh) {
        exitDraft()
        setToolbarDiscardOpen(false)
        setTestResults(null)
        setTestError(null)
      }
    } finally {
      setDiscarding(false)
    }
  }, [revision, exitDraft])

  const missingSecretIndices = useMemo(() => (
    draft && draftEvents
      ? alertingMissingSecretIndices(draft.map(stripDraftId), base?.destinations ?? [])
      : []
  ), [draft, draftEvents, base])

  const handleSave = useCallback(async () => {
    if (!draft || !draftEvents || !revision.baseRevision) return

    if (missingSecretIndices.length > 0) {
      setEditingIndex(missingSecretIndices[0]!)

      return
    }

    setSaving(true)
    testGeneration.current += 1
    setTestResults(null)
    setTestError(null)

    try {
      const response = await updateAlertingConfig({
        destinations: draft.map(stripDraftId),
        events: draftEvents,
        revision: revision.baseRevision,
      })

      await revision.commitSave(response)
      // Results name positions in the configuration that was just replaced.
      setTestResults(null)
      exitDraft()
      toast.success("Alerting config saved and reloaded")
    } catch (e) {
      const saveError = e instanceof Error ? e : new Error("Failed to save alerting config")

      if (await revision.reportConflict(saveError)) return
      toast.error(serverErrors(saveError).join("; "))
    } finally {
      setSaving(false)
    }
  }, [draft, draftEvents, revision, missingSecretIndices, exitDraft])

  const handleTest = async () => {
    const generation = ++testGeneration.current
    setTesting(true)
    setTestResults(null)
    setTestError(null)

    try {
      const response = await testAlerting()

      if (generation === testGeneration.current) setTestResults(response.results)
    } catch (e) {
      if (generation === testGeneration.current) setTestError(e instanceof Error ? apiErrorMessage(e) : "Test failed")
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
    if (!display) return []

    return display.destinations.map((dest, i) => ({
      ...dest,
      _id: `readonly-${dest.type}-${destSummary(dest)}-${i}`,
      _source: i,
    }))
  }, [display])

  if (isLoading && !error && !display) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Alert destinations</CardTitle>
        </CardHeader>
        <LoadingRows label="Loading alerting configuration" rows={2} />
      </Card>
    )
  }

  if (error && !display) {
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

  if (!display) return null

  const summary = base && latest ? alertingChanges(base, latest) : ""

  // Read-only mode
  if (!canEditAlerting) {
    return (
      <div className="space-y-3">
        {revision.syncError ? (
          <ConfigSyncError
            error={revision.syncError}
            onRetry={() => { void revision.refresh() }}
            retrying={revision.refreshing}
          />
        ) : null}
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>Alert destinations</CardTitle>
              {canReloadConfig ? (
                <Button variant="outline" size="sm" onClick={handleTest} disabled={testing || saving}>
                  {testing ? <Loader2 className="h-3 w-3 mr-1.5 animate-spin" /> : <Send className="h-3 w-3 mr-1.5" />}
                  Send test alert
                </Button>
              ) : null}
            </div>
          </CardHeader>
          {display.destinations.length === 0 ? (
            <EmptyState
              title="No alert destinations configured"
              description="Alerts are not being delivered anywhere. An operator with alerting access can add a destination."
            />
          ) : (
            <CardContent className="space-y-2">
              {/* Results are keyed by configuration position, not result order. */}
              {display.destinations.map((dest, i) => (
                <ReadOnlyDestCard key={`${dest.type}-${i}`} dest={dest} testResult={testResults?.find((result) => result.index === i)} />
              ))}
            </CardContent>
          )}
        </Card>
        {display.events.length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle>Event filters</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-1.5">
                {display.events.map((event) => (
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
  const destinations = isEditing ? draft! : readOnlyDestinations
  const events = isEditing ? draftEvents! : display.events

  return (
    <div className="space-y-3">
      {isEditing ? (
        <ConfigRevisionAlerts
          conflictKind={hasChanges ? revision.conflictKind : null}
          summary={summary}
          reviewOpen={revision.reviewOpen}
          reviewContent={latest ? (
            <div className="space-y-2">
              <p>{summary}</p>
              <ul className="space-y-1">
                {latest.destinations.map((dest, index) => {
                  const summary = destSummary(dest)

                  return (
                    <li key={`${dest.type}-${index}`} className="font-mono">
                      {DEST_LABELS[dest.type] ?? dest.type}
                      {summary && summary !== "***" ? ` · ${summary}` : ""}
                      {dest.operations ? " · operational incidents" : ""}
                      {dest.events && dest.events.length > 0 ? ` · ${dest.events.join(", ")}` : ""}
                    </li>
                  )
                })}
              </ul>
              <p>Event filters: {latest.events.length > 0 ? latest.events.join(", ") : "all events"}</p>
            </div>
          ) : undefined}
          syncError={revision.syncError}
          refreshing={revision.refreshing}
          disabled={saving || discarding}
          onReview={() => revision.setReviewOpen(true)}
          onCloseReview={() => revision.setReviewOpen(false)}
          onKeepDraft={() => revision.rebaseDraft()}
          onRefresh={() => { void revision.refresh() }}
          onDiscard={handleDiscard}
        />
      ) : revision.syncError ? (
        <ConfigSyncError
          error={revision.syncError}
          onRetry={() => { void revision.refresh() }}
          retrying={revision.refreshing}
        />
      ) : null}

      {isEditing && missingSecretIndices.length > 0 ? (
        <div
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-xs space-y-2"
        >
          <p className="font-medium text-destructive">
            Re-enter the secret for a destination that is no longer in the newer configuration.
          </p>
          <p className="text-muted-foreground">
            The masked secret cannot be kept because the newer configuration does not contain that destination. Re-enter the secret or remove the destination before saving.
          </p>
          <div className="flex flex-wrap gap-2">
            {missingSecretIndices.map((index) => {
              const dest = draft?.[index]

              if (!dest) return null

              return (
                <Button
                  key={dest._id}
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setEditingIndex(index)}
                >
                  Re-enter secret for {DEST_LABELS[dest.type] ?? dest.type}
                </Button>
              )
            })}
          </div>
        </div>
      ) : null}

      {/* Action bar */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          {!isEditing ? (
            <Button variant="outline" size="sm" onClick={initDraft}>
              <Pencil className="h-3.5 w-3.5 mr-1.5" />
              Edit
            </Button>
          ) : (
            <>
              {addingType === null ? (
                <Select
                  onValueChange={(v) => {
                    const type = DEST_TYPES.find((t) => t === v)

                    if (type) addDest(type)
                  }}
                >
                  <SelectTrigger className="w-44 h-8">
                    <Plus className="h-3.5 w-3.5 mr-1" />
                    <span>Add destination</span>
                  </SelectTrigger>
                  <SelectContent>
                    {DEST_TYPES.map((t) => (
                      <SelectItem key={t} value={t}>{DEST_LABELS[t]}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : null}
            </>
          )}
          <Button variant="outline" size="sm" onClick={handleTest} disabled={testing || saving || discarding}>
            {testing ? <Loader2 className="h-3 w-3 mr-1.5 animate-spin" /> : <Send className="h-3 w-3 mr-1.5" />}
            Test
          </Button>
        </div>
        {isEditing && (
          <div className="flex items-center gap-2">
            {hasChanges && (
              <StatusPill tone="warning">Unsaved changes</StatusPill>
            )}
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setToolbarDiscardOpen(true)}
              disabled={saving || discarding}
            >
              <Undo2 className="h-3.5 w-3.5 mr-1.5" />
              Discard
            </Button>
            <Button
              size="sm"
              onClick={handleSave}
              disabled={!hasChanges || saving || discarding || revision.saveBlocked || missingSecretIndices.length > 0}
            >
              <Save className="h-3.5 w-3.5 mr-1.5" />
              {saving ? "Saving…" : "Save"}
            </Button>
          </div>
        )}
      </div>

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
                      <DestinationForm
                        dest={dest}
                        onChange={(d) => updateDest(i, d)}
                        requiresSecretReentry={missingSecretIndices.includes(i)}
                      />
                    </CardContent>
                  </Card>
                )
              }

              return (
                <div key={dest._id} className="flex items-center gap-3 bg-secondary/50 px-3 py-2.5">
                  <span aria-hidden="true" className={cn("size-2.5 shrink-0 rounded-sm", DEST_COLORS[dest.type] || DEST_COLORS.generic)} />
                  <div className="flex-1 min-w-0">
                    <span className="text-xs font-medium">{DEST_LABELS[dest.type] ?? dest.type}</span>
                    {destSummary(dest) ? <span className="text-xs font-mono text-muted-foreground ml-2">{destSummary(dest)}</span> : null}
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
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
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

      <DiscardDraftDialog
        open={toolbarDiscardOpen}
        onOpenChange={setToolbarDiscardOpen}
        onConfirm={() => { void handleDiscard().finally(() => setToolbarDiscardOpen(false)) }}
        busy={discarding}
      />
    </div>
  )
}
