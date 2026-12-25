"use client"

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { AlertCircle, Loader2, Pencil, Plus, Send, Trash2, TriangleAlert } from "lucide-react"
import { DestinationForm, NewsFields, type DraftDestination } from "@/components/dashboard/alert-form"
import { AlertsView, type AlertRow } from "@/components/dashboard/alert-list"
import { ConfigAlerts } from "@/components/dashboard/config-alerts"
import { useConfigSaveReview } from "@/components/dashboard/config-save-review"
import { splitErrors, type FieldPatterns } from "@/components/dashboard/correlation/editor-dialog"
import { elementOf, mainContent, Statement } from "@/components/dashboard/details"
import { SaveBar } from "@/components/dashboard/playbook-editor"
import { ErrorState, LoadingRows, StaleState } from "@/components/dashboard/states"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { toast } from "@/components/ui/toast"
import { useAlertingConfig } from "@/hooks/use-api"
import { useConfigDraft, useReloadBoundary } from "@/hooks/use-config-draft"
import { usePermissions } from "@/hooks/use-permissions"
import { useUnsavedChanges } from "@/hooks/use-unsaved-changes"
import { useUrlFilters } from "@/hooks/use-url-filters"
import { alertingText, canonicalDestinations, DEST_TYPES, destColor, destId, destLabel, hasKeptSecret, stripSavedIndex, type DestType } from "@/lib/alert-destinations"
import { newsWords } from "@/lib/alert-news"
import { apiErrorMessage, getAlertingConfig, serverErrors, testAlerting, updateAlertingConfig, type AlertingDestination, type AlertingTestResult } from "@/lib/api"
import { alertingReview, configSignature } from "@/lib/config-change-review"
import { cn } from "@/lib/utils"

function newId(): string {
  return Math.random().toString(36).slice(2, 10)
}

function emptyDest(type: DestType): DraftDestination {
  const base = { _id: newId() }

  switch (type) {
    case "slack": return { ...base, type, webhook_url: "", channel: "" }
    case "discord": return { ...base, type, webhook_url: "" }
    case "teams": return { ...base, type, webhook_url: "" }
    case "telegram": return { ...base, type, bot_token: "", chat_id: "" }
    case "pagerduty": return { ...base, type, routing_key: "", events_url: "https://events.pagerduty.com/v2/enqueue" }
    case "opsgenie": return { ...base, type, api_key: "", region: "us" }
    case "generic": return { ...base, type, url: "", secret: "" }
  }
}

function toDraft(d: AlertingDestination, index: number): DraftDestination {
  const clean = stripSavedIndex(d)

  return { ...clean, _id: newId(), _source: d.saved_index ?? index, _saved: clean }
}

function stripDraftId(d: DraftDestination): AlertingDestination {
  const { _id, _source, _saved, saved_index: _savedIndex, ...rest } = d

  return rest
}

function toPutDestination(d: DraftDestination): AlertingDestination {
  const clean = stripDraftId(d)

  return d._source === undefined ? clean : { ...clean, saved_index: d._source }
}

/** What the controller had against a save, with the destinations as they were sent. */
interface Refusal { ids: string[]; errors: string[] }

const refusedId = ({ ids }: Refusal, error: string) => ids[Number(/^destination\[(\d+)\]/.exec(error)?.[1] ?? -1)]

const FIELD_PATTERNS: FieldPatterns = (["webhook_url", "channel", "bot_token", "chat_id", "routing_key", "events_url", "api_key", "region", "url", "secret"] as const)
  .map((field) => [new RegExp(`^destination\\[\\d+\\] \\([a-z]+\\): ${field}\\b`), field])

/** Whether it is not what is saved. */
const isChanged = (dest: DraftDestination) => dest._saved !== undefined && canonicalDestinations([stripDraftId(dest)]) !== canonicalDestinations([dest._saved])

const NO_FILTERS: readonly never[] = []
/** For a form that takes the place of the button that opened it. */
const takeFocus = (element: HTMLElement | null) => element?.focus()
const plain = (actions?: ReactNode) => actions

interface AlertingConfigPanelProps {
  /** The title of the page with these buttons. */
  header?: (actions?: ReactNode) => ReactNode
  onDirtyChange?: (dirty: boolean) => void
}

/** Where prefixd sends its news, and which. For those who can change it, with a draft. */
export function AlertingConfigPanel({ header = plain, onDirtyChange }: AlertingConfigPanelProps) {
  const response = useAlertingConfig()
  const { data, error, mutate: mutateAlerting } = response
  const doc = useConfigDraft("alerting", response, getAlertingConfig)
  const { base, start, end, busy } = doc
  const { canEditAlerting } = usePermissions()
  const { select } = useUrlFilters(NO_FILTERS)
  const [testing, setTesting] = useState(false)
  const [testResults, setTestResults] = useState<AlertingTestResult[] | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const testGeneration = useRef(0)

  // Draft state for editing
  const [draft, setDraft] = useState<DraftDestination[] | null>(null)
  const [draftEvents, setDraftEvents] = useState<string[] | null>(null)
  /** What is open: a destination by its ID, or the choice for all of them. */
  const [editing, setEditing] = useState<string | null>(null)
  const [refusal, setRefusal] = useState<Refusal | null>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const changeButton = useRef<HTMLButtonElement>(null)
  /** What gets the focus once the form is gone. */
  const returnTo = useRef<(() => HTMLElement | null) | null>(null)
  const baseRevision = useRef<string | undefined>(undefined)
  baseRevision.current = base?.revision

  const draftPayload = draft !== null && draftEvents !== null
    ? { destinations: draft.map(toPutDestination), events: draftEvents }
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

  const initDraft = useCallback(() => {
    if (!data) return null
    const next = data.destinations.map(toDraft)
    setDraft(next)
    setDraftEvents([...data.events])
    setEditing(null)
    setRefusal(null)
    start()

    return next
  }, [data, start])

  const discardDraft = useCallback(() => {
    setDraft(null)
    setDraftEvents(null)
    setEditing(null)
    setRefusal(null)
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

  // An editor without changes follows the controller, with the same form open.
  const follow = doc.newer !== null && !hasChanges
  useEffect(() => {
    if (!follow) return
    const open = draft?.findIndex(({ _id }) => _id === editing) ?? -1
    const next = initDraft()

    if (editing === "news") setEditing(editing)
    else if (open >= 0 && next?.[open]?.type === draft?.[open]?.type) setEditing(next?.[open]?._id ?? null)
  }, [follow, initDraft, draft, editing])

  useLayoutEffect(() => {
    if (!returnTo.current) return
    returnTo.current()?.focus()
    returnTo.current = null
  })

  const handleSave = async () => {
    if (!draft || !draftEvents || !base) return
    const payload = { destinations: draft.map(toPutDestination), events: draftEvents }
    setRefusal(null)

    const reviewData = alertingReview(
      {
        destinations: base.destinations.map((dest, index) => ({
          ...stripSavedIndex(dest),
          saved_index: dest.saved_index ?? index,
        })),
        events: base.events,
      },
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
          toast.success("Alerts saved. The controller uses them now.", { subject: "alerting" })

          return { saved: true }
        },
      })
    } catch (error_) {
      setRefusal({ ids: draft.map(({ _id }) => _id), errors: error_ instanceof Error ? serverErrors(error_) : ["Failed to save the alerts"] })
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

  if (!data) {
    return (
      <div className="grid gap-4">
        {header()}
        <Card className="gap-0 py-0">
          {error ? (
            <ErrorState
              title="The alerts could not be loaded"
              detail={apiErrorMessage(error, "What the controller uses is unchanged.")}
              onRetry={() => { void mutateAlerting() }}
            />
          ) : <LoadingRows label="Loading the alerts" />}
        </Card>
      </div>
    )
  }

  const destinations: DraftDestination[] = draft ?? data.destinations.map((dest, index) => ({ ...stripSavedIndex(dest), _id: `saved-${index}`, _source: dest.saved_index ?? index }))
  const events = draftEvents ?? data.events
  // The controller tests what it uses, which is not the draft.
  const tested = data.destinations.length

  // Results name positions in the saved configuration. A draft can have moved,
  // removed or added some, so neither the place of a result nor that of a row is used.
  const rows: AlertRow[] = destinations.map((dest) => ({
    key: dest._id,
    dest: stripDraftId(dest),
    isDraft: draft !== null && (dest._saved === undefined ? "new" : isChanged(dest) ? "changed" : null),
    needsSecret: draft !== null && !doc.saveBlocked && dest._source === undefined && dest._saved !== undefined && hasKeptSecret(dest),
    result: dest._source === undefined ? undefined : testResults?.find(({ index }) => index === dest._source),
  }))

  const test = canEditAlerting && tested > 0 ? (
    <Button variant="outline" size="sm" className="w-fit" onClick={() => { void handleTest() }} disabled={testing || busy}>
      {testing ? <Loader2 className="animate-spin motion-reduce:animate-none" aria-hidden="true" /> : <Send aria-hidden="true" />}{testing ? "Sending…" : `Send a test message${tested > 1 ? ` to all ${tested}` : ""}${hasChanges ? " as saved" : ""}`}
    </Button>
  ) : undefined

  const pagers = [...new Set(data.destinations.filter(({ type }) => type === "pagerduty" || type === "opsgenie").map((dest) => destLabel(dest)))]

  if (!canEditAlerting) {
    return (
      <AlertsView
        header={header()}
        rows={rows}
        common={data.events}
        empty="No destination is set. An admin can add one."
        notices={error ? <StaleState title="The alerts could not be read again." readAt={null} onRetry={() => { void mutateAlerting() }} /> : null}
      >
        <CommonNews events={data.events} destinations={data.destinations} />
      </AlertsView>
    )
  }

  const openForm = (id: string) => {
    select(null)
    setEditing(id)
  }

  const edit = (index: number) => {
    const list = draft ?? initDraft()

    if (list) openForm(list[index]._id)
  }

  const add = (type: DestType) => {
    const list = draft ?? initDraft()

    if (!list) return
    const added = emptyDest(type)
    setDraft([...list, added])
    openForm(added._id)
  }

  const remove = (index: number) => {
    const list = draft ?? initDraft()

    if (!list) return
    setDraft(list.filter((_, place) => place !== index))

    if (editing === list[index]._id) setEditing(null)
    select(null)
    mainContent()?.focus()
  }

  /** Closes the form. A draft without changes ends with it. */
  const done = (target: () => HTMLElement | null) => {
    returnTo.current = target

    if (hasChanges) setEditing(null)
    else discardDraft()
  }

  const errorsOf = (id: string) => refusal?.errors.filter((message) => refusedId(refusal, message) === id) ?? []

  const below = (index: number) => {
    const dest = destinations[index]
    const { byField, rest } = splitErrors(errorsOf(dest._id), "", FIELD_PATTERNS)

    if (editing !== dest._id) return errorsOf(dest._id).length > 0 ? <div className="px-4 pb-3 pl-9"><Refused errors={errorsOf(dest._id)} /></div> : null
    const id = destId(dest, index)

    return (
      <DestinationForm
        key={dest._id}
        dest={dest}
        index={index}
        itemId={id}
        saving={busy}
        isOutdated={doc.saveBlocked}
        common={events}
        errorOf={(field) => byField.get(field)?.replace(/^destination\[\d+\] \([a-z]+\): /, "")}
        errors={rest.length > 0 ? <Refused errors={rest} /> : null}
        onChange={(changed) => { if (!busy) setDraft((prev) => (prev ?? []).map((other) => (other._id === changed._id ? changed : other))) }}
        onDone={() => { done(() => elementOf(id)); select(id) }}
      />
    )
  }

  const actions = (index: number) => {
    const name = `${destLabel(destinations[index])} destination ${index + 1}`

    return (
      <>
        <Button variant="outline" size="sm" disabled={busy} onClick={() => edit(index)} aria-label={`Edit ${name}`}><Pencil aria-hidden="true" />Edit</Button>
        <Button variant="ghost" size="icon-sm" className="ml-auto text-muted-foreground" disabled={busy} onClick={() => remove(index)} aria-label={`Remove ${name}`} title="Remove"><Trash2 aria-hidden="true" /></Button>
      </>
    )
  }

  const addMenu = (
    <DropdownMenu>
      <DropdownMenuTrigger disabled={busy} render={<Button variant="outline" />}><Plus aria-hidden="true" />Add destination</DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {DEST_TYPES.map((type) => (
          <DropdownMenuItem key={type} onClick={() => add(type)}><span aria-hidden="true" className={cn("size-2.5 rounded-sm", destColor({ type }))} />{destLabel({ type })}</DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )

  return (
    <>
      <AlertsView
        header={header(addMenu)}
        notices={(
          <>
            {review.notice ? <p role="status" className="text-muted-foreground">{review.notice}</p> : null}
            <ConfigAlerts
              draft={doc}
              toText={(saved) => alertingText(saved).text}
              mine={() => alertingText({ destinations: destinations.map(stripDraftId), events })}
              note="Use the copy of your draft as a reference while you make the change again."
              onLoad={initDraft}
            />
          </>
        )}
        rows={rows}
        common={events}
        test={test}
        testError={testError}
        pages={pagers.length > 0 ? `${pagers.join(" and ")} can page whoever is on call.` : ""}
        actions={actions}
        editing={destinations.findIndex(({ _id }) => _id === editing)}
        below={below}
        empty={hasChanges ? "This draft has no destination. Saving it stops the alerts." : "Add a destination to hear about rules and attacks."}
      >
        <CommonNews
          events={events}
          destinations={destinations}
          onEdit={editing === "news" ? undefined : () => { if (draft ?? initDraft()) openForm("news") }}
          buttonRef={changeButton}
          disabled={busy}
        >
          {editing === "news" ? (
            <fieldset ref={takeFocus} tabIndex={-1} disabled={busy} aria-label="News for all destinations" className="@container space-y-4 border-t bg-foreground/3 px-4 py-4 outline-none">
              <NewsFields events={events} onChange={setDraftEvents} />
              <p className="text-muted-foreground">{events.length === 0 ? "Nothing is chosen, so all of it is sent." : "Only these are sent."}</p>
              <Button variant="secondary" size="sm" onClick={() => done(() => changeButton.current)}>Done</Button>
            </fieldset>
          ) : null}
        </CommonNews>
        {hasChanges ? (
          <SaveBar
            errors={[]}
            refused={refusal?.errors.filter((message) => !destinations.some(({ _id }) => _id === refusedId(refusal, message))) ?? []}
            saving={busy}
            canSave={!doc.saveBlocked}
            canDiscard={doc.conflict !== "version_changed"}
            onSave={() => { void handleSave() }}
            onDiscard={() => { returnTo.current = mainContent; discardDraft() }}
            buttonRef={saveButton}
          />
        ) : null}
      </AlertsView>
      {review.dialog}
      {doc.protectionDialog}
    </>
  )
}

/** The controller's refusal of the last save, shown as sent. */
function Refused({ errors }: { errors: string[] }) {
  return (
    <div role="alert" className="flex items-start gap-2 text-destructive">
      <AlertCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 space-y-1 wrap-anywhere">{errors.map((message) => <p key={message}>{message}</p>)}</div>
    </div>
  )
}

/** The choice of news for every destination without one of its own. */
function CommonNews({ events, destinations, onEdit, buttonRef, disabled, children }: {
  events: string[]
  destinations: AlertingDestination[]
  onEdit?: () => void
  buttonRef?: React.Ref<HTMLButtonElement>
  disabled?: boolean
  /** The form. */
  children?: ReactNode
}) {
  const using = destinations.filter((dest) => !dest.events?.length).length

  return (
    <Card className="gap-0 py-0">
      <div className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b px-4 py-2">
        <h2 className="font-medium">News for all destinations</h2>
        {onEdit ? <Button ref={buttonRef} variant="outline" size="sm" disabled={disabled} onClick={onEdit} aria-label="Change the news for all destinations">Change</Button> : null}
      </div>
      <div className="max-w-[80ch] space-y-3 px-4 py-4">
        <div>
          <p className="font-medium text-pretty">{newsWords(events)}</p>
          <p className="mt-0.5 text-pretty text-muted-foreground">{destinations.length === 0 ? "For every destination without a choice of its own." : using === destinations.length ? "No destination has a choice of its own." : using === 0 ? "Every destination has a choice of its own, so none of them uses this now." : `${using} of ${destinations.length} destinations ${using === 1 ? "uses" : "use"} this. The others have a choice of their own.`}</p>
        </div>
        {destinations.length > 0 && !destinations.some((dest) => dest.operations) ? (
          <Statement icon={<TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warning" />} lead="No destination hears about problems in prefixd itself" rest="Turn it on for at least one of them." />
        ) : null}
      </div>
      {children}
    </Card>
  )
}
