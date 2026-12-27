"use client"

import type { ReactNode } from "react"
import Link from "next/link"
import { usePathname, useSearchParams } from "next/navigation"
import { CircleAlert, TriangleAlert } from "lucide-react"
import { operationsCauseText } from "@/components/dashboard/status-pill"
import { useNowView } from "@/components/dashboard/now-provider"
import { heldPeerAdminState } from "@/components/dashboard/peer-admin-state"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { useHealthDetail } from "@/hooks/use-api"
import { useDataFreshness } from "@/hooks/use-data-freshness"
import { usePermissions } from "@/hooks/use-permissions"
import type { HealthResponse } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { formatRelative } from "@/lib/format"
import { placeOf } from "@/lib/navigation"
import { exportReadFailed, speakerIsSilent, type RuleStateContext } from "@/lib/rule-state"
import { cn } from "@/lib/utils"

/** 120 s is the evaluator's withdrawal Degraded threshold (`signals_for` in src/scheduler/operations.rs); keep them in step. */
const OLD_WITHDRAWAL_SECONDS = 120

export interface Warning {
  id: string
  /** Red. The others are amber. */
  serious: boolean
  /** The bold part. */
  lead: ReactNode
  rest?: ReactNode
}

/** That rules are not known to work, that nothing new is protected, that anyone can change it: these never wait behind a click. */
const ALWAYS_SHOWN = new Set(["speaker", "automation", "auth"])

export const isAlwaysShown = ({ id }: Warning) => ALWAYS_SHOWN.has(id)

/** Text that changes by itself. A screen reader does not announce it again and again. */
function Ticking({ children }: { children: ReactNode }) {
  return <span aria-hidden="true" className="tabular-nums">{children}</span>
}

const listText = new Intl.ListFormat("en-US")
const NOT_APPLIED = "Active rules are not applied there."

function leaseWarning(health: HealthResponse, receiptAge: number): Warning | null {
  const lease = health.speaker?.lease

  if (!lease || lease.has_leased_intent === false) return null
  const warning = (lead: string, rest: ReactNode): Warning => ({ id: "lease", serious: true, lead, rest })

  if (lease.state === "renewal_failing" || (lease.state === "live" && lease.renewal_overdue === true)) {
    const remaining = lease.remaining_seconds
    const label = lease.state === "renewal_failing" ? "Lease renewal failing" : "Lease renewal overdue"

    if (remaining === null || !Number.isFinite(remaining) || remaining < 0) return warning(`${label}.`, "Time remaining is unavailable.")

    return {
      id: "lease",
      serious: true,
      lead: <>{label} <Ticking>(about {Math.max(0, Math.floor(remaining - receiptAge / 1000))} s left)</Ticking>.</>,
      rest: "Leased rules may lapse.",
    }
  }

  switch (lease.state) {
    case "none":
    case "live":
      return null
    case "estimate_lapsed":
      return warning("Injection lease estimate elapsed.", "Waiting for the speaker to confirm the lease; leased rules may lapse.")
    case "expired":
      return warning("Injection lease expired.", "Leased rules may no longer be active.")
    case "standby":
      return warning("Lease state unknown in standby.", "Another controller may be renewing it.")
    case "not_renewing":
      return warning("Injection lease is not renewing.", "Leased rules may lapse.")
    case "unknown":
      return warning("Injection lease state is unknown.", "Leased rules may not be active. Refresh health before acting.")
    default:
      return warning("Injection lease state is unknown.", "Refresh health before acting.")
  }
}

function routerWarning(health: HealthResponse): Warning | null {
  const router = health.router_sessions
  const down = router?.down ?? []

  if (health.status !== "degraded" || !health.reasons?.some((reason) => reason.code === "router_session_down") || down.length === 0) {
    return null
  }

  // The controller names at most 32.
  const hidden = Math.max(0, (router?.configured ?? 0) - (router?.disabled ?? 0) - (router?.established ?? 0) - 32)

  const entries = down.map((peer) => ({
    name: peer.description?.trim() || peer.peer,
    held: heldPeerAdminState(router?.admin_state, peer.peer, peer.state),
  }))

  const warning = (lead: string): Warning => ({ id: "router", serious: true, lead, rest: NOT_APPLIED })

  if (entries.every((entry) => entry.held === null)) {
    const names = entries.map((entry) => entry.name)

    if (hidden > 0) names.push(`${hidden} more`)

    return warning(names.length === 1 ? `Router ${names[0]} is not connected.` : `Routers ${listText.format(names)} are not connected.`)
  }

  const clauses = entries.map((entry) => `${entry.name} is ${entry.held?.banner ?? "not connected"}`)

  if (hidden > 0) clauses.push(`${hidden} more ${hidden === 1 ? "is" : "are"} not connected`)

  return warning(clauses.length === 1 ? `Router ${clauses[0]}.` : `Routers: ${clauses.join("; ")}.`)
}

function HowToResume() {
  const { isAdmin } = usePermissions()
  const { href } = placeOf(usePathname(), useSearchParams().get("tab"))

  // The button is on that page.
  if (isAdmin && href === "/admin") return null

  return isAdmin ? <>Resume it in <Link href="/admin" className="underline underline-offset-4">Settings &gt; System</Link>.</> : "An admin can resume it."
}

function automationWarning(health: HealthResponse, formatMoment: (value: string) => string): Warning | null {
  const automation = health.automation

  if (automation?.state === "paused") {
    const { paused_at: at, paused_by: by, reason } = automation
    const who = `Paused${by ? ` by ${by}` : ""}${at ? ` at ${formatMoment(at)}` : ""}${reason ? `: ${reason}` : ""}`

    return {
      id: "automation",
      serious: false,
      lead: "Automation is paused.",
      rest: <>
        Detectors add and extend nothing, and rules still end on time.{by || at ? ` ${/[.!?]$/.test(who) ? who : `${who}.`}` : ""}{" "}
        <HowToResume />
      </>,
    }
  }

  // A state that a newer controller added is not known to be "active".
  if (automation && automation.state !== "active") {
    return { id: "automation", serious: false, lead: "Whether automation is paused is unknown.", rest: "Detectors may be adding nothing." }
  }

  return null
}

const DEGRADED_TEXT = new Map([
  ["database_unavailable", "The number of active rules could not be read."],
  ["scrubbers_unavailable", "Enabled scrubber profiles could not be read."],
  ["peer_observation_failed", "Router peer observation failed."],
  ["daemon_observation_failed", "Speaker daemon metadata could not be read."],
  ["daemon_not_ready", "The speaker daemon reported not ready."],
  ["blackhole_export_historical", "Blackhole export evidence is stale."],
  ["blackhole_export_error", "Blackhole export evidence is incomplete or failed."],
  ["blackhole_export_unexported", "An active blackhole is not exported to any Established router."],
  ["upstream_blackhole_not_sent", "A blackhole may not have reached the edge router of a chosen transit provider."],
  ["flowspec_export_historical", "FlowSpec export evidence is stale."],
  ["flowspec_export_error", "FlowSpec export evidence is incomplete or failed."],
  ["flowspec_export_no_local_route", "The speaker holds no local FlowSpec route for an active rule."],
  ["flowspec_export_unexported", "An active FlowSpec rule is not exported to any Established router."],
  ["lease_renewal_failing", "Injection lease renewal is failing."],
  ["lease_estimate_lapsed", "Injection lease estimate elapsed; waiting for the speaker to confirm it."],
  ["lease_expired", "Injection lease expired."],
  ["lease_unknown", "Injection lease state is unknown."],
  ["lease_renewal_overdue", "Injection lease renewal is overdue."],
  ["router_session_down", "An enabled router session is not connected."],
  ["schema_mismatch", "Database and controller schema versions differ."],
  ["schema_unavailable", "The applied database schema version could not be read."],
])

/** One sentence for what the speaker holds and exports while it does not answer, the same as the rules say. */
function speakerWarning(health: HealthResponse, evidence: RuleStateContext["speakerEvidence"], formatMoment: (value: string) => string): Warning | null {
  if (health.status === "standby" || evidence.speaker.state !== "error") return null
  // It can still answer the controller about exports when only this list failed.
  const what = speakerIsSilent({ speakerEvidence: evidence, health }) ? "holds or exports" : "holds"

  return {
    id: "speaker",
    serious: true,
    lead: "The speaker could not be read.",
    rest: `Whether it ${what} the rules is not known.${evidence.lastReadAt ? ` Last read ${formatMoment(evidence.lastReadAt)}.` : ""}`,
  }
}

const SPEAKER_CODES = new Set(["peer_observation_failed", "daemon_observation_failed"])

/** Every other reason for "degraded", without those that a more exact warning above already names. */
function degradedWarnings(health: HealthResponse, evidence: RuleStateContext["speakerEvidence"], named: { lease: boolean; router: boolean; speaker: boolean }): Warning[] {
  if (health.status !== "degraded") return []
  const isSilent = speakerIsSilent({ speakerEvidence: evidence, health })

  // The controller still names what it found before the speaker stopped to answer.
  const isFromBefore = (code: string) => (code.endsWith("_export_unexported") || code.endsWith("_export_no_local_route"))
    && (isSilent || exportReadFailed(code.startsWith("blackhole") ? health.speaker?.blackhole_exports : health.speaker?.flowspec_exports))

  const texts = (health.reasons ?? []).flatMap(({ code }) => {
    if ((named.router && code === "router_session_down") || (named.lease && code.startsWith("lease_"))) return []

    // For FlowSpec the failed read is a reason of its own.
    if (!isSilent && isFromBefore(code) && code.startsWith("blackhole")) return ["Blackhole exports could not be read."]

    if (isFromBefore(code) || (named.speaker && (SPEAKER_CODES.has(code) || (isSilent && code.includes("_export_"))))) return []

    return [DEGRADED_TEXT.get(code) ?? "Controller health is degraded."]
  })

  return Array.from(new Set(texts), (lead) => ({ id: lead, serious: true, lead }))
}

function protectionWarnings(health: HealthResponse): Warning[] {
  if (health.protection_warnings === null) {
    return [{
      id: "protection",
      serious: false,
      lead: "Protection coverage is unknown.",
      rest: "Inventory and safelist coverage could not be read.",
    }]
  }

  return (health.protection_warnings ?? []).map((text, index) => ({
    id: `protection-${index}`,
    serious: false,
    lead: text,
  }))
}

function playbookTtlWarnings(health: HealthResponse): Warning[] {
  return (health.playbook_ttl_warnings ?? []).map((text, index) => ({
    id: `playbook-ttl-${index}`,
    serious: false,
    lead: text,
  }))
}

function operationsWarnings(health: HealthResponse, formatTime: (value: string) => string): Warning[] {
  const operations = health.operations

  if (operations?.status === "unknown") {
    if (operations.reason !== "not_confirmed" && operations.reason !== "detector_waiting") return [{ id: "operations", serious: true, lead: "Operations incident state is unavailable." }]
    const oldest = health.withdrawal_backlog?.oldest_age_seconds ?? 0

    // otherwise the connection panel says it; it is normal for a few minutes after a start,
    // and until a detector with a long interval checks in for the first time.
    if (oldest < OLD_WITHDRAWAL_SECONDS) return []

    return [{
      id: "operations",
      serious: true,
      lead: "Operations state is not confirmed: evidence is missing or still being confirmed.",
      rest: <Ticking>Oldest pending withdrawal: {Math.floor(oldest)} s.</Ticking>,
    }]
  }

  if (operations?.status !== "degraded" || !operations.incidents?.length) return []

  return operations.incidents.map((incident) => {
    const { incident_id: id, kind, opened_at: opened, causes, detail } = incident
    const heading = kind === "detector" ? "Detector incident" : kind === "controller" ? "Controller incident" : "Operations incident"
    const isDetector = kind === "detector" || causes.some((cause) => cause.startsWith("detector_"))

    return {
      id: `operations-${kind || id}`,
      serious: true,
      lead: <>{heading} open since {formatTime(opened)} <Ticking>({formatRelative(opened, controllerNow())})</Ticking>:</>,
      rest: <>
        {operationsCauseText(causes)}.
        {detail ? <> {detail}</> : null}
        {isDetector ? <> <Link href="/correlation" className="underline underline-offset-4">See detectors</Link></> : null}
      </>,
    }
  })
}

/**
 * Every warning in the order of importance. Standby and dry run come first, because
 * they change what all the others mean; then the serious ones before the milder.
 */
function warningsOf(health: HealthResponse, evidence: RuleStateContext["speakerEvidence"], receiptAge: number, formatTime: (value: string) => string, formatMoment: (value: string) => string): Warning[] {
  const mode: Warning[] = []

  if (health.status === "standby") {
    mode.push({ id: "standby", serious: false, lead: "Standby.", rest: "This controller cannot change rules." })
  }

  if (health.mode === "dry-run") {
    mode.push({ id: "mode", serious: false, lead: "Dry run.", rest: "This controller sends no routing changes." })
  } else if (health.mode !== "enforced") {
    mode.push({ id: "mode", serious: false, lead: "Controller operation mode is unknown.", rest: "Refresh health before acting." })
  }

  const lease = leaseWarning(health, receiptAge)
  const router = routerWarning(health)
  const speaker = speakerWarning(health, evidence, formatMoment)

  const found = [
    lease,
    speaker,
    router,
    ...degradedWarnings(health, evidence, { lease: lease !== null, router: router !== null, speaker: speaker !== null }),
    ...operationsWarnings(health, formatTime),
    ...protectionWarnings(health),
    ...playbookTtlWarnings(health),
    automationWarning(health, formatMoment),
    health.auth_mode === "none" ? { id: "auth", serious: false, lead: "Authentication disabled.", rest: "Anyone who can reach this page has full access." } : null,
  ]

  return [...mode, ...found.filter((warning) => warning !== null).toSorted((a, b) => Number(b.serious) - Number(a.serious))]
}

/** "88 seconds"; minutes from 2 minutes on, hours from 2 hours on. */
export function waitText(ageMs: number): string {
  const seconds = Math.floor(ageMs / 1000)

  if (seconds < 120) return `${seconds} seconds`

  return seconds < 7200 ? `${Math.floor(seconds / 60)} minutes` : `${Math.floor(seconds / 3600)} hours`
}

export function useWarnings(): Warning[] {
  const { data: health, error, isStale, receiptAge } = useHealthDetail()
  const { context: { speakerEvidence } } = useNowView()
  // The feed does not matter here: only answers to requests say how old the page is.
  const page = useDataFreshness("polling")
  const { formatClock, formatTime, formatMoment } = useTimeFormat()

  // Old answers must not be read as the state now, so each of these stands alone.
  if (page.state === "stale" || page.state === "offline") {
    return [page.ageMs === null
      ? { id: "silent", serious: true, lead: "The controller has not answered.", rest: "No data received yet." }
      : {
          id: "silent",
          serious: true,
          lead: <>The controller has not answered <Ticking>for {waitText(page.ageMs)}</Ticking>.</>,
          rest: `This page shows what was true at ${formatClock(controllerNow() - page.ageMs)}.`,
        }]
  }

  if (error) return [{ id: "health", serious: true, lead: "Controller health unavailable.", rest: "Retrying automatically." }]

  if (!health) return [{ id: "checking", serious: false, lead: "Checking controller health…" }]

  if (isStale || receiptAge === null) return [{ id: "health", serious: true, lead: "Controller health is stale.", rest: "Retrying automatically." }]

  return warningsOf(health, speakerEvidence, receiptAge, formatTime, formatMoment)
}

export function WarningText({ serious, lead, rest }: Warning) {
  return <><strong className={cn("font-medium", serious ? "text-destructive" : "text-warning")}>{lead}</strong>{rest ? <> {rest}</> : null}</>
}

/** The first warning and those that never wait behind the list of the others. */
export function ControllerStrip() {
  const [first, ...others] = useWarnings()

  if (!first) return null

  // Said, but not shown: a line that comes and goes would move the page with every load.
  if (first.id === "checking") return <p role="status" aria-label="Controller warning" className="sr-only">{first.lead}</p>

  const shown = others.filter(isAlwaysShown)
  const more = others.filter((warning) => !isAlwaysShown(warning))
  const Icon = first.serious ? TriangleAlert : CircleAlert

  // The header stays in place, so with large text on a phone the strip must leave room for the page.
  return (
    <div className={cn("flex max-h-[40dvh] items-start justify-between gap-x-4 overflow-y-auto border-t px-4 py-2 max-md:flex-wrap lg:px-6", first.serious ? "bg-destructive/10" : "bg-warning/10")}>
      <p role="status" aria-label="Controller warning" className="flex min-w-0 gap-2.5 text-pretty wrap-anywhere">
        <Icon aria-hidden="true" className={cn("mt-0.5 size-4 shrink-0", first.serious ? "text-destructive" : "text-warning")} />
        <span><WarningText key={first.id} {...first} />{shown.map((warning) => <span key={warning.id} className="mt-1 block"><WarningText {...warning} /></span>)}</span>
      </p>
      {more.length > 0 ? (
        <Popover>
          <PopoverTrigger className="shrink-0 rounded-sm underline decoration-foreground/30 underline-offset-4 hover:decoration-foreground max-md:min-h-9 max-md:pl-6.5">
            {more.length} more {more.length === 1 ? "warning" : "warnings"}
          </PopoverTrigger>
          <PopoverContent aria-label="More warnings">
            <ul className="grid gap-3">
              {more.map((warning) => <li key={warning.id} className="wrap-anywhere"><WarningText {...warning} /></li>)}
            </ul>
          </PopoverContent>
        </Popover>
      ) : null}
    </div>
  )
}
