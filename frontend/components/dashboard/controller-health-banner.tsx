"use client"

import type { HealthResponse } from "@/lib/api"
import { operationsCauseText } from "@/components/dashboard/status-pill"
import { heldPeerAdminState } from "@/components/dashboard/peer-admin-state"
import { useTimeFormat } from "@/components/time-zone-provider"
import { formatRelative } from "@/lib/format"

interface ControllerHealthBannerProps {
  health: HealthResponse | undefined
  error: unknown
  isStale: boolean
  receiptAge: number | null
}

function routerDownWarning(health: HealthResponse): string | null {
  const router = health.router_sessions
  const down = router?.down ?? []

  if (health.status !== "degraded" || !health.reasons?.some(reason => reason.code === "router_session_down") || down.length === 0) {
    return null
  }

  const hidden = Math.max(0, (router?.configured ?? 0) - (router?.disabled ?? 0) - (router?.established ?? 0) - 32)

  const entries = down.map(peer => ({
    name: peer.description?.trim() || peer.peer,
    held: heldPeerAdminState(router?.admin_state, peer.peer, peer.state),
  }))

  if (entries.every(entry => entry.held === null)) {
    const names = entries.map(entry => entry.name)
    const listed = hidden > 0 ? [...names, `${hidden} more`] : names
    const subject = listed.length === 1 ? "Router" : "Routers"
    const verb = listed.length === 1 ? "is" : "are"

    return `${subject} ${listed.join(", ")} ${verb} not connected. Active rules are not applied there.`
  }

  const clauses = entries.map(entry => entry.held
    ? `${entry.name} is ${entry.held.banner}`
    : `${entry.name} is not connected`)

  if (hidden > 0) clauses.push(`${hidden} more ${hidden === 1 ? "is" : "are"} not connected`)

  const warning = clauses.length === 1 ? `Router ${clauses[0]}` : `Routers: ${clauses.join("; ")}`

  return `${warning}. Active rules are not applied there.`
}

const degradedText = {
  database_unavailable: "Active mitigation count could not be read.",
  scrubbers_unavailable: "Enabled scrubber profiles could not be read.",
  peer_observation_failed: "Router peer observation failed.",
  daemon_observation_failed: "Speaker daemon metadata could not be read.",
  daemon_not_ready: "The speaker daemon reported not ready.",
  blackhole_export_historical: "Blackhole export evidence is stale.",
  blackhole_export_unexported: "An active blackhole is not exported to any Established router.",
  flowspec_export_historical: "FlowSpec export evidence is stale.",
  flowspec_export_error: "FlowSpec export evidence is incomplete or failed.",
  flowspec_export_no_local_route: "The speaker holds no local FlowSpec route for an active rule.",
  flowspec_export_unexported: "An active FlowSpec rule is not exported to any Established router.",
  lease_renewal_failing: "Injection lease renewal is failing.",
  lease_estimate_lapsed: "Injection lease estimate elapsed; waiting for the speaker to confirm it.",
  lease_expired: "Injection lease expired.",
  lease_unknown: "Injection lease state is unknown.",
  lease_renewal_overdue: "Injection lease renewal is overdue.",
  router_session_down: "An enabled router session is not connected.",
  schema_mismatch: "Database and controller schema versions differ.",
  schema_unavailable: "The applied database schema version could not be read.",
}

function degradedWarning(health: HealthResponse): string | null {
  if (health.status !== "degraded" || !health.reasons?.length) return null

  return Object.entries(degradedText).find(([code]) => code === health.reasons![0].code)?.[1] ?? "Controller health is degraded."
}

function operationsWarning(health: HealthResponse, formatTime: (value: string) => string): string | null {
  const operations = health.operations

  if (operations?.status === "unknown") {
    if (operations.reason !== "not_confirmed") return "Operations incident state is unavailable."
    const oldest = health.withdrawal_backlog?.oldest_age_seconds ?? 0

    // 120 s is the evaluator's withdrawal Degraded threshold (signals_for in
    // src/scheduler/operations.rs); keep the two in step.
    return oldest >= 120
      ? `Operations state is not confirmed: evidence is missing or still being confirmed. Oldest pending withdrawal: ${Math.floor(oldest)}s.`
      : "Operations state is not confirmed: evidence is missing or still being confirmed."
  }

  if (operations?.status !== "degraded" || !operations.incident) return null
  const { opened_at: opened, causes } = operations.incident

  return `Operations incident open since ${formatTime(opened)} (${formatRelative(opened)}): ${operationsCauseText(causes)}.`
}

function warning({ health, error, isStale, receiptAge }: ControllerHealthBannerProps, formatTime: (value: string) => string): string | null {
  if (error) return "Controller health unavailable. Retrying automatically."

  if (!health) return "Checking controller health…"

  if (isStale || receiptAge === null) return "Controller health is stale. Retrying automatically."

  if (health.status === "standby") return "Controller standby. This controller cannot change mitigations."

  if (health.mode === "dry-run") return "Dry-run mode. This controller sends no routing changes."

  if (health.mode !== "enforced") return "Controller operation mode is unknown. Refresh health before acting."

  const lease = health.speaker?.lease

  if (lease && lease.has_leased_intent !== false) {
    if (lease.state === "renewal_failing" || (lease.state === "live" && lease.renewal_overdue === true)) {
      const remaining = lease.remaining_seconds
      const label = lease.state === "renewal_failing" ? "Lease renewal failing" : "Lease renewal overdue"

      if (remaining === null || !Number.isFinite(remaining) || remaining < 0) {
        return `${label}. Time remaining is unavailable.`
      }

      return `${label} (about ${Math.max(0, Math.floor(remaining - receiptAge / 1000))} s left). Leased mitigations may lapse.`
    }

    switch (lease.state) {
      case "none":
      case "live":
        break

      case "estimate_lapsed":
        return "Injection lease estimate elapsed. Waiting for the speaker to confirm the lease; leased mitigations may lapse."

      case "expired":
        return "Injection lease expired. Leased mitigations may no longer be active."

      case "standby":
        return "Lease state unknown in standby. Another controller may be renewing it."

      case "not_renewing":
        return "Injection lease is not renewing. Leased mitigations may lapse."

      case "unknown":
        return "Injection lease state is unknown. Leased mitigations may not be active. Refresh health before acting."

      default:
        return "Injection lease state is unknown. Refresh health before acting."
    }
  }

  const routerDown = routerDownWarning(health)

  if (routerDown) return routerDown

  // Enforcement warnings outrank the incident: an incident must not hide them.
  return degradedWarning(health) ?? operationsWarning(health, formatTime)
}

export function ControllerHealthBanner(props: ControllerHealthBannerProps) {
  const { formatTime } = useTimeFormat()
  const message = warning(props, formatTime)

  return message ? <div role="status" aria-label="Controller warning" className="border-t border-warning/60 bg-warning/10 px-4 py-2 text-sm text-pretty tabular-nums sm:px-6">{message}</div> : null
}
