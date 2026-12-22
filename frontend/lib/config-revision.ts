import {
  ApiError,
  type AlertingDestination,
  type ConfigPlaybook,
  type CorrelationConfig,
  type CorrelationConfigResponse,
} from "@/lib/api"

export type ConflictReason = "version_changed" | "file_changed" | "restart_required"

function normalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalize)

  if (value && typeof value === "object") {
    const ordered: Record<string, unknown> = {}

    for (const key of Object.keys(value).sort()) {
      const entry = (value as Record<string, unknown>)[key]

      if (entry !== undefined) ordered[key] = normalize(entry)
    }

    return ordered
  }

  return value
}

export function stableEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(normalize(a)) === JSON.stringify(normalize(b))
}

export function correlationSnapshot(response: CorrelationConfigResponse): CorrelationConfig {
  return response.config
}

export function correlationEquals(a: CorrelationConfig, b: CorrelationConfig): boolean {
  return stableEqual(a, b)
}

/** The controller's conflict reason; unknown or missing reasons mean a newer version. */
export function conflictReasonOf(error: unknown): ConflictReason | null {
  if (!(error instanceof ApiError) || error.code !== "conflict_config_revision") return null

  if (error.conflictReason === "file_changed" || error.conflictReason === "restart_required") {
    return error.conflictReason
  }

  return "version_changed"
}

export function isConfigConflict(error: unknown): boolean {
  return error instanceof ApiError && error.code === "conflict_config_revision"
}

function playbookName(playbook: ConfigPlaybook, index: number): string {
  return playbook.name || `#${index + 1}`
}

/** Names changed playbooks and order without showing playbook contents. */
export function playbookChanges(base: ConfigPlaybook[], latest: ConfigPlaybook[]): string {
  if (stableEqual(base, latest)) return ""

  const oldByName = new Map(base.map((playbook, index) => [playbookName(playbook, index), playbook]))
  const newByName = new Map(latest.map((playbook, index) => [playbookName(playbook, index), playbook]))
  const added = [...newByName.keys()].filter((name) => !oldByName.has(name))
  const removed = [...oldByName.keys()].filter((name) => !newByName.has(name))
  const changed = [...newByName.entries()]
    .filter(([name, playbook]) => {
      const previous = oldByName.get(name)

      return previous !== undefined && !stableEqual(previous, playbook)
    })
    .map(([name]) => name)
  const commonBefore = base
    .map((playbook, index) => playbookName(playbook, index))
    .filter((name) => newByName.has(name))
  const commonAfter = latest
    .map((playbook, index) => playbookName(playbook, index))
    .filter((name) => oldByName.has(name))
  const orderChanged = commonBefore.join("\0") !== commonAfter.join("\0")
  const parts: string[] = []

  if (added.length > 0) parts.push(`added ${added.join(", ")}`)

  if (removed.length > 0) parts.push(`removed ${removed.join(", ")}`)

  if (changed.length > 0) parts.push(`changed ${changed.join(", ")}`)

  if (orderChanged && parts.length === 0) parts.push("order changed")

  return parts.length > 0 ? `Playbooks changed: ${parts.join("; ")}.` : "Playbooks changed."
}

const DESTINATION_LABELS: Record<AlertingDestination["type"], string> = {
  slack: "Slack",
  discord: "Discord",
  teams: "Microsoft Teams",
  telegram: "Telegram",
  pagerduty: "PagerDuty",
  opsgenie: "OpsGenie",
  generic: "Generic webhook",
}

/** Names changed destination types and event filters without showing any secret or field value. */
export function alertingChanges(
  base: { destinations: AlertingDestination[]; events: string[] },
  latest: { destinations: AlertingDestination[]; events: string[] },
): string {
  if (stableEqual(base, latest)) return ""

  const parts: string[] = []
  const types = [...new Set([...base.destinations, ...latest.destinations].map((dest) => dest.type))]

  for (const type of types) {
    const before = base.destinations.filter((dest) => dest.type === type)
    const after = latest.destinations.filter((dest) => dest.type === type)
    const label = DESTINATION_LABELS[type] ?? type

    if (stableEqual(before, after)) continue

    if (after.length > before.length) parts.push(`added ${label}`)
    else if (after.length < before.length) parts.push(`removed ${label}`)
    else parts.push(`changed ${label}`)
  }

  if (!stableEqual(base.events, latest.events)) parts.push("event filters changed")

  return parts.length > 0 ? `Destinations changed: ${parts.join("; ")}.` : "Destinations changed."
}

const CORRELATION_FIELD_LABELS: Array<[keyof CorrelationConfig, string]> = [
  ["enabled", "enabled"],
  ["window_seconds", "window"],
  ["min_sources", "min sources"],
  ["confidence_threshold", "confidence threshold"],
  ["default_weight", "default weight"],
  ["confidence_decay_half_life_seconds", "confidence half-life"],
  ["sources", "signal sources"],
  ["webhook_adapters", "webhook adapters"],
]

/** Names changed correlation fields; no values, environment names or secrets. */
export function correlationChanges(base: CorrelationConfig, latest: CorrelationConfig): string {
  if (stableEqual(base, latest)) return ""

  const changed = CORRELATION_FIELD_LABELS
    .filter(([field]) => !stableEqual(base[field], latest[field]))
    .map(([, label]) => label)

  return changed.length > 0 ? `Fields changed: ${changed.join(", ")}.` : "Fields changed."
}

const SECRET_FIELDS = new Set(["webhook_url", "bot_token", "routing_key", "api_key", "url", "secret"])

function hasRedactedSecret(dest: AlertingDestination): boolean {
  for (const field of SECRET_FIELDS) {
    if ((dest as unknown as Record<string, unknown>)[field] === "***") return true
  }

  return Object.values(dest.headers ?? {}).some((value) => value === "***")
}

function destinationIdentity(dest: AlertingDestination): string {
  const identity: Record<string, unknown> = {}

  for (const [key, value] of Object.entries(dest)) {
    if (key === "events" || key === "operations" || key === "headers") continue
    if (SECRET_FIELDS.has(key)) continue
    if (value !== undefined) identity[key] = value
  }

  if (dest.headers && Object.keys(dest.headers).length > 0) {
    identity.header_names = Object.keys(dest.headers).sort()
  }

  return JSON.stringify(normalize(identity))
}

/**
 * Draft destinations with a masked secret that cannot inherit from any
 * destination in the version being saved against. They need the secret
 * entered again before the controller can accept the draft.
 */
export function alertingMissingSecretIndices(
  draft: AlertingDestination[],
  target: AlertingDestination[],
): number[] {
  const identities = new Set(target.map(destinationIdentity))
  const missing: number[] = []

  draft.forEach((dest, index) => {
    if (hasRedactedSecret(dest) && !identities.has(destinationIdentity(dest))) missing.push(index)
  })

  return missing
}
