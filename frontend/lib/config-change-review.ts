import type { AlertingDestination, ConfigPlaybook, CorrelationConfig, JsonValue, WebhookAdapter } from "./api"
import { toYaml } from "./config-revision"
import { playbookMode } from "./playbook-mode"

export type ReviewText = { changed: boolean; before: string; after: string; summary: string[] }

type JsonRecord = { [key: string]: JsonValue | undefined }

type ConfigSnapshot = { playbooks: ConfigPlaybook[] } | { destinations: AlertingDestination[]; events: string[] } | CorrelationConfig

type AlertingReview = { destinations: AlertingDestination[]; events: string[] }

function orderedJson(_key: string, value: JsonValue | undefined): JsonValue | undefined {
  if (value instanceof Object && !Array.isArray(value)) {
    // SAFETY: JSON.stringify supplies JSON-compatible values, so object entries are named fields.
    const record = value as JsonRecord
    const ordered: { [key: string]: JsonValue } = {}

    for (const key of Object.keys(record).sort()) {
      const entry = record[key]

      if (entry !== null && entry !== undefined) ordered[key] = entry
    }

    return ordered
  }

  return value ?? undefined
}

/** JSON value key order and null/absent differences do not make a configuration change. */
export function sameConfigValue(left: ConfigSnapshot, right: ConfigSnapshot): boolean {
  return JSON.stringify(left, orderedJson) === JSON.stringify(right, orderedJson)
}

/** A stable key for closing a save dialog when the draft changes. */
export function configSignature(value: ConfigSnapshot | null): string {
  return JSON.stringify(value, orderedJson)
}

const playbookLabel = (playbook: ConfigPlaybook, index: number) => (String(playbook.name ?? "").trim() || `#${index + 1}`)

function stepActions(playbook: ConfigPlaybook): string {
  return playbook.steps.map((step) => {
    if (step.action) return step.action

    if (Array.isArray(step.rules) && step.rules.length > 0) return step.rules.map((rule) => rule.action).join("+") || "rules"

    return "no action"
  }).join(" → ")
}

export function playbookReview(before: ConfigPlaybook[], after: ConfigPlaybook[]): ReviewText {
  const beforeText = toYaml({ playbooks: before })
  const afterText = toYaml({ playbooks: after })
  const changed = !sameConfigValue({ playbooks: before }, { playbooks: after })
  const summary: string[] = []
  const beforeByName = new Map(before.map((playbook, index) => [String(playbook.name), { playbook, index }]))
  const afterByName = new Map(after.map((playbook, index) => [String(playbook.name), { playbook, index }]))

  for (const [name, entry] of afterByName) {
    const label = playbookLabel(entry.playbook, entry.index)
    const previous = beforeByName.get(name)

    if (!previous) {
      summary.push(`Playbook "${label}" added.`)

      if (playbookMode(entry.playbook) === "enforce") summary.push(`Playbook "${label}" starts enforcing.`)
      continue
    }

    if (playbookMode(previous.playbook) !== playbookMode(entry.playbook)) {
      summary.push(`Playbook "${label}" ${playbookMode(entry.playbook) === "enforce" ? "starts" : "stops"} enforcing.`)
    }

    const oldActions = stepActions(previous.playbook)
    const newActions = stepActions(entry.playbook)

    if (oldActions !== newActions) summary.push(`Playbook "${label}" changed action: ${oldActions} → ${newActions}.`)
  }

  for (const [name, entry] of beforeByName) {
    if (afterByName.has(name)) continue

    const label = playbookLabel(entry.playbook, entry.index)
    summary.push(`Playbook "${label}" removed.`)

    if (playbookMode(entry.playbook) === "enforce") summary.push(`Playbook "${label}" stops enforcing.`)
  }

  const order = (list: ConfigPlaybook[], other: Map<string, unknown>) => {
    const names: string[] = []

    for (const playbook of list) if (other.has(String(playbook.name))) names.push(String(playbook.name))

    return names.join("\u0000")
  }

  if (order(before, afterByName) !== order(after, beforeByName)) summary.push("Playbook order changed.")

  if (changed && summary.length === 0) summary.push("Playbook settings changed.")

  return { changed, before: beforeText, after: afterText, summary }
}

const SECRET_FIELDS = [
  ["webhook_url", "Webhook URL"], ["bot_token", "Bot token"], ["routing_key", "Routing key"],
  ["api_key", "API key"], ["url", "URL"], ["secret", "Signing secret"],
] as const

const DEST_LABELS: Record<AlertingDestination["type"], string> = {
  slack: "Slack", discord: "Discord", teams: "Microsoft Teams", telegram: "Telegram", pagerduty: "PagerDuty", opsgenie: "OpsGenie", generic: "Generic webhook",
}

const destinationLabel = (dest: AlertingDestination, index: number) => `${DEST_LABELS[dest.type] ?? dest.type} destination ${index + 1}`

function maskDestination(dest: AlertingDestination, counterpart: AlertingDestination | undefined, side: "before" | "after"): AlertingDestination {
  const copy = { ...dest }
  const mask = (value: string, old: string | undefined) => (side === "after" && old !== value ? "changed" : "***")

  for (const [field] of SECRET_FIELDS) {
    const value = dest[field]

    if (value !== undefined && value !== "") copy[field] = mask(value, counterpart?.[field])
  }

  if (dest.headers) {
    copy.headers = Object.fromEntries(Object.entries(dest.headers).map(([name, value]) => [
      name, value === "" ? value : mask(value, counterpart?.headers?.[name]),
    ]))
  }

  return copy
}

const destinationKey = (dest: AlertingDestination) =>
  [dest.type, dest.channel, dest.chat_id, dest.events_url, dest.region].map((value) => value ?? "").join("\u0000")

function changedSecrets(before: AlertingDestination, after: AlertingDestination): string[] {
  const labels: string[] = []

  for (const [field, label] of SECRET_FIELDS) {
    const oldValue = before[field]
    const newValue = after[field]

    if (oldValue !== newValue && Boolean(oldValue || newValue)) labels.push(label)
  }

  const names = new Set([...Object.keys(before.headers ?? {}), ...Object.keys(after.headers ?? {})])

  for (const name of names) if (before.headers?.[name] !== after.headers?.[name]) labels.push(`${name} header`)

  return labels
}

function compareDestinations(before: AlertingDestination[], after: AlertingDestination[]) {
  const beforeUsed = new Set<number>()
  const pairs: Array<{ beforeIndex: number; afterIndex: number }> = []

  for (const [afterIndex, dest] of after.entries()) {
    const key = destinationKey(dest)
    const beforeIndex = before.findIndex((candidate, index) => !beforeUsed.has(index) && destinationKey(candidate) === key)

    if (beforeIndex >= 0) {
      beforeUsed.add(beforeIndex)
      pairs.push({ beforeIndex, afterIndex })
    }
  }

  return {
    pairs,
    added: after.flatMap((dest, index) => pairs.some((pair) => pair.afterIndex === index) ? [] : [{ dest, index }]),
    removed: before.flatMap((dest, index) => beforeUsed.has(index) ? [] : [{ dest, index }]),
  }
}

const sameEvents = (before: string[] = [], after: string[] = []) => before.slice().sort().join("\u0000") === after.slice().sort().join("\u0000")

export function alertingReview(before: AlertingReview, after: AlertingReview): ReviewText {
  const beforeText = toYaml({
    destinations: before.destinations.map((dest, index) => maskDestination(dest, after.destinations[index], "before")),
    events: before.events,
  })

  const afterText = toYaml({
    destinations: after.destinations.map((dest, index) => maskDestination(dest, before.destinations[index], "after")),
    events: after.events,
  })

  const changed = !sameConfigValue(before, after)
  const summary: string[] = []

  if (!changed) return { changed, before: beforeText, after: afterText, summary }

  const compared = compareDestinations(before.destinations, after.destinations)

  for (const { dest, index } of compared.added) summary.push(`${destinationLabel(dest, index)} added.`)

  for (const { dest, index } of compared.removed) summary.push(`${destinationLabel(dest, index)} removed.`)

  for (const { beforeIndex, afterIndex } of compared.pairs) {
    const oldDest = before.destinations[beforeIndex]
    const newDest = after.destinations[afterIndex]
    const label = destinationLabel(newDest, afterIndex)
    const secrets = changedSecrets(oldDest, newDest).map((secret) => `${secret} changed`)

    if (Boolean(oldDest.operations) !== Boolean(newDest.operations)) {
      summary.push(`Operational incidents ${newDest.operations ? "turned on" : "turned off"} for ${label}.`)
    }

    if (!sameEvents(oldDest.events, newDest.events)) summary.push(`Event filters changed for ${label}.`)

    if (secrets.length > 0) summary.push(`${secrets.join(", ")} for ${label}.`)
  }

  if (!sameEvents(before.events, after.events)) summary.push("Global alert event filters changed.")

  if (summary.length === 0) summary.push("Alerting settings changed.")

  return { changed, before: beforeText, after: afterText, summary }
}

const isSecretEnv = (name: string | undefined) => name !== undefined && /^PREFIXD_WEBHOOK_[A-Z0-9_]+$/.test(name)

function maskAdapter(adapter: WebhookAdapter, counterpart: WebhookAdapter | undefined, side: "before" | "after"): WebhookAdapter {
  if (adapter.auth.type !== "hmac" || !adapter.auth.secret_env || isSecretEnv(adapter.auth.secret_env)) return adapter

  const old = counterpart?.auth.type === "hmac" ? counterpart.auth.secret_env : undefined

  return {
    ...adapter,
    auth: { ...adapter.auth, secret_env: side === "after" && old !== adapter.auth.secret_env ? "changed" : "***" },
  }
}

function maskCorrelation(config: CorrelationConfig, counterpart: CorrelationConfig | undefined, side: "before" | "after"): CorrelationConfig {
  return {
    ...config,
    webhook_adapters: config.webhook_adapters?.map((adapter, index) => maskAdapter(adapter, counterpart?.webhook_adapters?.[index], side)),
  }
}

const THRESHOLD_FIELDS = [
  ["confidence_threshold", "Confidence threshold", ""], ["min_sources", "Min sources", ""], ["window_seconds", "Window", "s"],
  ["default_weight", "Default weight", ""], ["confidence_decay_half_life_seconds", "Confidence half-life", "s"],
] as const

export function correlationReview(before: CorrelationConfig, after: CorrelationConfig): ReviewText {
  const beforeText = toYaml(maskCorrelation(before, after, "before"))
  const afterText = toYaml(maskCorrelation(after, before, "after"))
  const changed = !sameConfigValue(before, after)
  const summary: string[] = []

  if (!changed) return { changed, before: beforeText, after: afterText, summary }

  if (before.enabled !== after.enabled) summary.push(`Correlation ${after.enabled ? "turned on" : "turned off"}.`)

  for (const [field, label, unit] of THRESHOLD_FIELDS) {
    const oldValue = before[field]
    const newValue = after[field]

    if (oldValue !== newValue && oldValue !== undefined && newValue !== undefined) {
      summary.push(`${label} changed from ${oldValue}${unit} to ${newValue}${unit}.`)
    }
  }

  const oldSources = new Set(Object.keys(before.sources ?? {}))
  const newSources = new Set(Object.keys(after.sources ?? {}))

  for (const name of newSources) if (!oldSources.has(name)) summary.push(`Source "${name}" added.`)

  for (const name of oldSources) if (!newSources.has(name)) summary.push(`Source "${name}" removed.`)

  const oldAdapters = new Map((before.webhook_adapters ?? []).map((adapter) => [adapter.name, adapter]))
  const newAdapters = new Map((after.webhook_adapters ?? []).map((adapter) => [adapter.name, adapter]))

  for (const [name, adapter] of newAdapters) {
    const old = oldAdapters.get(name)
    const label = name || "unnamed"

    if (!old) {
      summary.push(`Webhook adapter "${label}" added.`)
      continue
    }

    if (old.enabled !== adapter.enabled) summary.push(`Webhook adapter "${label}" turned ${adapter.enabled ? "on" : "off"}.`)

    if (old.auth.type === "hmac" && adapter.auth.type === "hmac" && old.auth.secret_env !== adapter.auth.secret_env &&
      (!isSecretEnv(old.auth.secret_env) || !isSecretEnv(adapter.auth.secret_env))) {
      summary.push(`Webhook adapter "${label}" secret changed.`)
    }
  }

  for (const name of oldAdapters.keys()) if (!newAdapters.has(name)) summary.push(`Webhook adapter "${name || "unnamed"}" removed.`)

  if (summary.length === 0) summary.push("Correlation settings changed.")

  return { changed, before: beforeText, after: afterText, summary }
}
