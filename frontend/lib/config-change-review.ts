import { isText, type AlertingDestination, type ConfigPlaybook, type CorrelationConfig, type JsonValue, type WebhookAdapter } from "./api"
import { toYaml } from "./config-revision"
import { playbookMode } from "./playbook-mode"

export type ReviewText = { changed: boolean; before: string; after: string; summary: string[] }

type ConfigSnapshot = { playbooks: ConfigPlaybook[] } | { destinations: AlertingDestination[]; events: string[] } | CorrelationConfig

type JsonRecord = { [key: string]: JsonValue }

type ReviewDestination = AlertingDestination & { _id?: string; _source?: number }

type AlertingReview = { destinations: ReviewDestination[]; events: string[] }

export type DestinationIds = { before: (string | undefined)[]; after: (string | undefined)[] }

function snapshotJson(value: ConfigSnapshot): JsonValue {
  // SAFETY: configuration snapshots contain only JSON-compatible values.
  return JSON.parse(JSON.stringify(value)) as JsonValue
}

function isJsonRecord(value: JsonValue): value is JsonRecord {
  return value !== null && value instanceof Object && !Array.isArray(value)
}

function orderedJson(_key: string, value: JsonValue | undefined): JsonValue | undefined {
  if (value instanceof Object && !Array.isArray(value)) {
    // SAFETY: JSON.stringify supplies JSON-compatible values, so object entries are named fields.
    const record = value
    const ordered: JsonRecord = {}

    for (const key of Object.keys(record).sort()) {
      const entry = record[key]

      if (entry !== undefined) ordered[key] = entry
    }

    return ordered
  }

  return value
}

type ListPair = { leftIndex: number; rightIndex: number }

type NormalizeOptions = {
  pairLists?: (key: string, left: JsonValue[], right: JsonValue[]) => ListPair[] | undefined
}

function entryName(entry: JsonValue): string | undefined {
  if (!isJsonRecord(entry)) return undefined
  const name = entry.name

  return isText(name) ? name : undefined
}

function namedListPairs(left: JsonValue[], right: JsonValue[]): ListPair[] {
  const rightByName = new Map<string, number>()
  const pairs: ListPair[] = []
  const used = new Set<number>()

  right.forEach((entry, index) => {
    const name = entryName(entry)

    if (name !== undefined && !rightByName.has(name)) rightByName.set(name, index)
  })
  left.forEach((entry, leftIndex) => {
    const name = entryName(entry)

    if (name === undefined) return
    const rightIndex = rightByName.get(name)

    if (rightIndex === undefined || used.has(rightIndex)) return
    used.add(rightIndex)
    pairs.push({ leftIndex, rightIndex })
  })

  return pairs
}

/**
 * Keep explicit draft nulls while treating a null the saved version sent as
 * equivalent to an omitted key. Normalizing only when the left side is null
 * keeps a newly added null visible in the diff and the no-op check.
 */
function normalizeReviewPair(left: JsonValue, right: JsonValue, options: NormalizeOptions = {}, key = ""): [JsonValue, JsonValue] {
  if (isJsonRecord(left) && isJsonRecord(right)) {
    const leftOut: JsonRecord = {}
    const rightOut: JsonRecord = {}
    const keys = new Set([...Object.keys(left), ...Object.keys(right)])

    for (const key of keys) {
      const before = left[key]
      const after = right[key]
      const hasLeft = Object.hasOwn(left, key) && before !== undefined
      const hasRight = Object.hasOwn(right, key) && after !== undefined

      if (!hasLeft && !hasRight) continue

      if (before === null && (!hasRight || after === null)) continue

      if (!hasLeft) {
        if (hasRight && after !== undefined) rightOut[key] = after
        continue
      }

      if (before !== undefined && before !== null && hasRight && after !== undefined && after !== null) {
        const [shownLeft, shownRight] = normalizeReviewPair(before, after, options, key)

        leftOut[key] = shownLeft
        rightOut[key] = shownRight
        continue
      }

      if (before !== undefined) leftOut[key] = before

      if (hasRight && after !== undefined) rightOut[key] = after
    }

    return [leftOut, rightOut]
  }

  if (Array.isArray(left) && Array.isArray(right)) {
    const leftOut = [...left]
    const rightOut = [...right]

    const pairs = options.pairLists?.(key, left, right) ??
      left.slice(0, Math.min(left.length, right.length)).map((_, index) => ({ leftIndex: index, rightIndex: index }))

    for (const { leftIndex, rightIndex } of pairs) {
      if (leftIndex < 0 || rightIndex < 0 || leftIndex >= left.length || rightIndex >= right.length) continue
      const [shownLeft, shownRight] = normalizeReviewPair(left[leftIndex] ?? null, right[rightIndex] ?? null, options)

      leftOut[leftIndex] = shownLeft
      rightOut[rightIndex] = shownRight
    }

    return [leftOut, rightOut]
  }

  return [left, right]
}

/** JSON value key order and null/absent differences do not make a configuration change. */
export function sameConfigValue(left: ConfigSnapshot, right: ConfigSnapshot): boolean {
  const [before, after] = normalizeReviewPair(snapshotJson(left), snapshotJson(right))

  return JSON.stringify(before, orderedJson) === JSON.stringify(after, orderedJson)
}

/** A stable key for closing a save dialog when the draft changes. */
export function configSignature(value: ConfigSnapshot | null): string {
  return JSON.stringify(value, orderedJson)
}

const playbookLabel = (playbook: ConfigPlaybook, index: number) => (String(playbook.name ?? "").trim() || `#${index + 1}`)

function stepActions(playbook: ConfigPlaybook): string {
  return playbook.steps.map((step) => {
    if (step.action) return step.action

    if (Array.isArray(step.rules) && step.rules.length > 0) {
      return step.rules.map((rule) => rule?.action ?? "").join("+") || "rules"
    }

    return "no action"
  }).join(" → ")
}

export function playbookReview(before: ConfigPlaybook[], after: ConfigPlaybook[]): ReviewText {
  const [shownBefore, shownAfter] = normalizeReviewPair(snapshotJson({ playbooks: before }), snapshotJson({ playbooks: after }), {
    pairLists: (key, left, right) => key === "playbooks" ? namedListPairs(left, right) : undefined,
  })

  const beforeText = toYaml(shownBefore, { preserveNulls: true })
  const afterText = toYaml(shownAfter, { preserveNulls: true })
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

function maskDestination(dest: ReviewDestination, counterpart: ReviewDestination | undefined, side: "before" | "after"): ReviewDestination {
  const copy = { ...dest }
  const mask = (value: string, old: string | null | undefined) => (side === "after" && old !== value ? "changed" : "***")

  for (const [field] of SECRET_FIELDS) {
    const value = dest[field]

    if (typeof value === "string" && value !== "") copy[field] = mask(value, counterpart?.[field])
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

function compareDestinations(before: ReviewDestination[], after: ReviewDestination[], ids?: DestinationIds) {
  const beforeUsed = new Set<number>()
  const pairs: { beforeIndex: number; afterIndex: number }[] = []

  if (ids) {
    const beforeById = new Map<string, number>()
    ids.before.forEach((id, index) => { if (id !== undefined && !beforeById.has(id)) beforeById.set(id, index) })

    for (const [afterIndex, id] of ids.after.entries()) {
      if (id === undefined) continue
      const beforeIndex = beforeById.get(id)

      if (beforeIndex === undefined || beforeUsed.has(beforeIndex)) continue
      beforeUsed.add(beforeIndex)
      pairs.push({ beforeIndex, afterIndex })
    }
  } else {
    const afterUsed = new Set<number>()

    for (const [afterIndex, dest] of after.entries()) {
      const key = destinationKey(dest)
      const beforeIndex = before.findIndex((candidate, index) => !beforeUsed.has(index) && destinationKey(candidate) === key)

      if (beforeIndex >= 0) {
        beforeUsed.add(beforeIndex)
        afterUsed.add(afterIndex)
        pairs.push({ beforeIndex, afterIndex })
      }
    }

    const unmatchedBefore: number[] = []
    const unmatchedAfter: number[] = []

    for (let index = 0; index < before.length; index++) if (!beforeUsed.has(index)) unmatchedBefore.push(index)

    for (let index = 0; index < after.length; index++) if (!afterUsed.has(index)) unmatchedAfter.push(index)

    if (unmatchedBefore.length === unmatchedAfter.length) {
      unmatchedBefore.forEach((beforeIndex, index) => {
        beforeUsed.add(beforeIndex)
        pairs.push({ beforeIndex, afterIndex: unmatchedAfter[index] })
      })
    }
  }

  const added: { dest: ReviewDestination; index: number }[] = []
  const removed: { dest: ReviewDestination; index: number }[] = []

  for (const [index, dest] of after.entries()) {
    if (!pairs.some((pair) => pair.afterIndex === index)) added.push({ dest, index })
  }

  for (const [index, dest] of before.entries()) {
    if (!beforeUsed.has(index)) removed.push({ dest, index })
  }

  return { pairs, added, removed }
}

const sameEvents = (before: string[] | null = [], after: string[] | null = []) =>
  (before ?? []).slice().sort().join("\u0000") === (after ?? []).slice().sort().join("\u0000")

export function alertingReview(before: AlertingReview, after: AlertingReview, ids?: DestinationIds): ReviewText {
  const compared = compareDestinations(before.destinations, after.destinations, ids)
  const afterToBefore = new Map(compared.pairs.map((pair) => [pair.afterIndex, pair.beforeIndex]))
  const beforeToAfter = new Map(compared.pairs.map((pair) => [pair.beforeIndex, pair.afterIndex]))

  const destinationPairs = compared.pairs.map((pair) => ({ leftIndex: pair.beforeIndex, rightIndex: pair.afterIndex }))

  const [shownBefore, shownAfter] = normalizeReviewPair(snapshotJson({
    destinations: before.destinations.map((dest, index) => {
      const afterIndex = beforeToAfter.get(index)

      return maskDestination(dest, afterIndex === undefined ? undefined : after.destinations[afterIndex], "before")
    }),
    events: before.events,
  }), snapshotJson({
    destinations: after.destinations.map((dest, index) => {
      const beforeIndex = afterToBefore.get(index)

      return maskDestination(dest, beforeIndex === undefined ? undefined : before.destinations[beforeIndex], "after")
    }),
    events: after.events,
  }), {
    pairLists: (key) => key === "destinations" ? destinationPairs : undefined,
  })

  const beforeText = toYaml(shownBefore, { preserveNulls: true })
  const afterText = toYaml(shownAfter, { preserveNulls: true })

  const changed = !sameConfigValue(before, after)
  const summary: string[] = []

  if (!changed) return { changed, before: beforeText, after: afterText, summary }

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

    if (oldDest.channel !== newDest.channel || oldDest.chat_id !== newDest.chat_id ||
      oldDest.events_url !== newDest.events_url || oldDest.region !== newDest.region) {
      summary.push(`Destination settings changed for ${label}.`)
    }
  }

  const commonOrder = before.destinations.flatMap((_, index) => {
    const afterIndex = beforeToAfter.get(index)

    return afterIndex === undefined ? [] : [afterIndex]
  })

  if (commonOrder.some((afterIndex, index) => index > 0 && afterIndex < commonOrder[index - 1])) {
    summary.push("Destination order changed.")
  }

  if (!sameEvents(before.events, after.events)) summary.push("Global alert event filters changed.")

  if (summary.length === 0) summary.push("Alerting settings changed.")

  return { changed, before: beforeText, after: afterText, summary }
}

function maskAdapter(adapter: WebhookAdapter, counterpart: WebhookAdapter | undefined, side: "before" | "after"): WebhookAdapter {
  if (adapter.auth.type !== "hmac" || !adapter.auth.secret_env) return adapter

  const old = counterpart?.auth.type === "hmac" ? counterpart.auth.secret_env : undefined

  return {
    ...adapter,
    auth: { ...adapter.auth, secret_env: side === "after" && old !== adapter.auth.secret_env ? "changed" : "***" },
  }
}

function maskCorrelation(config: CorrelationConfig, counterpart: CorrelationConfig | undefined, side: "before" | "after"): CorrelationConfig {
  const byName = new Map((counterpart?.webhook_adapters ?? []).map((adapter) => [adapter.name, adapter]))

  return {
    ...config,
    webhook_adapters: config.webhook_adapters?.map((adapter) => maskAdapter(adapter, byName.get(adapter.name), side)),
  }
}

const THRESHOLD_FIELDS = [
  ["confidence_threshold", "Confidence threshold", ""], ["min_sources", "Min sources", ""], ["window_seconds", "Window", "s"],
  ["default_weight", "Default weight", ""], ["confidence_decay_half_life_seconds", "Confidence half-life", "s"],
] as const

export function correlationReview(before: CorrelationConfig, after: CorrelationConfig): ReviewText {
  const [shownBefore, shownAfter] = normalizeReviewPair(
    snapshotJson(maskCorrelation(before, after, "before")),
    snapshotJson(maskCorrelation(after, before, "after")),
    { pairLists: (key, left, right) => key === "webhook_adapters" ? namedListPairs(left, right) : undefined },
  )

  const beforeText = toYaml(shownBefore, { preserveNulls: true })
  const afterText = toYaml(shownAfter, { preserveNulls: true })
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

  for (const name of new Set([...newSources, ...oldSources])) {
    const old = before.sources?.[name]
    const next = after.sources?.[name]
    const oldInterval = old?.heartbeat_interval_seconds
    const nextInterval = next?.heartbeat_interval_seconds

    if (oldInterval !== nextInterval) {
      if (oldInterval === undefined) summary.push(`Source "${name}" heartbeat interval set to ${nextInterval}s.`)
      else if (nextInterval === undefined) summary.push(`Source "${name}" heartbeat interval removed.`)
      else summary.push(`Source "${name}" heartbeat interval changed from ${oldInterval}s to ${nextInterval}s.`)
    }

    if ((old?.heartbeat_traffic ?? false) !== (next?.heartbeat_traffic ?? false)) {
      summary.push(next?.heartbeat_traffic
        ? `Source "${name}" heartbeat now expects traffic progress.`
        : `Source "${name}" heartbeat no longer expects traffic progress.`)
    }

    if (!old || !next) continue
    const oldMode = old.mode ?? "primary"
    const nextMode = next.mode ?? "primary"

    if (oldMode !== nextMode) {
      summary.push(`Source "${name}" role changed from ${oldMode} to ${nextMode} (${nextMode === "corroborating" ? "only corroborates; cannot start a ban" : "may start a ban"}).`)
    }

    if (old.weight !== next.weight) summary.push(`Source "${name}" weight changed from ${old.weight} to ${next.weight}.`)

    if ((old.reports_end ?? false) !== (next.reports_end ?? false)) {
      summary.push(next.reports_end
        ? `Source "${name}" now keeps its attacks open until it reports their end.`
        : `Source "${name}" no longer keeps attacks open. Its open attacks end now.`)
    }

    if (old.type !== next.type || JSON.stringify(old.match_dimensions ?? []) !== JSON.stringify(next.match_dimensions ?? []) ||
      JSON.stringify(old.confidence_mapping) !== JSON.stringify(next.confidence_mapping)) {
      summary.push(`Source "${name}" settings changed.`)
    }
  }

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

    if (old.auth.type === "hmac" && adapter.auth.type === "hmac" && old.auth.secret_env !== adapter.auth.secret_env) {
      summary.push(`Webhook adapter "${label}" secret changed.`)
    }
  }

  for (const name of oldAdapters.keys()) if (!newAdapters.has(name)) summary.push(`Webhook adapter "${name || "unnamed"}" removed.`)

  if (summary.length === 0) summary.push("Correlation settings changed.")

  return { changed, before: beforeText, after: afterText, summary }
}
