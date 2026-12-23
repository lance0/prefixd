import { eventDirection, type CorrelationConfig, type CorroboratorActivityEntry, type DetectorWatch, type Event, type EventsResponse, type HealthResponse, type MatchDimension, type SourceConfig, type WebhookAdapter } from "./api"
import { formatConfidence } from "./confidence"
import { secondsWords } from "./playbook-words"
import type { Tone } from "./rule-row"

// A detector is a name. Its settings, its webhook and its reports are three things that the controller keeps apart.

export interface Detector {
  name: string
  /** What is set for its name; without it the default weight counts. */
  settings: SourceConfig | null
  webhook: WebhookAdapter | null
}

/** Those that are set up, then those that only report or are watched. */
export function detectorsOf({ sources, webhook_adapters: adapters }: CorrelationConfig, reporting: Iterable<string>, watched: Iterable<string> = []): Detector[] {
  const webhooks = new Map((adapters ?? []).map((adapter) => [adapter.name, adapter]))
  const byName = (a: string, b: string) => a.localeCompare(b, "en")
  const configured = new Set([...Object.keys(sources ?? {}), ...webhooks.keys()])
  const known = [...configured].sort(byName)
  const others = [...new Set([...reporting, ...watched])].filter((name) => !configured.has(name)).sort(byName)

  return [...known, ...others].map((name) => ({ name, settings: sources && Object.hasOwn(sources, name) ? sources[name] : null, webhook: webhooks.get(name) ?? null }))
}

/** It never starts a rule. */
export const isConfirming = ({ settings }: Detector) => settings?.mode === "corroborating"

export const isSetUp = ({ settings, webhook }: Detector) => settings !== null || webhook !== null

const TYPES = new Map([["detector", "Detector"], ["telemetry", "Telemetry"], ["manual", "Manual"]])

export function kindWords({ settings, webhook }: Detector): string {
  const kind = settings?.type ? TYPES.get(settings.type) ?? settings.type : null

  return [kind, webhook ? (kind ? "webhook" : "Webhook") : null].filter(Boolean).join(", ") || (settings ? "Detector" : "Not set up")
}

/* What it reported ----------------------------------------------------------- */

/** What the controller answered. Undefined is a read that has no answer yet, or none any more. */
export interface DetectorReads {
  /** The newest reports of the last 24 hours, of every detector together. */
  day: EventsResponse | undefined
  /** The newest stored report of a detector that is not among them, or null when none is stored. */
  newest: ReadonlyMap<string, Event | null> | undefined
  /** What is left of the last 24 hours from those that only confirm. A signal that confirmed nothing is deleted. */
  confirming: CorroboratorActivityEntry[] | undefined
}

export interface Activity {
  /** "not kept": no signal of the last 24 hours is left, which does not say that none came. */
  last: { kind: "at"; at: string } | { kind: "none" } | { kind: "not kept" } | { kind: "unknown" }
  /** It is known to have reported in the last 24 hours. */
  isRecent: boolean
  /** In 24 hours. Null is not known. */
  count: number | null
  /** The number is not exact: there can be more. */
  bound: "exact" | "at least"
  /** Whether its reports say which way an attack goes. */
  direction: "outgoing" | "given" | "missing" | "unknown"
}

const newestOf = (times: (string | null | undefined)[]) => times.flatMap((at) => (at ? [at] : [])).sort((a, b) => Date.parse(b) - Date.parse(a)).at(0)

/** Neither of them has a field for the direction. */
const hasNoDirection = ({ name, webhook }: Detector) => webhook !== null || name === "alertmanager"

export function activityOf(detector: Detector, { day, newest, confirming }: DetectorReads, dayStart: number): Activity {
  const { name } = detector
  const reports = day?.events.filter(({ source }) => source === name) ?? []
  const before = newest?.get(name)
  const signals = confirming?.find(({ source }) => source === name)
  const at = newestOf([reports.at(0)?.ingested_at, before?.ingested_at, signals?.last_seen])
  const seen = [...reports, ...(before ? [before] : [])]
  const directions = new Set(seen.map((event) => eventDirection(event)?.direction))

  const direction = directions.has("outgoing") ? "outgoing" : directions.has("incoming") ? "given"
    : seen.length > 0 || hasNoDirection(detector) ? "missing" : "unknown"

  const isRecent = at !== undefined && Date.parse(at) >= dayStart

  // The controller deletes a signal that confirmed nothing, and counts one twice that waits and confirmed.
  if (isConfirming(detector)) return { last: at ? { kind: "at", at } : { kind: confirming ? "not kept" : "unknown" }, isRecent, count: null, bound: "exact", direction }

  // The list ended before it, so it reported and nobody knows how often.
  const count = reports.length > 0 ? reports.length : isRecent ? 1 : day && (before !== undefined || !day.has_more) ? 0 : null

  return {
    last: at ? { kind: "at", at } : before === null ? { kind: "none" } : { kind: "unknown" },
    isRecent, count, bound: reports.length > 0 ? (day?.has_more ? "at least" : "exact") : count ? "at least" : "exact", direction,
  }
}

export function countWords({ count, bound }: Activity): string {
  if (count === null) return "Not known"

  if (count === 0) return "None"
  const number = count.toLocaleString("en-US")

  return bound === "at least" ? `${number} or more` : number
}

/* What the controller says about its heartbeat watches ----------------------- */

/** The health answer that carries the watches. */
export type WatchEvidence =
  /** The controller does not have the field: an older version. */
  | { kind: "unavailable" }
  /** The health answer is missing, failed or older than allowed. */
  | { kind: "unknown"; loading: boolean }
  | { kind: "current"; watches: ReadonlyMap<string, DetectorWatch>; uptimeSeconds: number | null }

export type HeartbeatState = "off" | "unavailable" | "inactive" | "unknown" | "waiting" | "current" | "silent"

export type HeartbeatReason = "read" | "standby" | "credential_store_unavailable" | "config_only" | "malformed" | "reset" | null

export interface Heartbeat {
  state: HeartbeatState
  /** The watch from a current health answer, when its record can be read. */
  watch: DetectorWatch | null
  /** The longest allowed gap in seconds, from the watch or from the settings. */
  interval: number | null
  reason: HeartbeatReason
  /** Whether the watch expects traffic counters to advance. */
  expectsTraffic: boolean
  /** Controller uptime from the same health answer, when current. */
  uptimeSeconds: number | null
  /** The first health answer is on its way. */
  isLoading: boolean
}

const LIVENESS: Record<string, true> = { waiting: true, current: true, silent: true, unknown: true }
const TRAFFIC: Record<string, true> = { not_monitored: true, waiting: true, current: true, stale: true, unobserved: true }

const isAge = (value: unknown): value is number | null => value === null || (typeof value === "number" && Number.isFinite(value) && value >= 0)
const isPositive = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && value > 0

function isWatch(watch: DetectorWatch): boolean {
  return typeof watch.source === "string"
    && isPositive(watch.interval_seconds)
    && isAge(watch.watch_elapsed_seconds)
    && isAge(watch.last_heartbeat_age_seconds)
    && typeof watch.liveness === "string" && LIVENESS[watch.liveness] === true
    && typeof watch.traffic === "string" && TRAFFIC[watch.traffic] === true
    && isAge(watch.traffic_age_seconds)
    && (watch.reset_reason === null || typeof watch.reset_reason === "string")
}

/** The watches from a health answer, or why there are none to show. */
export function watchEvidenceOf(health: HealthResponse | undefined, isCurrent: boolean, isLoading: boolean): WatchEvidence {
  if (!isCurrent || !health) return { kind: "unknown", loading: isLoading }
  const { detector_watches: watches, uptime_seconds: uptime } = health

  if (watches === undefined) return { kind: "unavailable" }
  if (!Array.isArray(watches)) return { kind: "unknown", loading: false }

  const bySource = new Map<string, DetectorWatch>()
  for (const watch of watches) {
    if (typeof watch?.source !== "string" || bySource.has(watch.source)) return { kind: "unknown", loading: false }
    bySource.set(watch.source, watch)
  }

  return { kind: "current", watches: bySource, uptimeSeconds: isAge(uptime) ? uptime : null }
}

/**
 * What the page knows about one detector's heartbeat. The server decides the state; the page
 * only rejects an answer that is old, failed or cannot be read, and never shows it as healthy.
 */
export function heartbeatOf(detector: Detector, evidence: WatchEvidence): Heartbeat {
  const setting = detector.settings?.heartbeat_interval_seconds
  const configuredInterval = isPositive(setting) ? setting : null
  const configuredTraffic = detector.settings?.heartbeat_traffic === true
  const base = {
    watch: null,
    interval: configuredInterval,
    expectsTraffic: configuredTraffic,
    uptimeSeconds: null,
    isLoading: false,
  }

  if (evidence.kind === "unavailable") return { ...base, state: "unavailable", reason: null }
  if (evidence.kind === "unknown") return { ...base, state: "unknown", reason: "read", isLoading: evidence.loading }

  const { uptimeSeconds } = evidence
  const raw = evidence.watches.get(detector.name)

  if (raw === undefined) {
    return configuredInterval === null
      ? { ...base, uptimeSeconds, state: "off", reason: null, expectsTraffic: false }
      : { ...base, uptimeSeconds, state: "inactive", reason: "config_only" }
  }
  if (!isWatch(raw)) return { ...base, uptimeSeconds, state: "unknown", reason: "malformed" }

  const interval = raw.interval_seconds
  const last = raw.last_heartbeat_age_seconds
  const elapsed = raw.watch_elapsed_seconds
  let reason: HeartbeatReason = null
  let state: HeartbeatState

  if (raw.liveness === "unknown") {
    state = "unknown"
    reason = raw.reset_reason === "standby" ? "standby" : raw.reset_reason === "credential_store_unavailable" ? "credential_store_unavailable" : "reset"
  } else if (raw.reset_reason !== null) {
    return { ...base, watch: null, uptimeSeconds, state: "unknown", reason: "malformed" }
  } else if (raw.liveness === "current") {
    if (last === null || last >= interval) return { ...base, watch: null, uptimeSeconds, state: "unknown", reason: "malformed" }
    state = "current"
  } else if (raw.liveness === "waiting") {
    if (last !== null) return { ...base, watch: null, uptimeSeconds, state: "unknown", reason: "malformed" }
    state = "waiting"
  } else {
    if (last !== null ? last < interval : elapsed === null || elapsed < interval) return { ...base, watch: null, uptimeSeconds, state: "unknown", reason: "malformed" }
    state = "silent"
  }

  const traffic = raw.traffic
  const trafficAge = raw.traffic_age_seconds
  const trafficFits = traffic === "not_monitored" ? trafficAge === null
    : traffic === "current" ? trafficAge !== null && trafficAge < interval
      : traffic === "stale" ? trafficAge === null || trafficAge >= interval
        : true

  if (!trafficFits || (traffic === "current" && state !== "current")) return { ...base, uptimeSeconds, state: "unknown", reason: "malformed" }

  return {
    state,
    watch: raw,
    interval,
    reason,
    expectsTraffic: traffic !== "not_monitored",
    uptimeSeconds,
    isLoading: false,
  }
}

export interface EvidenceWords {
  tone: Tone
  lead: string
  rest: string
}

export const ageWords = (seconds: number) => `${secondsWords(seconds)} ago`

/** The full words for the heartbeat, in the panel. */
export function heartbeatWords(heartbeat: Heartbeat): EvidenceWords {
  const { state, watch, interval, reason } = heartbeat

  switch (state) {
    case "off":
      return { tone: "muted", lead: "Not watched", rest: "No heartbeat is set for this detector." }
    case "unavailable":
      return { tone: "muted", lead: "Not available", rest: "This controller does not report detector heartbeats." }
    case "inactive":
      return { tone: "muted", lead: "Watch not active yet", rest: "A heartbeat is configured, but the controller has not listed this watch." }
    case "unknown": {
      const rest = reason === "standby"
        ? "This controller is on standby. Watches start over after a takeover; no earlier beat counts."
        : reason === "credential_store_unavailable"
          ? "The controller cannot check detector tokens now. Watches start over when the token store answers."
          : reason === "malformed"
            ? "The controller reported a watch that this page cannot read."
            : reason === "reset"
              ? "The watch was reset and has not reported yet. No earlier beat counts."
              : "The controller's health could not be read or is old."

      return { tone: "muted", lead: "Not known", rest }
    }
    case "waiting":
      return { tone: "muted", lead: "No beat yet", rest: interval === null ? "It has not checked in yet." : `A beat is expected within ${secondsWords(interval)} of the watch start.` }
    case "current":
      return { tone: "ok", lead: `Checked in ${ageWords(watch?.last_heartbeat_age_seconds ?? 0)}`, rest: interval === null ? "" : `The limit is ${secondsWords(interval)} without a beat.` }
    case "silent": {
      const last = watch?.last_heartbeat_age_seconds ?? null

      return last === null
        ? { tone: "warn", lead: "No beat since the watch started", rest: interval === null ? "The limit has passed." : `The ${secondsWords(interval)} limit has passed.` }
        : { tone: "warn", lead: `Silent for ${secondsWords(last)}`, rest: `The last beat was ${ageWords(last)}.${interval === null ? "" : ` The limit is ${secondsWords(interval)}.`}` }
    }
  }

  return { tone: "muted", lead: "Not known", rest: "The controller's health could not be read or is old." }
}

/** The short words for the list. */
export function heartbeatShortWords(heartbeat: Heartbeat): string {
  const { state, watch } = heartbeat

  switch (state) {
    case "off": return "Off"
    case "unavailable": return "Not available"
    case "inactive": return "Not active yet"
    case "unknown": return "Not known"
    case "waiting": return "No beat yet"
    case "current": return ageWords(watch?.last_heartbeat_age_seconds ?? 0)
    case "silent": {
      const last = watch?.last_heartbeat_age_seconds ?? null

      return last === null ? "Silent since start" : `Silent for ${secondsWords(last)}`
    }
  }

  return "Not known"
}

/** The traffic evidence, when the watch expects counters or has something to say about them. */
export function trafficWords(heartbeat: Heartbeat): EvidenceWords | null {
  const { watch, state, reason, expectsTraffic } = heartbeat

  if (watch) {
    if (watch.traffic === "not_monitored") return null
    const age = watch.traffic_age_seconds
    const limit = secondsWords(watch.interval_seconds)

    switch (watch.traffic) {
      case "waiting":
        return { tone: "muted", lead: "Waiting for the first traffic progress", rest: `Counters must advance within ${limit} of the watch start.` }
      case "current":
        return { tone: "ok", lead: `Last progress ${ageWords(age ?? 0)}`, rest: `Traffic should advance within ${limit}.` }
      case "stale":
        return { tone: "warn", lead: age === null ? "No traffic progress since the watch started" : `No traffic progress for ${secondsWords(age)}`, rest: `Traffic should advance within ${limit}.` }
      case "unobserved": {
        const prior = age === null ? "" : `Last progress was ${ageWords(age)}. `
        const why = reason === "standby"
          ? "This controller is on standby."
          : reason === "credential_store_unavailable"
            ? "The controller cannot check detector tokens now."
            : state === "silent"
              ? "Not checked while the detector is silent."
              : "Not checked while the watch is not observed."

        return { tone: "muted", lead: "Not observed", rest: `${prior}${why}` }
      }
    }
  }

  if (!expectsTraffic) return null
  if (state === "unavailable") return { tone: "muted", lead: "Not available", rest: "This controller does not report detector heartbeats." }
  if (state === "inactive") return { tone: "muted", lead: "Not active yet", rest: "Traffic is checked once the watch is active." }
  if (state === "unknown") return { tone: "muted", lead: "Not known", rest: heartbeatWords(heartbeat).rest }

  return null
}

/** A shorter line for traffic in the list, or null when there is nothing to show. */
export function trafficShortWords(heartbeat: Heartbeat): string | null {
  if (!heartbeat.expectsTraffic) return null
  const { watch, state } = heartbeat

  if (watch) {
    const age = watch.traffic_age_seconds

    if (watch.traffic === "waiting") return "Traffic: none yet"
    if (watch.traffic === "current") return `Traffic ${ageWords(age ?? 0)}`
    if (watch.traffic === "stale") return age === null ? "Traffic: no progress since start" : `Traffic: no progress for ${secondsWords(age)}`
    if (watch.traffic === "unobserved") return "Traffic: not observed"
    return null
  }

  if (state === "unavailable") return "Traffic: not available"
  if (state === "inactive") return "Traffic: not active yet"
  if (state === "unknown") return "Traffic: not known"

  return null
}

/* How much it counts --------------------------------------------------------- */

/** The controller keeps these as single floats, so 0.8 comes back as 0.800000011920929. */
export const shownNumber = (value: number) => Number(value.toPrecision(6))

const percent = (weight: number) => `${shownNumber(weight * 100).toLocaleString("en-US", { maximumFractionDigits: 1 })}%`

/** Its weight beside one of 1: "In full", "80%", "Nothing". */
export const weightWords = (weight: number) => (shownNumber(weight) === 1 ? "In full" : weight === 0 ? "Nothing" : percent(weight))

const COUNT = new Map([[1, "One"], [2, "Two"], [3, "Three"], [4, "Four"], [5, "Five"], [6, "Six"], [7, "Seven"], [8, "Eight"], [9, "Nine"]])
export const numberWord = (count: number) => COUNT.get(count) ?? count.toLocaleString("en-US")

type Agreement = Pick<CorrelationConfig, "enabled" | "min_sources" | "confidence_threshold" | "window_seconds" | "confidence_decay_half_life_seconds">

/** The rule for all detectors: what has to come together, and what that means. */
export function agreementWords({ enabled, min_sources: min, confidence_threshold: threshold, window_seconds: window, confidence_decay_half_life_seconds: halfLife }: Agreement): { lead: string; rest: string[] } {
  if (!enabled) {
    return { lead: "One report is enough", rest: ["Correlation is off, so prefixd looks at each report alone. Weights and confidence do not count."] }
  }

  const confidence = threshold > 0 ? formatConfidence(threshold) : null
  const time = secondsWords(window)

  return {
    lead: min === 1 ? "One detector is enough" : `${numberWord(min)} detectors must agree within ${time}`,
    rest: [
      min === 1
        ? confidence ? `Its confidence must be ${confidence} or more. Reports of the same attack within ${time} count together.` : `Its confidence does not matter. Reports of the same attack within ${time} count together.`
        : `They must report the same attack${confidence ? `, with ${confidence} confidence together` : ", with any confidence"}. A single detector makes no rule.`,
      ...(halfLife ? [`Older reports count less: half after ${secondsWords(halfLife)}.`] : []),
      ...(confidence ? ["A report without a confidence counts as 0%."] : []),
    ],
  }
}

/** What one report of this detector alone can do. */
export function aloneWords(detector: Detector, config: CorrelationConfig): string {
  if (isConfirming(detector)) return "It never starts a rule. It only makes the reports of others more certain."

  if (!config.enabled) return "One report of it is enough."

  if (config.min_sources > 1) return `Its report alone makes no rule. ${numberWord(config.min_sources)} detectors must agree.`

  if (config.confidence_threshold <= 0) return "Its report alone is enough."

  if ((detector.settings?.weight ?? config.default_weight) === 0) return "Its report alone makes no rule, because its confidence counts for nothing."

  return `Its report alone is enough with ${formatConfidence(config.confidence_threshold)} confidence or more.`
}

export const DIMENSIONS: Record<MatchDimension, string> = { customer_id: "customer", pop: "POP", service_id: "service", interface: "interface" }

/* How it is connected -------------------------------------------------------- */

const DOCS = "https://github.com/lance0/prefixd/blob/main/docs/"
const guide = (page: string) => `${DOCS}how-to/detectors/${page}.md`

interface Connection {
  /** Where it sends its reports. */
  route: string
  note?: string
  guide: { label: string; href: string }
}

export function connectionOf(detector: Detector): Connection {
  const { name, webhook } = detector

  if (isConfirming(detector)) return { route: "/v1/signals/corroborator", guide: { label: "Guide for confirming signals", href: guide("corroborating-signals") } }

  // A webhook can have any name, also that of a route.
  if (webhook) {
    const own = ["kentik", "wanguard"].find((product) => name.includes(product))

    return { route: `/v1/signals/webhook/${name}`, guide: own ? { label: `Guide for ${own === "kentik" ? "Kentik" : "Wanguard"}`, href: guide(own) } : { label: "Guide for webhooks", href: guide("generic-webhook") } }
  }

  if (name === "fastnetmon" || name === "fastnetmon-hostgroup") return { route: "/v1/signals/fastnetmon", note: "Its notify script uses /v1/events instead.", guide: { label: "Guide for FastNetMon", href: guide("fastnetmon") } }

  if (name === "alertmanager") return { route: "/v1/signals/alertmanager", guide: { label: "Guide for Alertmanager", href: `${DOCS}reference/api.md#alertmanager-webhook` } }

  return { route: "/v1/events", guide: { label: "How to send reports", href: `${DOCS}reference/api.md#ingest-attack-event` } }
}
