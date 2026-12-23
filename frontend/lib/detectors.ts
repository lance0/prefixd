import { eventDirection, type CorrelationConfig, type CorroboratorActivityEntry, type Event, type EventsResponse, type MatchDimension, type SourceConfig, type WebhookAdapter } from "./api"
import { formatConfidence } from "./confidence"
import { secondsWords } from "./playbook-words"

// A detector is a name. Its settings, its webhook and its reports are three things that the controller keeps apart.

export interface Detector {
  name: string
  /** What is set for its name; without it the default weight counts. */
  settings: SourceConfig | null
  webhook: WebhookAdapter | null
}

/** Those that are set up, and then those that only report. */
export function detectorsOf({ sources, webhook_adapters: adapters }: CorrelationConfig, reporting: Iterable<string>): Detector[] {
  const webhooks = new Map((adapters ?? []).map((adapter) => [adapter.name, adapter]))
  const byName = (a: string, b: string) => a.localeCompare(b, "en")
  const known = [...new Set([...Object.keys(sources ?? {}), ...webhooks.keys()])].sort(byName)
  const others = [...new Set(reporting)].filter((name) => !known.includes(name)).sort(byName)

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
