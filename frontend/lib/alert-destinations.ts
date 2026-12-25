import type { AlertingDestination } from "./api"
import { HIDDEN_SECRET, type DraftText } from "@/components/dashboard/config-alerts"
import { toYaml } from "./config-revision"

export const DEST_TYPES = ["slack", "discord", "teams", "telegram", "pagerduty", "opsgenie", "generic"] as const

export type DestType = (typeof DEST_TYPES)[number]

const DEST_LABELS: Record<DestType, string> = {
  slack: "Slack",
  discord: "Discord",
  teams: "Microsoft Teams",
  telegram: "Telegram",
  pagerduty: "PagerDuty",
  opsgenie: "OpsGenie",
  generic: "Generic webhook",
}

export const destLabel = ({ type }: Pick<AlertingDestination, "type">): string => DEST_LABELS[type] ?? type

// Third-party brand colors identify each destination as a small swatch beside its name.
const DEST_COLORS: Record<DestType, string> = {
  slack: "bg-[#4A154B] dark:bg-[#B565B8]",
  discord: "bg-[#5865F2]",
  teams: "bg-[#6264A7]",
  telegram: "bg-[#0088CC]",
  pagerduty: "bg-[#06AC38]",
  opsgenie: "bg-[#2684FF]",
  generic: "bg-muted-foreground",
}

export const destColor = ({ type }: Pick<AlertingDestination, "type">) => DEST_COLORS[type] ?? DEST_COLORS.generic

export const SECRET_FIELDS = [
  ["webhook_url", "webhook URL"],
  ["bot_token", "bot token"],
  ["routing_key", "routing key"],
  ["api_key", "API key"],
  ["url", "URL"],
  ["secret", "signing secret"],
] as const

export type SecretField = (typeof SECRET_FIELDS)[number][0]

/** The variable of the controller that holds a secret. The controller names it beside the secret. */
export function envOf(dest: AlertingDestination, field: SecretField): string | null {
  return dest[`${field}_env`] ?? null
}

const hostOf = (url: string) => (URL.canParse(url) ? new URL(url).host : url)

/** What tells it from another one of its kind, or null when the controller names nothing. */
export function destSummary({ type, channel, chat_id: chat, events_url: url, region }: AlertingDestination): string | null {
  if (type === "slack") return channel || null

  if (type === "telegram") return chat ? `Chat ${chat}` : null

  if (type === "pagerduty") return url ? hostOf(url) : null

  return type === "opsgenie" && region ? `${region.toUpperCase()} region` : null
}

/** What stands for each destination in the address of the page. */
export const destId = ({ type }: Pick<AlertingDestination, "type">, index: number) => `${type}-${index + 1}`

/** Drop the wire-only saved position so diffs, dirty checks and YAML copies stay clean. */
export function stripSavedIndex(dest: AlertingDestination): AlertingDestination {
  const { saved_index: _savedIndex, ...rest } = dest

  return rest
}

/** Whether a destination still relies on a redacted `***` secret, header or `*_env` binding. */
export function hasKeptSecret(dest: AlertingDestination): boolean {
  if (SECRET_FIELDS.some(([field]) => envOf(dest, field) !== null || dest[field] === "***")) return true

  return Object.values(dest.headers ?? {}).some((value) => value === "***")
}

// Destinations as JSON with each destination's keys sorted, so a field the
// draft removed and added again compares equal wherever its key now sits.
// The editor never reorders nested `headers` or `events`.
export function canonicalDestinations(destinations: AlertingDestination[]): string {
  return JSON.stringify(destinations.map((dest) => Object.fromEntries(Object.entries(stripSavedIndex(dest)).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))))
}

/** The configuration as text, without the secrets typed into it. The controller masks saved ones. */
export function alertingText({ destinations, events }: { destinations: AlertingDestination[]; events: string[] }): DraftText {
  const retype: string[] = []

  const shown = destinations.map((dest, index) => {
    const hide = (value: string, field: string) => {
      if (value === "" || value === "***") return value
      retype.push(`${destLabel(dest)} ${index + 1} ${field}`)

      return HIDDEN_SECRET
    }

    const copy = { ...stripSavedIndex(dest) }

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
