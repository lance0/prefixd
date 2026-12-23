import type { CorrelationConfig } from "@/lib/api"

export const SOURCE_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/
const BUILT_IN_SOURCES = ["fastnetmon", "fastnetmon-hostgroup", "alertmanager"]

export function detectorSources(correlation?: CorrelationConfig) {
  const bearerAdapters = (correlation?.webhook_adapters ?? [])
    .filter((adapter) => adapter.enabled && adapter.auth.type === "bearer")
    .map((adapter) => adapter.name)

  const sourceSuggestions = [...new Set([...BUILT_IN_SOURCES, ...bearerAdapters, ...Object.keys(correlation?.sources ?? {})])]
    .filter((source) => SOURCE_PATTERN.test(source))

  /** These take no token: they check a signature. */
  const signed = (correlation?.webhook_adapters ?? []).filter((adapter) => adapter.enabled && adapter.auth.type === "hmac")
  const matchSources = [...new Set([...sourceSuggestions, ...signed.map(({ name }) => name)])]

  return { bearerAdapters, sourceSuggestions, matchSources, signed }
}
