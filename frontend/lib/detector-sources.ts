import type { CorrelationConfig } from "@/lib/api"

export const SOURCE_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/
const BUILT_IN_SOURCES = ["fastnetmon", "fastnetmon-hostgroup", "alertmanager"]

export function detectorSources(correlation?: CorrelationConfig) {
  const bearerAdapters = (correlation?.webhook_adapters ?? [])
    .filter((adapter) => adapter.enabled && adapter.auth.type === "bearer")
    .map((adapter) => adapter.name)

  const sourceSuggestions = [...new Set([...BUILT_IN_SOURCES, ...bearerAdapters, ...Object.keys(correlation?.sources ?? {})])]
    .filter((source) => SOURCE_PATTERN.test(source))

  return { bearerAdapters, sourceSuggestions }
}
