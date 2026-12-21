import type { Event } from "@/lib/api"
import { StatusPill } from "./status-pill"

export function EventPortCoverage({ event, detail = false }: { event: Event; detail?: boolean }) {
  const coverage = event.port_coverage

  if (!coverage) return null

  const { omitted, refused, unknown } = coverage

  if (!omitted.length && !refused.length && !unknown.length) return null

  if (!detail) {
    const partial = event.outcome === "mitigated" || event.outcome === "extended" || event.outcome === "dry_run"

    if (!partial && !unknown.length) return null

    return (
      <span className="mt-1 block">
        <StatusPill tone="warning">{partial ? "Partial port coverage" : "Port gaps"}</StatusPill>
      </span>
    )
  }

  return (
    <span className="mt-1 block text-sm font-medium text-warning tabular-nums">
      <span className="block">Destination ports</span>
      {omitted.length > 0 && <span className="block">Omitted by policy: {omitted.join(", ")}</span>}
      {refused.length > 0 && <span className="block">Refused: {refused.join(", ")}</span>}
      {unknown.length > 0 && <span className="block">Unknown (server error): {unknown.join(", ")}</span>}
    </span>
  )
}
