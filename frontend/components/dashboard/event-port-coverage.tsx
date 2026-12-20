import type { Event } from "@/lib/api"
import { StatusPill } from "./status-pill"

// GET /v1/events persists the controller's coverage notice in outcome_reason,
// not the per-rule POST response. Never infer refusals from detector input.
const coverage = /(?:^|; )destination ports: ([^;]+)/
const omitted = /(?:^|; )destination ports omitted by policy \(first \d+ distinct eligible ports only\): \[(\d+(?:, \d+)*)\]/
const missing = /(?:^|, )(refused|unconfirmed) \[(\d+(?:, \d+)*)\]/g

export function EventPortCoverage({ event, detail = false }: { event: Event; detail?: boolean }) {
  const reason = event.outcome_reason

  if (!reason?.includes("destination ports")) return null

  const chunks = coverage.exec(reason)?.[1]
  const skipped = omitted.exec(reason)?.[1]
  const admitted = event.outcome === "mitigated" || event.outcome === "extended" || event.outcome === "dry_run"
  const gaps = admitted && chunks ? Array.from(chunks.matchAll(missing)) : []

  if (!skipped && !gaps.length) return null

  if (!detail) {
    return (
      <span className="mt-1 block">
        <StatusPill tone="warning">{admitted && chunks ? "Partial port coverage" : "Ports omitted"}</StatusPill>
      </span>
    )
  }

  return (
    <span className="mt-1 block text-sm font-medium text-warning tabular-nums">
      {skipped && <span className="block">Omitted by policy: {skipped}</span>}
      {gaps.map(([, status, ports]) => (
        <span key={ports} className="block">{status === "refused" ? "Refused" : "Unconfirmed"}: {ports}</span>
      ))}
    </span>
  )
}
