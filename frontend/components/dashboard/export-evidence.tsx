"use client"

import { Heading, Statement } from "@/components/dashboard/details"
import { StatusDot, StatusIcon } from "@/components/dashboard/rule-parts"
import { useTimeFormat } from "@/components/time-zone-provider"
import type { BlackholeExportEvidence, ExportDisposition } from "@/lib/api"
import type { Tone } from "@/lib/rule-row"

/** Committed is the speaker's Adj-RIB-Out for that peer, never router state. */
export const DISPOSITION: Record<ExportDisposition, { label: string; tone: Tone }> = {
  committed: { label: "Committed to peer (Adj-RIB-Out)", tone: "ok" },
  withheld: { label: "Withheld", tone: "bad" },
  pending: { label: "Pending", tone: "warn" },
  not_established: { label: "No session, so sent nothing", tone: "muted" },
}

interface Answer {
  tone: Tone
  lead: string
  rest: string | null
}

/** What the last read says. An old or failed one says nothing about now. */
function answerOf(evidence: BlackholeExportEvidence, noun: string): Answer {
  const { status, historical, warning, peers, counts } = evidence
  const established = peers.filter(({ disposition }) => disposition !== "not_established")

  if (status === "error") return { tone: "warn", lead: "Export unknown", rest: `The last read failed${evidence.error ? `: ${evidence.error}` : ""}. Export is unknown, not empty.` }

  if (historical) return { tone: "muted", lead: "This is from before", rest: "What is exported now is unknown until the next complete read." }

  switch (status) {
    case "observed":
      return warning
        ? { tone: "bad", lead: "Exported to no peer", rest: `No Established peer has this ${noun} in its Adj-RIB-Out, so no router is sent it. ${warning.message} (${warning.reason})` }
        : { tone: counts.committed > 0 ? "ok" : "warn", lead: `Committed to ${counts.committed} of ${established.length} Established peer${established.length === 1 ? "" : "s"}`, rest: null }
    case "no_local_route":
      return { tone: "warn", lead: "No local route on the speaker", rest: `The speaker holds no local route for this ${noun}, so it is exported to no peer. Reconciliation adds it again; check the repair errors if this stays.` }
    case "unsupported":
      return { tone: "muted", lead: "Not reported by this speaker", rest: "rustbgpd reports the export to each peer; GoBGP does not." }
    case "not_observed":
      return { tone: "muted", lead: "Not observed yet", rest: "The next reconciliation pass reads it." }
  }
}

/** What each peer is sent, from the last reconciliation pass. This never says what a router does. */
export function ExportEvidence({ evidence, now, kind = "blackhole", level }: {
  evidence: BlackholeExportEvidence
  now?: number
  kind?: "blackhole" | "flowspec"
  level?: "h2"
}) {
  const { formatTime } = useTimeFormat()
  const { historical, status, warning, peers, observed_at: at, not_established_peers: others } = evidence
  const noun = kind === "flowspec" ? "FlowSpec rule" : "blackhole"
  const isPast = historical || status === "error"
  const { tone, lead, rest } = answerOf(evidence, noun)

  return (
    <section aria-label="Export to peers" className="space-y-3">
      <Heading level={level} aside={at ? <time dateTime={at}>{formatTime(at, now)}</time> : null}>Export to peers</Heading>
      {/* A refresh can bring a failure while somebody reads something else. */}
      <div role="status"><Statement icon={<StatusIcon tone={tone} className="mt-0.5" />} lead={lead} rest={rest} /></div>
      {isPast && (warning || status === "no_local_route" || peers.length > 0) ? (
        <p className="text-pretty text-muted-foreground">
          {historical ? "At that read" : "At the last complete read"}{warning ? <>, no Established peer had this {noun} in its Adj-RIB-Out <span className="font-mono text-xs">({warning.reason})</span>.</> : status === "no_local_route" ? `, the speaker held no local route for this ${noun}.` : ":"}
        </p>
      ) : null}
      {peers.length > 0 ? (
        <ul className="divide-y">
          {peers.map((peer) => {
            const state = DISPOSITION[peer.disposition] ?? { label: peer.disposition, tone: "muted" }

            return (
              <li key={peer.peer_address} className="py-2 first:pt-0">
                <p className="flex flex-wrap items-center justify-between gap-x-4">
                  <span className="font-mono text-[13px] wrap-anywhere">{peer.peer_address}</span>
                  <span className="flex items-center gap-2"><StatusDot tone={isPast ? "muted" : state.tone} />{state.label}</span>
                </p>
                {peer.disposition !== "committed" && peer.disposition !== "not_established" && (peer.reason || peer.explain_code || peer.detail) ? (
                  <p className="text-muted-foreground wrap-anywhere">{peer.detail ? `${peer.detail} ` : ""}<span className="font-mono text-xs">{[peer.reason, peer.explain_code].filter(Boolean).join(" · ")}</span></p>
                ) : null}
              </li>
            )
          })}
        </ul>
      ) : null}
      {others === null
        ? (status === "observed" || status === "no_local_route" || historical ? <p className="text-pretty text-muted-foreground">Configured peers without a session were not observed.</p> : null)
        : others.length > 0 ? (
          <p className="text-pretty">
            <span className="text-muted-foreground">{historical ? "At that read, configured" : isPast ? "At the last complete read, configured" : "Configured"} without a session, so sent nothing: </span>
            {others.map(({ peer_address, state }, index) => <span key={peer_address}>{index > 0 ? ", " : ""}<span className="font-mono text-[13px]">{peer_address}</span> <span className="text-muted-foreground">({state ?? "session state not observed"})</span></span>)}
          </p>
        ) : null}
      {peers.length > 0 ? <p className="text-xs text-pretty text-muted-foreground">Committed means that the speaker put the route in the Adj-RIB-Out of that peer, which can be a route reflector. BGP has no receipt, so what a router does is not known here.</p> : null}
    </section>
  )
}
