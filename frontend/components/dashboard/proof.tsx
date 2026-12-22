import type { ReactNode } from "react"
import { buildEvidenceLadder } from "@/components/dashboard/evidence-ladder"
import { useTimeFormat } from "@/components/time-zone-provider"
import { liveMitigationStatus, type Mitigation } from "@/lib/api"
import { evidenceReadAt, notChecked, rowsAreStale, type RuleStateContext } from "@/lib/rule-state"
import { cn } from "@/lib/utils"

interface ProofLine {
  label: string
  value: ReactNode
  /** `known` is evidence, `bad` a failure that needs a person, `unknown` everything else. */
  tone: "known" | "bad" | "unknown"
  /** Controller time of the evidence. */
  at?: string | null
}

const NOTHING_SENT = "Nothing was sent; this is a dry run"

function heldLine(mitigation: Mitigation, context: RuleStateContext): ProofLine {
  const label = "Held by the speaker"
  const { speaker, controllerPop } = context.speakerEvidence

  if (mitigation.origin_mode === "dry-run") return { label, value: NOTHING_SENT, tone: "unknown" }

  if (!liveMitigationStatus(mitigation.status)) return { label, value: "Not checked. This rule is not active.", tone: "unknown" }

  if (mitigation.origin_mode !== "enforced") return { label, value: "Not checked. The origin of this rule is unknown.", tone: "unknown" }

  const rungs = buildEvidenceLadder(mitigation, { speaker, controllerPop, refreshFailed: rowsAreStale(context.freshness) })
  const at = evidenceReadAt(mitigation, context)

  switch (rungs.find((rung) => rung.id === "observed")!.state) {
    case "confirmed":
      return { label, value: "Yes, a matching rule", tone: "known", at }
    case "failed":
      return { label, value: "No", tone: "bad", at }
    case "not_yet":
      return { label, value: "Checking", tone: "unknown" }
    case "unknown":
      return { label, value: "Could not be read", tone: "unknown", at }
    case "not_reported":
      return { label, value: `Not checked. ${notChecked(mitigation, context).why}`, tone: "unknown" }
  }
}

function exportedLine(mitigation: Mitigation, context: RuleStateContext, peerName: (address: string) => string): ProofLine {
  const label = "Exported to peers"
  const evidence = mitigation.export_evidence

  if (mitigation.origin_mode === "dry-run") return { label, value: NOTHING_SENT, tone: "unknown" }

  if (!liveMitigationStatus(mitigation.status)) return { label, value: "Not checked. This rule is not active.", tone: "unknown" }

  if (!evidence) return { label, value: "Not known", tone: "unknown" }
  const at = evidence.observed_at

  // Retained from before this controller last lost ownership, or from a page that no longer refreshes.
  if (evidence.historical || rowsAreStale(context.freshness)) return { label, value: "Seen earlier; unknown now", tone: "unknown", at }

  switch (evidence.status) {
    case "error":
      return { label, value: "Could not be read", tone: "unknown", at }
    case "unsupported":
      return { label, value: "Not reported by this speaker", tone: "unknown" }
    case "not_observed":
      return { label, value: "Not read yet", tone: "unknown" }
    case "no_local_route":
      return { label, value: "None. The speaker does not hold the rule.", tone: "bad", at }
    case "observed": {
      const committed = evidence.peers.flatMap((peer) => (peer.disposition === "committed" ? [peerName(peer.peer_address)] : []))

      if (committed.length === 0) return { label, value: "None", tone: "bad", at }

      return { label, value: `${committed.length} of ${evidence.peers.length}, ${new Intl.ListFormat("en-US").format(committed)}`, tone: "known", at }
    }
  }
}

export function proofLines(mitigation: Mitigation, context: RuleStateContext, peerName: (address: string) => string): ProofLine[] {
  return [
    { label: "Saved by prefixd", value: "Yes", tone: "known", at: mitigation.created_at },
    {
      label: "Accepted by the speaker",
      value: mitigation.origin_mode === "dry-run"
        ? NOTHING_SENT
        : mitigation.announcement_outcome === "unconfirmed" ? "Unknown, the answer was lost" : "Not recorded",
      tone: "unknown",
    },
    heldLine(mitigation, context),
    exportedLine(mitigation, context, peerName),
    { label: "Applied by routers", value: "Unknown. Routers do not report it.", tone: "unknown" },
  ]
}

/** What is known about one rule, always all five lines. None of them follows from another. */
export function Proof({ mitigation, context, peerName = (address) => address }: {
  mitigation: Mitigation
  context: RuleStateContext
  /** The configured name of a peer; the evidence has only its address. */
  peerName?: (address: string) => string
}) {
  const { formatMoment, formatTime } = useTimeFormat()

  return (
    <table aria-label="What is proven" className="w-full border-collapse text-left [&_:is(th,td)]:pb-2 [&_:is(th,td)]:align-top [&_:is(th,td)]:font-normal [&_:is(th,td):not(:last-child)]:pr-4">
      <tbody>
        {proofLines(mitigation, context, peerName).map(({ label, value, tone, at }) => (
          <tr key={label}>
            <th scope="row" className="whitespace-nowrap text-muted-foreground phone:whitespace-normal">{label}</th>
            <td className={cn("wrap-anywhere", tone === "unknown" && "text-muted-foreground")}>
              {tone === "bad" ? <strong className="font-semibold text-act">{value}</strong> : value}
            </td>
            <td className="whitespace-nowrap text-right text-muted-foreground">
              {at ? <time dateTime={at} title={formatTime(at, context.now)}>{formatMoment(at, context.now)}</time> : null}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
