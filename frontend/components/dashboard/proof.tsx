import type { ReactNode } from "react"
import { useTimeFormat } from "@/components/time-zone-provider"
import { liveMitigationStatus, type Mitigation, type RouterEvidence } from "@/lib/api"
import { OBSERVATION_SCOPE_LABEL } from "@/hooks/use-speaker-evidence"
import { evidenceReadAt, exportIsEarlier, notChecked, rowsAreStale, seenInSpeaker, type RuleStateContext } from "@/lib/rule-state"
import { routerReason } from "@/lib/router-words"
import { formatBps } from "@/lib/format"
import { cn } from "@/lib/utils"

interface ProofLine {
  label: string
  value: ReactNode
  /** What the value does not prove. */
  note?: string
  /** `known` is evidence, `bad` a failure that needs a person, `unknown` everything else. */
  tone: "known" | "bad" | "unknown"
  /** Controller time of the evidence. */
  at?: string | null
}

const NOTHING_SENT = "Nothing was sent; this is a dry run"

function heldLine(mitigation: Mitigation, context: RuleStateContext): ProofLine {
  const label = "Held by the speaker"

  if (mitigation.origin_mode === "dry-run") return { label, value: NOTHING_SENT, tone: "unknown" }

  if (!liveMitigationStatus(mitigation.status)) return { label, value: "Not checked. This rule is not active.", tone: "unknown" }

  if (mitigation.origin_mode !== "enforced") return { label, value: "Not checked. The origin of this rule is unknown.", tone: "unknown" }

  const at = evidenceReadAt(mitigation, context)

  // Read before the page stopped refreshing.
  if (rowsAreStale(context.freshness)) return { label, value: "Read earlier; unknown now", tone: "unknown", at }

  switch (seenInSpeaker(mitigation, context)) {
    case "confirmed": {
      const { speaker } = context.speakerEvidence
      // A blackhole is in no list of the speaker. It is looked up by its address, also without the owner.
      const list = mitigation.action_type !== "blackhole" && speaker.state === "ready" ? ` Seen in: ${OBSERVATION_SCOPE_LABEL[speaker.observation_scope]}.` : ""
      const note = `Who added it is not checked, so the same rule from another program counts too.${list}`

      return { label, value: "Yes, a matching rule", note, tone: "known", at }
    }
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

/** Whether the list of exports is from now. The lines of the routers rest on it too. `earlier`: from before this controller last lost ownership, a peer session changed or the speaker stopped answering, or from a page that no longer refreshes. */
function exportRead(mitigation: Mitigation, context: RuleStateContext): "now" | "earlier" | "failed" {
  const evidence = mitigation.export_evidence

  if (evidence?.historical || rowsAreStale(context.freshness)) return "earlier"

  if (evidence?.status === "error") return "failed"

  return exportIsEarlier(mitigation, context) ? "earlier" : "now"
}

function exportedLine(mitigation: Mitigation, context: RuleStateContext, peerName: (address: string) => string): ProofLine {
  const label = "Exported to peers"
  const evidence = mitigation.export_evidence

  if (mitigation.origin_mode === "dry-run") return { label, value: NOTHING_SENT, tone: "unknown" }

  if (!liveMitigationStatus(mitigation.status)) return { label, value: "Not checked. This rule is not active.", tone: "unknown" }

  if (!evidence) return { label, value: "Not known", tone: "unknown" }
  const at = evidence.observed_at

  if (at && exportRead(mitigation, context) === "earlier") return { label, value: "Read earlier; unknown now", tone: "unknown", at }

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

function routerLine(mitigation: Mitigation, evidence: RouterEvidence, peerName: (address: string) => string): Omit<ProofLine, "label"> {
  const router = evidence.router ?? peerName(evidence.peer_address)
  const at = evidence.read_at
  const untested = evidence.version_tested === false ? `Junos ${evidence.version} was not tested with prefixd.` : ""
  const limit = mitigation.action_type === "police" && mitigation.rate_bps !== null ? formatBps(mitigation.rate_bps) : null

  switch (evidence.state) {
    case "matching":
      return {
        value: limit ? `${router} reports a matching limit of ${limit}` : `${router} reports a matching rule`,
        note: `${limit ? "More can pass in total." : "Does not prove that traffic is dropped."} ${untested}`.trim(),
        tone: "known", at,
      }
    case "adding":
      return { value: `${router} is still adding it`, note: untested, tone: "unknown", at }
    case "refused":
      return { value: `${router} refused it: import policy`, note: untested, tone: "bad", at }
    case "not_seen":
      return { value: `Not seen in the latest read of ${router}`, note: untested, tone: "unknown", at }
    case "not_checked":
      return { value: `Not checked on ${router}. ${evidence.reason === "no_report" ? "It has no report." : routerReason(evidence.reason)}`, tone: "unknown" }
    case "unknown":
      return { value: `Unknown for ${router}. ${routerReason(evidence.reason)}`, tone: "unknown", at }
  }
}

/** One line per router with an export, or one line that says why there is none. */
function routerLines(mitigation: Mitigation, context: RuleStateContext, peerName: (address: string) => string): ProofLine[] {
  const label = "Reported by routers"
  const evidence = mitigation.router_evidence
  const nothing = (value: string): ProofLine[] => [{ label, value, tone: "unknown" }]

  if (mitigation.origin_mode === "dry-run") return nothing(NOTHING_SENT)

  if (!liveMitigationStatus(mitigation.status)) return nothing("Not checked. This rule is not active.")

  if (!evidence) return nothing("Not known")

  if (evidence.length > 0 ? exportRead(mitigation, context) !== "now" : rowsAreStale(context.freshness)) return nothing("Read earlier; unknown now")

  if (mitigation.withdrawal_pending) return nothing("Not checked. This rule is being removed.")

  if (evidence.length === 0) return nothing("Not checked. No current export to a router is known.")

  if (evidence.every(({ reason }) => reason === "no_report")) return nothing("Not checked. There is no router report for this rule.")

  return evidence.map((one) => ({ label, ...routerLine(mitigation, one, peerName) }))
}

export function proofLines(mitigation: Mitigation, context: RuleStateContext, peerName: (address: string) => string): ProofLine[] {
  return [
    { label: "Saved by prefixd", value: "Yes", tone: "known", at: mitigation.created_at },
    {
      label: "Accepted by the speaker",
      value: mitigation.origin_mode === "dry-run"
        ? NOTHING_SENT
        : mitigation.announcement_outcome === "unconfirmed" ? "Not confirmed" : "Not recorded",
      tone: "unknown",
    },
    heldLine(mitigation, context),
    exportedLine(mitigation, context, peerName),
    ...routerLines(mitigation, context, peerName),
  ]
}

/** On a phone and in the side panel the time is below the value; with large text all three parts are below each other. */
const STACKED = "@min-3xs:@max-md:[&_tr]:grid @min-3xs:@max-md:[&_tr]:grid-cols-[2fr_3fr] @min-3xs:@max-md:[&_td:last-child]:col-start-2 @min-3xs:@max-md:[&_td:last-child]:pt-0 @min-3xs:@max-md:[&_td:last-child]:text-left @min-3xs:@max-md:[&_td:last-child:empty]:hidden @min-3xs:@max-md:[&_th]:row-span-2 @min-3xs:@max-md:[&_th]:w-auto @max-3xs:block @max-3xs:[&_:is(tbody,tr,th,td)]:block @max-3xs:[&_:is(th,td)]:py-0 @max-3xs:[&_tr]:py-1"

/** What is known about one rule, always all five labels. None of them follows from another. */
export function Proof({ mitigation, context, peerName = (address) => address }: {
  mitigation: Mitigation
  context: RuleStateContext
  /** The configured name of a peer; the evidence has only its address. */
  peerName?: (address: string) => string
}) {
  const { formatMoment, formatTime } = useTimeFormat()

  return (
    <div className="@container">
      <table aria-label="What is proven" className={cn("w-full border-collapse text-left [&_:is(th,td)]:py-1 [&_:is(th,td)]:align-top [&_:is(th,td)]:font-normal [&_:is(th,td):not(:last-child)]:pr-4", STACKED)}>
        <tbody>
          {proofLines(mitigation, context, peerName).map(({ label, value, note, tone, at }, index) => (
            <tr key={index}>
              <th scope="row" className="w-2/5 text-muted-foreground @max-3xs:w-auto">{label}</th>
              <td className={cn("wrap-anywhere", tone === "unknown" && "text-muted-foreground")}>
                {tone === "bad" ? <strong className="font-medium text-destructive">{value}</strong> : value}
                {note ? <span className="block text-pretty text-muted-foreground">{note}</span> : null}
              </td>
              <td className="whitespace-nowrap text-right text-muted-foreground @max-3xs:text-left">
                {at ? <time dateTime={at} title={formatTime(at, context.now)}>{formatMoment(at, context.now)}</time> : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
