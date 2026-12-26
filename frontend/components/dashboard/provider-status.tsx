import { Heading } from "@/components/dashboard/details"
import { StatusDot } from "@/components/dashboard/rule-parts"
import { useMitigation } from "@/hooks/use-api"
import type { UpstreamLine, UpstreamState } from "@/lib/api"
import { isNewer, matchWords, type RuleRow, type Tone } from "@/lib/rule-row"

// What prefixd knows about the route to transit providers (ADR 029). It ends at the own edge
// router: no word and no color here claims a drop at a provider.

type LineState = UpstreamState | "checking" | "not_sent"

const WORDS: Record<LineState, { tone: Tone; label: string; short: string }> = {
  unknown: { tone: "muted", label: "Unknown", short: "unknown" },
  waiting_for_session: { tone: "warn", label: "Waiting for session", short: "waiting" },
  checking: { tone: "busy", label: "Checking", short: "checking" },
  sent_to_edge_router: { tone: "ok", label: "Sent to edge router", short: "sent" },
  not_selected: { tone: "muted", label: "Not selected", short: "not selected" },
  not_sent: { tone: "muted", label: "Not sent", short: "not sent" },
}

/** What needs a look first. */
const WORST: LineState[] = ["unknown", "waiting_for_session", "checking", "sent_to_edge_router", "not_sent"]

/**
 * The providers of a rule, with their states from its own record: a list has only the names
 * (ADR 029). A record from before the row does not know which providers were added since, and what
 * an old or failed read says is not about now. In dry run nothing is sent.
 */
function useProviders({ mitigation, state: { group } }: RuleRow) {
  const isLive = group !== "ended" && group !== "withdrawing"
  const isDryRun = mitigation.origin_mode === "dry-run"
  const { data, isOld } = useMitigation(isLive && !isDryRun ? mitigation.mitigation_id : null)
  const record = isLive && data && !isNewer(mitigation, data) ? data : null
  const lines = (record ?? mitigation).upstreams ?? []

  const stateOf = ({ selected, state }: UpstreamLine): LineState => {
    if (!selected) return "not_selected"

    if (isDryRun) return "not_sent"

    if (isOld) return "unknown"

    return record ? state ?? "unknown" : "checking"
  }

  return { lines, stateOf, isLive, isDryRun, isOld }
}

function Lines({ row, level }: { row: RuleRow; level?: "h2" }) {
  const { lines, stateOf, isLive, isDryRun, isOld } = useProviders(row)
  const hasState = isLive || isDryRun

  return (
    <section aria-label="Transit providers">
      <Heading level={level} aside={isOld ? "Could not be read now" : null}>Transit providers</Heading>
      <ul className="-mt-1">
        {lines.map((line) => {
          const { tone, label } = WORDS[stateOf(line)]
          const reason = isOld && line.selected ? null : line.warning ?? (isLive && !isDryRun && !line.selected ? "The attack can still fill this link." : null)

          return (
            <li key={line.name} className="flex gap-2.5 py-1.5">
              <StatusDot tone={hasState ? tone : "muted"} className="mt-1.5" />
              <div className="min-w-0 text-pretty wrap-anywhere">
                <p><span className="font-mono text-[0.8125rem] font-medium">{line.name}</span>{hasState ? <span className={line.selected ? undefined : "text-muted-foreground"}>{" "}{label}</span> : null}</p>
                {reason ? <p className="text-muted-foreground">{reason}</p> : null}
              </div>
            </li>
          )
        })}
      </ul>
      <p className="mt-1.5 text-xs text-pretty text-muted-foreground">
        {isDryRun ? "Added in dry run: nothing was sent to a provider, and this takes no address offline."
          : isLive ? "This address can be offline for its users too. Less traffic in your detector does not prove that the attack has ended."
          : "prefixd confirms a withdrawal only at its own speaker. An edge router or a provider can still have the route, so test the address itself."}
      </p>
    </section>
  )
}

/** One line for each provider, with the reason from the controller. */
export const ProviderStatus = ({ row, level }: { row: RuleRow; level?: "h2" }) => (row.mitigation.upstreams?.length ? <Lines row={row} level={level} /> : null)

/**
 * The same in a few words, for a row of a list.
 * ponytail: one request for each live row, which `blackhole.max_active_per_pop` limits (10 by
 * default); a state in the list API when that is too many.
 */
function ProviderWords({ row }: { row: RuleRow }) {
  const { lines, stateOf, isLive, isDryRun } = useProviders(row)
  const chosen = lines.filter(({ selected }) => selected)
  const name = chosen.length === 1 ? chosen[0].name : `${chosen.length} providers`

  if (!isLive) return <>{name}</>
  const states = chosen.map(stateOf)
  const worst = WORST.find((state) => states.includes(state)) ?? "unknown"
  const { label, short, tone } = WORDS[worst]
  const count = states.filter((state) => state === worst).length

  return (
    <span title={`${chosen.map((line) => line.name).join(", ")}. ${label}.${isDryRun ? "" : " Drop not confirmed."}`}>
      {name}: <span className={tone === "warn" ? "font-medium text-warning" : undefined}>{count < chosen.length ? `${count} ` : ""}{short}</span>
    </span>
  )
}

/** What a rule matches, or where a blackhole was sent. */
export const Match = ({ row }: { row: RuleRow }) => (row.mitigation.upstreams ? <ProviderWords row={row} /> : matchWords(row.mitigation))
