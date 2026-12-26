import { Heading } from "@/components/dashboard/details"
import { StatusDot } from "@/components/dashboard/rule-parts"
import { useMitigation } from "@/hooks/use-api"
import type { Mitigation, UpstreamLine, UpstreamState } from "@/lib/api"
import { matchWords, type RuleRow, type Tone } from "@/lib/rule-row"

// What prefixd knows about the route to transit providers (ADR 029). It ends at the own edge
// router: no word and no color here says that a provider drops anything.

const WORDS: Record<UpstreamState, { tone: Tone; label: string; short: string }> = {
  unknown: { tone: "muted", label: "Unknown", short: "unknown" },
  waiting_for_session: { tone: "warn", label: "Waiting for session", short: "waiting" },
  sent_to_edge_router: { tone: "ok", label: "Sent to edge router", short: "sent" },
  not_selected: { tone: "muted", label: "Not selected", short: "not selected" },
}

/** What needs a look first. */
const WORST: UpstreamState[] = ["unknown", "waiting_for_session", "sent_to_edge_router"]

function Line({ line, isLive }: { line: UpstreamLine; isLive: boolean }) {
  const { tone, label } = WORDS[line.selected ? line.state ?? "unknown" : "not_selected"]

  const reason = line.warning ?? (isLive && !line.selected ? "The attack can still fill this link." : null)

  return (
    <li className="flex gap-2.5 py-1.5">
      <StatusDot tone={isLive ? tone : "muted"} className="mt-1.5" />
      <div className="min-w-0 text-pretty wrap-anywhere">
        <p><span className="font-mono text-[0.8125rem] font-medium">{line.name}</span>{isLive && (line.state || !line.selected) ? <span className={line.selected ? undefined : "text-muted-foreground"}>{" "}{label}</span> : null}</p>
        {reason ? <p className="text-muted-foreground">{reason}</p> : null}
      </div>
    </li>
  )
}

/** One line for each provider, with the reason from the controller. */
export function ProviderStatus({ row, level }: { row: RuleRow; level?: "h2" }) {
  const { mitigation, state } = row
  const lines = mitigation.upstreams ?? []

  if (lines.length === 0) return null
  const isLive = state.group !== "ended" && state.group !== "withdrawing"

  return (
    <section aria-label="Transit providers">
      <Heading level={level} aside={state.id === "stale" ? "From an earlier read" : null}>Transit providers</Heading>
      <ul className="-mt-1">{lines.map((line) => <Line key={line.name} line={line} isLive={isLive} />)}</ul>
      <p className="mt-1.5 text-xs text-pretty text-muted-foreground">
        {isLive
          ? "This address is offline for its users too. Less traffic in your detector does not prove that the attack has ended."
          : "prefixd confirms a withdrawal only at its own speaker. An edge router or a provider can still have the route, so test the address itself."}
      </p>
    </section>
  )
}

/**
 * The same in a few words, for a row of a list. The list has only the names (ADR 029), so a live
 * row reads its own record.
 * ponytail: one request for each live row, which `blackhole.max_active_per_pop` limits (10 by
 * default); a state in the list API when that is too many.
 */
function ProviderWords({ mitigation, isLive }: { mitigation: Mitigation; isLive: boolean }) {
  const { data, error, isOld } = useMitigation(isLive ? mitigation.mitigation_id : null)
  const chosen = ((isLive ? data : undefined) ?? mitigation).upstreams?.filter(({ selected }) => selected) ?? []
  const name = chosen.length === 1 ? chosen[0].name : `${chosen.length} providers`

  if (!isLive || (!data && !error)) return <>{name}</>
  const states = chosen.map(({ state }) => (isOld || error ? "unknown" : state ?? "unknown"))
  const worst = WORST.find((state) => states.includes(state)) ?? "unknown"
  const { label, short, tone } = WORDS[worst]
  const count = states.filter((state) => state === worst).length

  return (
    <span title={`${chosen.map((line) => line.name).join(", ")}. ${label}. Drop not confirmed.`}>
      {name}: <span className={tone === "warn" ? "font-medium text-warning" : undefined}>{count < chosen.length ? `${count} ` : ""}{short}</span>
    </span>
  )
}

/** What a rule matches, or where a blackhole was sent. */
export const Match = ({ row: { mitigation, state } }: { row: RuleRow }) => (mitigation.upstreams
  ? <ProviderWords mitigation={mitigation} isLive={state.group !== "ended" && state.group !== "withdrawing"} />
  : matchWords(mitigation))
