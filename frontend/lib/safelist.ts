import { liveMitigationStatus, type Mitigation, type SafelistEntry } from "./api"
import { containsNetwork, overlap, parseNetwork, widthOf, withoutMapping, type Network } from "./destination"

// What the entries of the safelist do, as src/api/handlers/safelist.rs decides it.

export interface Protection {
  /** `part`: only some addresses of the network that was asked for are protected. */
  kind: "all" | "part" | "none"
  /** The entries that do it. For all of it, the ones around it. */
  entries: SafelistEntry[]
  /** No entry has all of it alone, but all of them together do. */
  isTogether: boolean
}

/** Whether networks inside of another one leave no address of it out. */
function fill(outer: Network, inner: Network[]): boolean {
  const width = widthOf(outer)
  const startOf = ({ bits, length }: Network) => bits << BigInt(width - length)
  const endOf = ({ bits, length }: Network) => (bits + BigInt(1)) << BigInt(width - length)
  let next = startOf(outer)

  for (const network of inner.toSorted((a, b) => (startOf(a) < startOf(b) ? -1 : 1))) {
    if (startOf(network) > next) return false

    if (endOf(network) > next) next = endOf(network)
  }

  return next >= endOf(outer)
}

/** Which entries protect an address or a network. An entry that this page can't read is left out. */
export function protectionOf(entries: SafelistEntry[], asked: Network): Protection {
  const network = withoutMapping(asked)
  const related = entries.flatMap((entry) => {
    const own = parseNetwork(entry.prefix)

    return own && overlap(own, network) ? [{ entry, own, isAround: containsNetwork(own, network) }] : []
  })
  const around = related.filter(({ isAround }) => isAround)
  const found = around.length > 0 ? around : related
  const isTogether = around.length === 0 && fill(network, related.map(({ own }) => own))

  return { kind: around.length > 0 || isTogether ? "all" : related.length > 0 ? "part" : "none", entries: found.map(({ entry }) => entry), isTogether }
}

export interface Effects {
  /** The controller withdraws them as soon as the entry is saved. */
  ended: Mitigation[]
  /** Rules for one address and rules without a destination stay until they end. */
  staying: Mitigation[]
  /** Rules of other locations, which another controller has. */
  elsewhere: Mitigation[]
}

/** What a new entry does to the rules that are live now. */
export function effectsOf(network: Network, rules: Mitigation[], pop: string, now: number): Effects {
  const effects: Effects = { ended: [], staying: [], elsewhere: [] }

  for (const rule of rules) {
    if (!liveMitigationStatus(rule.status) || rule.withdrawal_pending || Date.parse(rule.expires_at) <= now) continue
    const isSourceOnly = rule.victim_ip === "any"
    const target = parseNetwork(isSourceOnly ? rule.src_prefix ?? "" : rule.dst_prefix || rule.victim_ip)

    // A rule without a destination can match every address of its family.
    if (!target || (isSourceOnly ? target.ipv6 !== network.ipv6 : !overlap(target, network))) continue

    if (rule.pop !== pop) effects.elsewhere.push(rule)
    else if (!isSourceOnly && (rule.action_type === "blackhole" || target.length < widthOf(target))) effects.ended.push(rule)
    else effects.staying.push(rule)
  }

  return effects
}
