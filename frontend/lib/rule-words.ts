import type { Mitigation } from "./api"
import { formatBps } from "./format"

type RuleMatch = Pick<
  Mitigation,
  | "action_type" | "rate_bps" | "dscp" | "protocol" | "dst_ports" | "src_ports"
  | "dst_prefix" | "src_prefix" | "fragment" | "packet_length" | "tcp_flags" | "vpn_scope"
>

const PROTOCOLS = new Map([[1, "ICMP"], [6, "TCP"], [17, "UDP"], [47, "GRE"], [50, "ESP"], [58, "ICMPv6"]])

function protocolName(protocol: number): string {
  return PROTOCOLS.get(protocol) ?? `IP protocol ${protocol}`
}

function portWords(name: string, side: "" | "source ", ports: number[]): string {
  if (ports.length > 3) return `${name} ${side ? "from" : "on"} ${ports.length} ${side}ports`

  return `${name} ${side}port${ports.length === 1 ? "" : "s"} ${ports.join(", ")}`
}

/** What the rule applies to: destination ports, else source ports, else the whole protocol. */
function trafficWords(rule: RuleMatch): string {
  const name = rule.protocol === null ? "traffic" : protocolName(rule.protocol)

  if (rule.dst_ports.length > 0) return portWords(rule.protocol === null ? "traffic to" : name, "", rule.dst_ports)

  if (rule.src_ports?.length) return portWords(rule.protocol === null ? "traffic from" : name, "source ", rule.src_ports)

  // The first fragment and whole packets are not in this match.
  if (rule.fragment === "non_first") return rule.protocol === null ? "non-first fragments" : `non-first ${name} fragments`

  // "All" is wrong beside a source or a VPN, and only TCP and UDP have ports to leave out.
  if (rule.src_prefix || rule.vpn_scope) return name

  return rule.protocol === null || rule.protocol === 6 || rule.protocol === 17 ? `all ${name}` : name
}

/** The source and the VPN. The destination is the row's own address, unless the rule has none. */
function placeWords(rule: RuleMatch): string {
  const from = rule.src_prefix ? ` from ${rule.src_prefix}` : ""
  const to = rule.dst_prefix ? "" : " to any destination"

  return `${from}${to}${rule.vpn_scope ? ` in VPN ${rule.vpn_scope.name}` : ""}`
}

/** A match the sentence does not say. The rule page lists every one. */
function hasMoreConditions(rule: RuleMatch): boolean {
  const flags = rule.tcp_flags

  return Boolean(
    rule.packet_length
    || flags?.set?.length || flags?.not_set?.length
    || (rule.dst_ports.length > 0 && rule.src_ports?.length)
    || (rule.fragment && (rule.dst_ports.length > 0 || rule.src_ports?.length)),
  )
}

/**
 * One rule as an instruction, e.g. "Limit UDP port 53 to 50 Mbps". "Drop all
 * traffic" is a FlowSpec rule; "Drop everything" is a blackhole.
 */
export function ruleWords(rule: RuleMatch): string {
  if (rule.action_type === "blackhole") return "Drop everything"
  const traffic = `${trafficWords(rule)}${placeWords(rule)}`
  const more = hasMoreConditions(rule) ? ", more conditions" : ""

  switch (rule.action_type) {
    case "police":
      return `Limit ${traffic}${rule.rate_bps === null ? ", rate not reported" : ` to ${formatBps(rule.rate_bps)}`}${more}`
    case "mark":
      return `Mark ${traffic}${rule.dscp == null ? ", DSCP not reported" : ` as DSCP ${rule.dscp}`}${more}`
    case "discard":
      return `Drop ${traffic}${more}`
  }
}

/** "4 seconds", "1 minute", "3 hours". Counts down to whole units and never below zero. */
export function durationWords(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000))

  const [count, unit] = seconds < 60
    ? [seconds, "second"]
    : seconds < 3600
      ? [Math.floor(seconds / 60), "minute"]
      : seconds < 86_400
        ? [Math.floor(seconds / 3600), "hour"]
        : [Math.floor(seconds / 86_400), "day"]

  return `${count} ${unit}${count === 1 ? "" : "s"}`
}

/**
 * Time left in a row: `m:ss` below 5 minutes, minutes below 90, then hours. At
 * zero it says only that the time is up; whether the rule is gone is stored state.
 */
export function timeLeftWords(expiresAt: string, now: number): string {
  const seconds = (Date.parse(expiresAt) - now) / 1000

  if (!Number.isFinite(seconds)) return "Unknown"

  if (seconds <= 0) return "Time is up"

  if (seconds < 300) return `${Math.floor(seconds / 60)}:${String(Math.floor(seconds % 60)).padStart(2, "0")}`

  return seconds < 5400 ? `${Math.floor(seconds / 60)}\u00a0min` : `${Math.floor(seconds / 3600)}\u00a0h`
}
