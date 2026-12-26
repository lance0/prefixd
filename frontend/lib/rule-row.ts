import { withdrawalState, type Mitigation } from "./api"
import type { Attack } from "./attack-rates"
import { formatBps } from "./format"
import type { RuleState, RuleStateId } from "./rule-state"

/** How loud a state is on screen. `bad` needs a person. */
export type Tone = "ok" | "busy" | "warn" | "bad" | "muted"

const LABELS: Record<RuleStateId, string> = {
  stale: "Out of date", still_in_speaker: "Not removed", removal_overdue: "Not removed", withdrawing: "Removing",
  ended: "Ended", not_active: "Not active", not_acknowledged: "Not confirmed", withdrawal_unknown: "Not confirmed",
  simulated: "Dry run", origin_unknown: "Not confirmed", end_unreadable: "No end time", time_up: "Time is up",
  not_removed: "Not removed", missing: "Missing", not_exported: "Not exported", checking: "Checking",
  speaker_unreadable: "Not confirmed", unsupported: "Not checked", other_location: "Not checked",
  blackhole: "Not checked", held: "Active",
}

const NOT_CHECKED: ReadonlySet<RuleStateId> = new Set(["unsupported", "other_location", "blackhole"])

function toneOf({ id, group }: RuleState): Tone {
  switch (group) {
    case "held":
      return "ok"
    case "needs_you":
      return "bad"
    case "withdrawing":
      return "busy"
    case "simulated":
    case "ended":
      return "muted"
    case "stale":
      return "warn"
    case "not_confirmed":
      return id === "checking" ? "busy" : NOT_CHECKED.has(id) ? "muted" : "warn"
  }
}

export interface Names {
  /** The service that the inventory gives an address. */
  byAddress: Map<string, { customer: string; service: string }>
  /** By customer ID, or by customer and service ID with a space between them. */
  byId: Map<string, string>
}

/** One rule as the lists, the timeline and the panel show it. */
export interface RuleRow {
  id: string
  /** What the rule is for, to show. A rule that matches only a source has no destination address. */
  address: string
  /** Its kind of attack, or "Added by hand" for a rule a person added. */
  attack: string
  mitigation: Mitigation
  state: RuleState
  tone: Tone
  /** The state in one or two words. */
  label: string
  customer: string | null
  service: string | null
  /** Epoch milliseconds. A withdrawn rule ends when it was withdrawn. */
  start: number
  end: number
}

/** The controller counts in microseconds, and a date only in milliseconds. */
const micros = (time: string) => Date.parse(time) * 1000 + Number((/\.\d{3}(\d{1,3})/.exec(time)?.[1] ?? "").padEnd(3, "0"))

/** A list and the record of a rule are read at different times, so either can be the older one. */
export const isNewer = (one: Pick<Mitigation, "updated_at">, other: Pick<Mitigation, "updated_at">) => micros(one.updated_at) > micros(other.updated_at)

export const ENDED: RuleState = { id: "ended", group: "ended", line: "none", problem: null, detail: null }

const built = new WeakMap<Mitigation, { state: RuleState; names: Names; row: RuleRow }>()

export function ruleAddress({ victim_ip, src_prefix }: Pick<Mitigation, "victim_ip" | "src_prefix">): string {
  return victim_ip === "any" ? `${src_prefix} → any` : victim_ip
}

/** The same object as long as nothing about the rule changed, so that its row is not drawn again. */
export function ruleRow(mitigation: Mitigation, state: RuleState, names: Names): RuleRow {
  const last = built.get(mitigation)

  if (last && last.state === state && last.names === names) return last.row
  const own = names.byAddress.get(mitigation.victim_ip)

  const row: RuleRow = {
    id: mitigation.mitigation_id, address: ruleAddress(mitigation), attack: ruleAttackWords(mitigation), mitigation, state, tone: toneOf(state), label: LABELS[state.id],
    customer: names.byId.get(mitigation.customer_id ?? "") ?? own?.customer ?? null,
    service: names.byId.get(`${mitigation.customer_id} ${mitigation.service_id}`) ?? own?.service ?? null,
    start: Date.parse(mitigation.created_at),
    end: Date.parse(mitigation.withdrawn_at ?? mitigation.expires_at),
  }

  built.set(mitigation, { state, names, row })

  return row
}

const LOUDEST_FIRST: Tone[] = ["bad", "warn", "busy", "ok", "muted"]

/** What needs a person first, then the oldest. A rule keeps its place while it is extended. */
export function byUrgency(a: RuleRow, b: RuleRow): number {
  return LOUDEST_FIRST.indexOf(a.tone) - LOUDEST_FIRST.indexOf(b.tone) || a.start - b.start || a.id.localeCompare(b.id)
}

/** Not while a withdrawal is on its way, or when it is not known whether one is. */
export function canEnd({ mitigation, state }: Pick<RuleRow, "mitigation" | "state">): boolean {
  return state.group !== "ended" && state.group !== "withdrawing" && withdrawalState(mitigation) === "none" && (mitigation.status === "active" || mitigation.status === "escalated")
}

const VECTORS = new Map([
  ["udp_flood", "UDP flood"], ["udp_amplification", "UDP amplification"], ["syn_flood", "SYN flood"],
  ["ack_flood", "ACK flood"], ["icmp_flood", "ICMP flood"], ["unknown", "Unknown attack"],
])

/** The kinds of attack that a list can be filtered by. */
export const VECTOR_OPTIONS = [{ value: "", label: "All attacks" }, ...Array.from(VECTORS, ([value, label]) => ({ value, label }))]

export const vectorName = (vector: string) => VECTORS.get(vector) ?? vector.replaceAll("_", " ")

type AddedBy = Pick<Mitigation, "vector" | "policy_decision" | "correlation" | "reason">

/**
 * A rule a person added by hand. Without a detector decision, a rule has no
 * vector and every detector rule since the first release names its playbook in
 * the reason; a detector rule without a decision keeps today's text. As
 * `manual` in src/api/handlers/observe.rs. A withdrawal replaces the reason, so
 * a detector rule is then known by its group of reports.
 * ponytail: a withdrawn detector rule from before 0.31 with no named attack and
 * no group looks the same as one added by hand. Telling them apart needs a
 * stored creator.
 */
export const addedByHand = ({ vector, policy_decision, correlation, reason }: AddedBy) =>
  vector === "unknown" && !policy_decision && !correlation && !reason.includes("(playbook: ")

/** What a rule is for: its kind of attack, or that a person added it. */
export const ruleAttackWords = (rule: AddedBy) => addedByHand(rule) ? "Added by hand" : vectorName(rule.vector)

const PROTOCOLS = new Map([[1, "ICMP"], [6, "TCP"], [17, "UDP"], [47, "GRE"], [50, "ESP"], [58, "ICMPv6"]])

export const protocolName = (protocol: number) => PROTOCOLS.get(protocol) ?? `Protocol ${protocol}`

/** What the rule matches, in as few words as a table cell has room for. `ruleWords` is the whole sentence. */
export function matchWords(rule: Mitigation): string {
  if (rule.action_type === "blackhole") return "All traffic"
  const name = rule.protocol === null ? "Any protocol" : protocolName(rule.protocol)
  const ports = rule.dst_ports.length > 3 ? `${rule.dst_ports.length} ports` : rule.dst_ports.join(", ")
  const more = rule.src_prefix || rule.src_ports?.length || rule.fragment || rule.packet_length || rule.tcp_flags?.set?.length || rule.tcp_flags?.not_set?.length || rule.vpn_scope

  return `${name}${ports ? ` ${ports}` : ""}${more ? ", more conditions" : ""}`
}

export type RuleActionFields = Pick<Mitigation, "action_type" | "rate_bps" | "dscp">

export function actionWords(rule: RuleActionFields): string {
  switch (rule.action_type) {
    case "police":
      return rule.rate_bps === null ? "Limit" : `Limit ${formatBps(rule.rate_bps)}`
    case "mark":
      return rule.dscp == null ? "Mark" : `Mark DSCP ${rule.dscp}`
    case "discard":
      return "Drop"
    case "blackhole":
      return "Blackhole"
  }
}

/** Why a reported attack has no live rule. The page of all reports has the same outcomes under their own names. */
const NO_RULE = new Map<string, string>([
  ["safelisted", "The address is protected"], ["not_owned", "Not a customer address"], ["no_playbook", "No playbook matches"],
  ["guardrail_rejected", "A limit refused it"], ["paused", "Automation was paused"], ["awaiting_corroboration", "Waiting for another detector"],
  ["failed", "The rule could not be added"], ["conflict", "Conflicts with another rule"], ["dry_run", "Dry run"],
  ["outgoing_only", "The address sends the attack"], ["mitigated", "Its rule has ended"], ["extended", "Its rule has ended"], ["covered", "Its rule has ended"],
  ["attack_already_ended", "The attack had already ended"],
])

/** For an attack that is in no list of rules while that list is old or missing. */
export const RULE_UNKNOWN = "Whether it has a rule is not known"

/** For an attack whose rule can be newer than the list of rules. */
export const RULE_DUE = "Its rule is not known yet"

export const noRuleWords = ({ last }: Pick<Attack, "last">, isDue: boolean) => (isDue ? RULE_DUE : NO_RULE.get(last.outcome ?? "") ?? "The reason is not known")
