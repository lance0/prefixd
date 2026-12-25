import type { Need, OverviewData } from "@/hooks/use-overview"
import { attackKey, type Attack } from "./attack-rates"
import type { RuleRow } from "./rule-row"

// What a screen on a wall shows, and in what order.

export interface WallAttack {
  key: string
  address: string
  vector: string
  rule: RuleRow | null
  /** Null when only the signal group is known, or its reports are too old to count. */
  attack: Attack | null
  /** Why a person has to look at an attack without a rule. */
  need: Need | null
}

/** Without a rule and in need of a person, then all others without a rule, then those whose rule has a problem. */
function urgency({ rule, need }: WallAttack): number {
  if (rule) return rule.tone === "bad" ? 3 : 4

  return need ? (need.tone === "bad" ? 0 : 1) : 2
}

/** Every open attack, the most urgent first. */
export function wallAttacks({ attacks, needs, ruleOf }: Pick<OverviewData, "attacks" | "needs" | "ruleOf">): WallAttack[] {
  const waiting = new Map(needs.flatMap((need) => (need.rule ? [] : [[attackKey({ victim_ip: need.address, vector: need.vector, pop: need.pop }), need] as const])))

  const reported = attacks.flatMap((attack): WallAttack[] => (attack.open
    ? [{ key: attack.key, address: attack.address, vector: attack.vector, attack, rule: ruleOf(attack), need: waiting.get(attack.key) ?? null }]
    : []))

  const listed = new Set(reported.map(({ key }) => key))
  const others = Array.from(waiting).flatMap(([key, need]): WallAttack[] => (listed.has(key) ? [] : [{ key, address: need.address, vector: need.vector, attack: null, rule: null, need }]))

  return [...reported, ...others].toSorted((a, b) => urgency(a) - urgency(b))
}

/** Why an attack has no rule, without the words "No rule" before it. */
export const needReason = (need: Need | null) => need?.problem.replace(/^No rule[^.]*\. /, "").replace(/\.$/, "") ?? "The reason is not known"

/** The height of "and 12 more", in `rem` like every size here. */
export const MORE = 1.75

/** How many of `count` items fit into `height`, with room for "and 12 more" when that is not all of them. One line is always there. */
export function howManyFit(count: number, height: number, { size, gap = 0, columns = 1 }: { size: number; gap?: number; columns?: number }): number {
  const lines = (room: number) => Math.max(1, Math.floor((room + gap) / (size + gap))) * columns

  return count <= lines(height) ? count : Math.min(count, lines(height - MORE))
}

export interface Lost {
  title: "Connection lost" | "Rules out of date" | "Reports out of date" | "Rules not loaded" | "Reports not loaded"
  why: string
  /** Controller time of the last good data, or null when there never was any. */
  at: number | null
}

/** Whether what is on the screen is too old to stand for now. */
export function lostOf({ page, rules, rulesAt, rates }: {
  page: "connecting" | "live" | "polling" | "stale" | "offline"
  rules: OverviewData["status"]
  rulesAt: number | null
  rates: Pick<OverviewData["rates"], "status" | "span">
}): Lost | null {
  if (page === "stale" || page === "offline") return { title: "Connection lost", why: "The controller does not answer.", at: rulesAt }

  if (rules === "stale" || rules === "failed") return { title: rulesAt === null ? "Rules not loaded" : "Rules out of date", why: "The rules cannot be read.", at: rulesAt }

  if (rates.status === "stale") return { title: "Reports out of date", why: "The reports of the detectors cannot be read.", at: rates.span[1] }

  return rates.status === "failed" ? { title: "Reports not loaded", why: "The reports of the detectors cannot be read.", at: null } : null
}
