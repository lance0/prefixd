"use client"

import { useDeferredValue, useEffect, useMemo, useState } from "react"
import { useNowView } from "@/components/dashboard/now-provider"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigInventory, useMitigations } from "@/hooks/use-api"
import { HOUR, useAttackRates, useTick, type AttackRatesView } from "@/hooks/use-attack-rates"
import { addressesInNeed, type NowView } from "@/hooks/use-now"
import type { Event, HealthResponse, Mitigation } from "@/lib/api"
import { assignSlots, attackKey, rateNow, type Attack, type Slot } from "@/lib/attack-rates"
import { countAttacks, needWords, nowTitle, offlineWords, reportedAttacks, reportsCover, RECENT_REPORT_MS, ruleIsDue, ruleOrigin, sendingAttacks, waitingPlaceOf, type AttackCounts, type NowRow, type ReportPage } from "@/lib/attacks"
import { controllerNow } from "@/lib/controller-clock"
import { highestTotal } from "@/lib/rates-chart"
import { addedByHand, byUrgency, ENDED, noRuleWords, ruleRow, type Names, type RuleRow } from "@/lib/rule-row"

/** Something that waits for a person: a rule in trouble, or an attack that has no rule yet. */
export interface Need {
  id: string
  tone: "bad" | "warn"
  address: string
  vector: string
  pop: string | null
  problem: string
  detail: string | null
  rule: RuleRow | null
  /** The signal group of an attack that waits for more detectors. */
  group: string | null
}

/** Everything that the Overview and the Live view show. */
export interface OverviewData {
  /** False until the first answers are in, so that they are drawn in one step and nothing moves after it. */
  isSettled: boolean
  status: NowView["status"]
  /** One sentence about now. It never says more than is known. */
  title: string
  /** What the addresses in the title need a person for, and which have a blackhole at transit providers. Null when there is neither. */
  titleNote: string | null
  /** The attacks that the title speaks of. */
  counts: AttackCounts
  /** False when there can be more than `counts` says. */
  countsKnown: boolean
  /** Known for certain: no attack is reported and no rule is active. */
  isQuiet: boolean
  needs: Need[]
  /** An attack without a rule can be missing in `needs`, because the groups, the reports or the rules could not be read. */
  needsUnknown: boolean
  rules: RuleRow[]
  /** The rules that ended in the last hour, the latest first. */
  ended: RuleRow[]
  /** `newest`: only the last rules to be added were looked at, so an old one that ended can be missing. `unknown`: they could not be read. */
  endedIs: "loading" | "known" | "newest" | "unknown"
  rates: AttackRatesView
  /** The attacks of the last hour: open ones first, then by the order of the chart. */
  attacks: Attack[]
  slotOf: (attack: Pick<Attack, "key">) => Slot
  attackOf: (rule: Mitigation) => Attack | null
  /** The live rule for an attack. */
  ruleOf: (attack: Pick<Attack, "key">) => RuleRow | null
  /** The attacks without a live rule whose rule can be newer than the list of rules, by key. */
  due: ReadonlySet<string>
  namesOf: (address: string) => { customer: string; service: string } | null
  /** All rates added up, or null when none of the open attacks was reported with one. */
  total: number | null
  /** The highest sum of the last hour. */
  highest: number
  /** Undefined also while the last answer is old. */
  health: HealthResponse | undefined
}

const NO_ROWS: Mitigation[] = []

const NO_EVENTS: Event[] = []

/** How many of the ended rules are looked at, the last added first. */
export const ENDED_READ = 100

/** Kept from one view to the other, so that an attack keeps its color. */
let slots: ReadonlyMap<string, number> = new Map()

const origins = new WeakMap<Mitigation, { page: ReportPage | undefined; origin: NowRow["origin"] }>()

function originOf(rule: Mitigation, page: ReportPage | undefined): NowRow["origin"] {
  const last = origins.get(rule)

  if (last && last.page === page) return last.origin
  const origin = ruleOrigin(rule, page)
  origins.set(rule, { page, origin })

  return origin
}

/** The names of customers and services by address and by ID. */
export function useNames(): Names {
  const { data } = useConfigInventory()

  return useMemo(() => {
    const names: Names = { byAddress: new Map(), byId: new Map() }

    for (const customer of data?.customers ?? []) {
      names.byId.set(customer.customer_id, customer.name)

      for (const service of customer.services) {
        names.byId.set(`${customer.customer_id} ${service.service_id}`, service.name)

        for (const { ip } of service.assets) names.byAddress.set(ip, { customer: customer.name, service: service.name })
      }
    }

    return names
  }, [data])
}

function sameFields<T extends object>(a: T, b: T): boolean {
  if (a === b) return true
  const [left, right] = [Object.values(a), Object.values(b)]

  return left.length === right.length && left.every((value, index) => value === right[index])
}

/** The same list as last time while its items say the same. The clock asks every second, and most seconds change nothing. */
export function useSteady<T extends object>(list: T[]): T[] {
  const [held, setHeld] = useState(list)

  if (held === list || (held.length === list.length && list.every((item, index) => sameFields(item, held[index])))) return held
  setHeld(list)

  return list
}

/** The same set as long as it has the same items. */
function useSteadySet(items: string[]): ReadonlySet<string> {
  const text = items.join("\n")

  return useMemo(() => new Set(text === "" ? [] : text.split("\n")), [text])
}

/** A slow answer does not hold back the others for longer than this. */
const LONGEST_WAIT_MS = 1_500

/** True from the first time that everything is loaded, or when that takes too long. */
function useSettled(isLoaded: boolean): boolean {
  const [isSettled, setIsSettled] = useState(isLoaded)

  if (isLoaded && !isSettled) setIsSettled(true)

  useEffect(() => {
    const timer = setTimeout(() => setIsSettled(true), LONGEST_WAIT_MS)

    return () => clearTimeout(timer)
  }, [])

  return isSettled || isLoaded
}

export function useOverview(): OverviewData {
  // The states are worked out at once for every page; what this page makes of them can wait for a key or a click.
  const view = useDeferredValue(useNowView())
  const rates = useAttackRates(HOUR)
  // ponytail: the controller lists rules by when they were added, so one page cannot prove that none is missing. Ask by the time of the end once it can.
  const history = useMitigations({ status: ["expired", "withdrawn"], limit: ENDED_READ })
  const past = history.data?.mitigations ?? NO_ROWS
  const endedIs = history.isOld ? "unknown" : !history.data ? "loading" : history.data.has_more ? "newest" : "known"
  const names = useNames()
  const { formatClock } = useTimeFormat()
  const { status, waiting, refused, healthIsCurrent, context: { speakerEvidence: { speaker, controllerPop }, health: detail } } = view
  const { attacks: found, attackOf, page, held, span: [, end] } = rates
  // Not `end`, which stands still when no reports arrive.
  const tick = useTick()

  const rows = useSteady(view.rules.map(({ mitigation, state }) => ruleRow(mitigation, state, names)))

  const { rules, ruleOf } = useMemo(() => {
    const sorted = rows.toSorted(byUrgency)
    // The first one is the one that is listed first, which needs a person most.
    const byAttack = new Map(sorted.toReversed().map((row) => [attackKey(row.mitigation), row]))
    const byId = new Map(sorted.map((row, index) => [row.id, index]))

    // The rule that the reports name comes first: one that was added by hand does not name the kind of attack.
    for (const { key, rules: ids } of found) {
      const named = ids.flatMap((id) => byId.get(id) ?? [])

      if (named.length > 0) byAttack.set(key, sorted[Math.min(...named)])
    }

    return { rules: sorted, ruleOf: ({ key }: Pick<Attack, "key">) => byAttack.get(key) ?? null }
  }, [rows, found])

  const ended = useMemo(() => past
    .map((mitigation) => ruleRow(mitigation, ENDED, names))
    // The tick is every 10 seconds, so a rule can have ended just after it.
    .filter((row) => row.end > tick - HOUR)
    .toSorted((a, b) => b.end - a.end), [past, names, tick])

  const { attacks, slotOf, total, highest } = useMemo(() => {
    slots = assignSlots(slots, found.filter(({ peak }) => peak !== null))
    const colors = slots
    const place = ({ key }: Attack) => colors.get(key) ?? colors.size
    const open = found.filter((attack) => attack.open)

    return {
      slotOf: ({ key }: Pick<Attack, "key">): Slot => colors.get(key) ?? null,
      attacks: found.toSorted((a, b) => Number(b.open) - Number(a.open) || place(a) - place(b) || (b.peak ?? 0) - (a.peak ?? 0) || a.key.localeCompare(b.key)),
      total: open.length === 0 || open.some(({ isUnrated }) => !isUnrated) ? found.reduce((sum, attack) => sum + rateNow(attack), 0) : null,
      highest: highestTotal(found),
    }
  }, [found])

  const reported = useMemo(() => reportedAttacks(page?.events ?? NO_EVENTS, end, held), [page, end, held])

  // An old list of rules does not say that there is none now.
  const isOld = status === "stale"

  const needs = useSteady<Need>([
    ...rules.flatMap((rule): Need[] => (rule.tone === "bad"
      ? [{ id: rule.id, tone: "bad", address: rule.address, vector: rule.mitigation.vector, pop: rule.mitigation.pop, problem: rule.state.problem ?? rule.label, detail: rule.state.detail, rule, group: null }]
      : [])),
    ...waiting.map(({ group, attack }): Need => ({
      id: group.group_id, tone: "warn", address: group.victim_ip, vector: group.vector, pop: waitingPlaceOf(group, attack, reported).pop, problem: `${isOld ? "No rule when last read" : "No rule yet"}. ${attack.problem}`, detail: attack.detail, rule: null, group: group.group_id,
    })),
    ...refused.map((last): Need => ({
      id: attackKey(last), tone: last.outcome === "failed" ? "bad" : "warn", address: last.victim_ip, vector: last.vector, pop: last.pop, problem: `${isOld ? "No rule when last read" : "No rule"}. ${noRuleWords({ last }, false)}.`,
      detail: `Reported by ${last.source}${last.pop && controllerPop && last.pop !== controllerPop ? ` at ${last.pop}` : ""}.`, rule: null, group: null,
    })),
  ].toSorted((a, b) => Number(b.tone === "bad") - Number(a.tone === "bad")))

  const sending = useMemo(() => sendingAttacks(page?.events ?? NO_EVENTS, end, held), [page, end, held])

  const isDue = ({ key, open, last }: Attack) => open && view.rulesAskedAt !== null && ruleIsDue(last, view.rulesAskedAt) && !ruleOf({ key })
  const due = useSteadySet(attacks.filter(isDue).map(({ key }) => key))

  const attacksOf = useMemo(() => Map.groupBy(found.flatMap(({ key, rules: ids }) => ids.map((id) => ({ id, key }))), ({ id }) => id), [found])

  const lines: NowRow[] = [
    ...rules.map(({ mitigation, state }) => ({ attacks: attacksOf.get(mitigation.mitigation_id)?.map(({ key }) => key), isUnnamed: addedByHand(mitigation), address: mitigation.victim_ip, vector: mitigation.vector, pop: mitigation.pop, isRule: true, origin: originOf(mitigation, page), group: state.group })),
    ...waiting.map(({ group, attack }): NowRow => ({ address: group.victim_ip, vector: group.vector, pop: waitingPlaceOf(group, attack, reported).pop, isRule: false, origin: "detector", group: "needs_you" })),
    ...refused.map(({ victim_ip, vector, pop }): NowRow => ({ address: victim_ip, vector, pop, isRule: false, origin: "detector", group: "needs_you" })),
  ]

  const [counts] = useSteady([countAttacks({ rows: lines, reported, sending, due })])
  const countsKnown = status !== "failed" && view.attacks === "known" && page !== undefined && reportsCover(page, end - RECENT_REPORT_MS)
  const reportsKnown = countsKnown && rates.status === "current"
  const isQuiet = status === "current" && reportsKnown && lines.length === 0 && reported.size === 0 && sending.size === 0

  const inNeed = addressesInNeed(view)

  const title = nowTitle(status === "stale"
    ? { state: "stale", at: formatClock(controllerNow() - (view.context.freshness.rowsAgeMs ?? 0)), rows: lines }
    : status === "current"
      ? { state: "current", rows: lines, inNeed: inNeed ? { addresses: inNeed.addresses.length, isAll: inNeed.isComplete } : null, counts, reportsKnown }
      : { state: status })

  const needNote = inNeed && inNeed.addresses.length > 0
    ? needWords({
      rules: needs.flatMap(({ rule }) => (rule ? [rule.state.id] : [])),
      waiting: new Set([...waiting.flatMap(({ group, attack, isConfirmed }) => (isConfirmed ? [attackKey(waitingPlaceOf(group, attack, reported))] : [])), ...refused.flatMap((last) => (last.outcome ? [attackKey(last)] : []))]).size,
      without: counts.without,
      isAll: countsKnown,
    })
    // The menu has a "?" then. An old list already says so in the title.
    : inNeed === null && status === "current" ? "Whether an address needs you is unknown." : null

  const titleNote = [needNote, offlineWords(rules.flatMap(({ mitigation, state }) => (state.group === "ended" ? [] : [mitigation])), isOld)].filter(Boolean).join(" ") || null

  const needsUnknown = status === "failed" || (view.attacks === "unknown" && status === "current")
  const health = status === "current" && healthIsCurrent ? detail : undefined
  const namesOf = useMemo(() => (address: string) => names.byAddress.get(address) ?? null, [names])

  const isSettled = useSettled(status !== "loading" && rates.status !== "loading" && endedIs !== "loading" && (status !== "current" || (view.attacks !== "loading" && speaker.state !== "loading" && detail !== undefined)))

  return useMemo(() => ({
    isSettled, status, title, titleNote, counts, countsKnown, isQuiet, needs, needsUnknown, rules, ended, endedIs, rates, attacks, slotOf, attackOf, ruleOf, due, namesOf, total, highest, health,
  }), [isSettled, status, title, titleNote, counts, countsKnown, isQuiet, needs, needsUnknown, rules, ended, endedIs, rates, attacks, slotOf, attackOf, ruleOf, due, namesOf, total, highest, health])
}
