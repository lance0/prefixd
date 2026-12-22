"use client"

import { useMemo } from "react"
import { useNowView } from "@/components/dashboard/now-provider"
import { useTimeFormat } from "@/components/time-zone-provider"
import { useConfigInventory, useMitigations } from "@/hooks/use-api"
import { HOUR, useAttackRates, type AttackRatesView } from "@/hooks/use-attack-rates"
import type { NowView } from "@/hooks/use-now"
import type { HealthResponse, Mitigation } from "@/lib/api"
import { assignSlots, attackKey, rateNow, type Attack, type Slot } from "@/lib/attack-rates"
import { nowTitle, reportedAddresses, reportsCover, RECENT_REPORT_MS, ruleOrigin, type NowRow, type ReportPage } from "@/lib/attacks"
import { controllerNow } from "@/lib/controller-clock"
import { byUrgency, ENDED, ruleRow, type Names, type RuleRow } from "@/lib/rule-row"

/** Something that waits for a person: a rule in trouble, or an attack that has no rule yet. */
export interface Need {
  id: string
  tone: "bad" | "warn"
  address: string
  vector: string
  problem: string
  detail: string | null
  rule: RuleRow | null
}

/** Everything that the Overview and the Live view show. */
export interface OverviewData {
  status: NowView["status"]
  /** One sentence about now. It never says more than is known. */
  title: string
  needs: Need[]
  /** An attack without a rule can be missing in `needs`, because the groups could not be read. */
  needsUnknown: boolean
  rules: RuleRow[]
  /** The rules that ended in the last hour, the latest first. */
  ended: RuleRow[]
  rates: AttackRatesView
  /** The attacks of the last hour: open ones first, then by the order of the chart. */
  attacks: Attack[]
  slotOf: (attack: Pick<Attack, "key">) => Slot
  attackOf: (rule: Pick<Mitigation, "victim_ip" | "vector">) => Attack | null
  /** The live rule for an attack. */
  ruleOf: (attack: Pick<Attack, "key">) => RuleRow | null
  namesOf: (address: string) => { customer: string; service: string } | null
  /** All rates added up, or null when none of the open attacks was reported with one. */
  total: number | null
  health: HealthResponse | undefined
}

const NO_ROWS: Mitigation[] = []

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

export function useOverview(): OverviewData {
  const view = useNowView()
  const rates = useAttackRates(HOUR)
  const past = useMitigations({ status: ["expired", "withdrawn"], limit: 100 }).data?.mitigations ?? NO_ROWS
  const names = useNames()
  const { formatClock } = useTimeFormat()
  const { status, waiting } = view
  const { attacks: found, page, span: [, end] } = rates

  const rules = view.rules.map(({ mitigation, state }) => ruleRow(mitigation, state, names)).toSorted(byUrgency)

  const ended = useMemo(() => past
    .map((mitigation) => ruleRow(mitigation, ENDED, names))
    // `end` moves every 10 seconds, so a rule can have ended just after it.
    .filter((row) => row.end > end - HOUR)
    .toSorted((a, b) => b.end - a.end), [past, names, end])

  const { attacks, byKey, slotOf } = useMemo(() => {
    slots = assignSlots(slots, found.filter(({ peak }) => peak !== null))
    const colors = slots
    const place = ({ key }: Attack) => colors.get(key) ?? colors.size

    return {
      slotOf: ({ key }: Pick<Attack, "key">): Slot => colors.get(key) ?? null,
      attacks: found.toSorted((a, b) => Number(b.open) - Number(a.open) || place(a) - place(b) || (b.peak ?? 0) - (a.peak ?? 0) || a.key.localeCompare(b.key)),
      byKey: new Map(found.map((attack) => [attack.key, attack])),
    }
  }, [found])

  // The first one is the one that is listed first, which needs a person most.
  const ruleByKey = new Map(rules.toReversed().map((row) => [attackKey(row.mitigation), row]))

  const needs: Need[] = [
    ...rules.flatMap((rule): Need[] => (rule.tone === "bad"
      ? [{ id: rule.id, tone: "bad", address: rule.address, vector: rule.mitigation.vector, problem: rule.state.problem ?? rule.label, detail: rule.state.detail, rule }]
      : [])),
    ...waiting.map(({ group, attack }): Need => ({
      id: group.group_id, tone: "warn", address: group.victim_ip, vector: group.vector, problem: `No rule yet. ${attack.problem}`, detail: attack.detail, rule: null,
    })),
  ]

  const reported = useMemo(() => reportedAddresses(page?.events ?? [], end), [page, end])

  const lines: NowRow[] = [
    ...rules.map(({ mitigation, state }) => ({ address: mitigation.victim_ip, origin: originOf(mitigation, page), group: state.group })),
    ...waiting.map(({ group }): NowRow => ({ address: group.victim_ip, origin: "detector", group: "needs_you" })),
  ]

  const title = nowTitle(status === "stale"
    ? { state: "stale", at: formatClock(controllerNow() - (view.context.freshness.rowsAgeMs ?? 0)), rows: lines }
    : status === "current"
      ? {
          state: "current", rows: lines, reported,
          reportsKnown: view.attacks === "known" && rates.status === "current" && page !== undefined && reportsCover(page, end - RECENT_REPORT_MS),
        }
      : { state: status })

  return {
    status, title, needs, rules, ended, rates, attacks,
    needsUnknown: view.attacks === "unknown" && status === "current",
    slotOf,
    total: attacks.some(({ open, peak }) => open && peak !== null) || attacks.every(({ open }) => !open) ? attacks.reduce((sum, attack) => sum + rateNow(attack), 0) : null,
    attackOf: (rule) => byKey.get(attackKey(rule)) ?? null,
    ruleOf: ({ key }) => ruleByKey.get(key) ?? null,
    namesOf: (address) => names.byAddress.get(address) ?? null,
    health: status === "current" ? view.context.health : undefined,
  }
}
