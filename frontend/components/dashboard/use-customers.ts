"use client"

import { useMemo } from "react"
import { useNowView } from "@/components/dashboard/now-provider"
import { useDayOfReports } from "@/hooks/use-api"
import { useNames } from "@/hooks/use-overview"
import { liveMitigationStatus, type ConfigCustomer, type Event } from "@/lib/api"
import { parseNetwork } from "@/lib/destination"
import { formatControllerUptime } from "@/lib/format"
import { ownerOf, ownershipOf, type Ownership } from "@/lib/ownership"
import { byUrgency, ruleRow, type RuleRow } from "@/lib/rule-row"

const DAY = 86_400_000

/** The only customer of an address or a network, or null. */
function customerOf(ownership: Ownership, address: string): string | null {
  const network = parseNetwork(address)
  const owner = network && ownerOf(ownership, network)

  return owner?.kind === "one" ? owner.customer.customer_id : null
}

export interface CustomerFacts {
  ownership: Ownership
  /** The live rules by customer ID, what needs a person first. Undefined when they are not known now. */
  rules: Map<string, RuleRow[]> | undefined
  /** The reports of the last 24 hours by customer ID, the newest first. Undefined when they are not known now. */
  reports: Map<string, Event[]> | undefined
  /** Reports about addresses that nobody owns, in the same time. */
  unowned: number
  /** How far back the reports go: "24 hours", or less when only the newest 1,000 of them are there. */
  span: string
  /** Only the newest 1,000 of the day are there. */
  isCut: boolean
  isLoading: boolean
  /** Reads what could not be read again. */
  retry: (() => void) | null
}

/** What happens at the addresses of each customer. An answer that could not be read again is no answer. */
export function useCustomers(customers: ConfigCustomer[]): CustomerFacts {
  const { rules, status } = useNowView()
  const names = useNames()
  const day = useDayOfReports()
  const today = day.error ? undefined : day.data
  const ownership = useMemo(() => ownershipOf(customers), [customers])

  const live = useMemo(() => {
    const rows = rules.flatMap(({ mitigation, state }) => (liveMitigationStatus(mitigation.status) ? [ruleRow(mitigation, state, names)] : []))

    // A rule that was made before its address had a customer has none of its own.
    return Map.groupBy(rows.toSorted(byUrgency), ({ mitigation }) => mitigation.customer_id ?? customerOf(ownership, mitigation.victim_ip) ?? "")
  }, [rules, names, ownership])

  const reports = useMemo(() => {
    if (!today) return
    const byAddress = Map.groupBy(today.events, ({ victim_ip }) => victim_ip)
    const byCustomer = new Map<string, Event[]>()

    for (const [address, events] of byAddress) {
      const id = customerOf(ownership, address)

      if (id !== null) byCustomer.set(id, [...byCustomer.get(id) ?? [], ...events])
    }

    for (const [id, events] of byCustomer) byCustomer.set(id, events.toSorted((a, b) => Date.parse(b.ingested_at) - Date.parse(a.ingested_at)))

    return byCustomer
  }, [today, ownership])

  const oldest = today?.has_more ? today.events.at(-1) : undefined

  return {
    ownership, reports, rules: status === "current" ? live : undefined,
    unowned: today?.events.filter(({ outcome }) => outcome === "not_owned").length ?? 0,
    span: today && oldest ? formatControllerUptime((today.start + DAY - Date.parse(oldest.ingested_at)) / 1000) : "24 hours",
    isCut: today?.has_more ?? false, isLoading: day.isLoading || status === "loading",
    retry: day.error ? () => { void day.mutate() } : null,
  }
}
