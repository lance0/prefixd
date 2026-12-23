"use client"

import { useCallback, useMemo, useState } from "react"
import { usePathname, useSearchParams } from "next/navigation"
import { searchProblem } from "@/lib/search-text"

export interface UrlFilters<K extends string> {
  /** The value of each filter; "" is not set. */
  values: Record<K, string>
  /** Why nothing can be shown for these values, or null. The page then asks for nothing and shows no rows, because leaving the filter out would show more than the address says. */
  refusal: string | null
  /** At least one filter differs from how the page opens. */
  isFiltered: boolean
  /** Changes some filters. `isStep` false replaces the last step of the history, for a word that is still being typed. */
  change: (values: Partial<Record<K, string>>, isStep?: boolean) => void
  /** Every filter as the page opens. */
  clear: () => void
  /** Another number after each `clear`. As the key of a text filter it also drops what was typed and not sent. */
  cleared: number
  /** The item whose details are open, or null. */
  selected: string | null
  select: (id: string | null) => void
}

/**
 * The filters of a list and the open item in the address of the page, so that
 * a reload, a link and Back have them. `defaults` are left out of the address;
 * a filter without one is "". `choices` are all values of a filter that the page
 * itself works out; the controller refuses what it does not know. Give all three
 * as constants.
 *
 * Next.js syncs the history with `useSearchParams`, so nothing here loads a route.
 */
export function useUrlFilters<K extends string>(names: readonly K[], defaults: Partial<Record<K, string>> = NO_DEFAULTS, choices: Partial<Record<K, readonly { value: string }[]>> = NO_DEFAULTS): UrlFilters<K> {
  const params = useSearchParams()
  const pathname = usePathname()

  // SAFETY: it has every name as a key.
  const values = useMemo(() => Object.fromEntries(names.map((name) => [name, params.get(name) || (defaults[name] ?? "")])) as Record<K, string>, [names, defaults, params])

  const write = useCallback((changes: Partial<Record<string, string | null>>, isStep: boolean) => {
    // Not from the last render, which can be older than the last change.
    const next = new URLSearchParams(window.location.search)

    for (const [name, value] of Object.entries(changes)) {
      if (value == null) next.delete(name)
      else next.set(name, value)
    }

    const query = next.toString()
    window.history[isStep ? "pushState" : "replaceState"](null, "", `${pathname}${query ? `?${query}` : ""}`)
  }, [pathname])

  const change = useCallback((changed: Partial<Record<K, string>>, isStep = true) => {
    const entries = Object.entries<string | undefined>(changed)
    // SAFETY: the keys of `defaults` are strings.
    const usual = defaults as Partial<Record<string, string>>

    // Another list has other items.
    write({ ...Object.fromEntries(entries.map(([name, value]) => [name, value === (usual[name] ?? "") ? null : value])), id: null }, isStep)
  }, [write, defaults])

  const [cleared, setCleared] = useState(0)

  const clear = useCallback(() => {
    write({ ...Object.fromEntries(names.map((name) => [name, null])), id: null }, true)
    setCleared((times) => times + 1)
  }, [write, names])

  const select = useCallback((id: string | null) => write({ id }, false), [write])

  const unknown = names.find((name) => choices[name]?.every(({ value }) => value !== values[name]))
  const search = names.find((name) => name === "q")
  const problem = search === undefined ? null : searchProblem(values[search])

  return {
    refusal: problem ?? (unknown === undefined ? null : `The address of this page has “${values[unknown]}” for the filter “${unknown}”, which is not one of its choices.`),
    values, change, clear, cleared, select, selected: params.get("id"),
    isFiltered: names.some((name) => values[name] !== (defaults[name] ?? "")),
  }
}

const NO_DEFAULTS = {}
