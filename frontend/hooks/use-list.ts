"use client"

import { useEffect, useRef, useState } from "react"
import { unstable_serialize, useSWRConfig } from "swr"
import { useIsLate } from "@/hooks/use-data-freshness"
import { useSWR } from "@/hooks/use-swr"
import { controllerNow } from "@/lib/controller-clock"

/** Rows that are read at first, and how many more with each "Load more". */
export const PAGE_ROWS = 100

/** The controller sends no more in one answer. Lists with a cursor can continue. */
export const MOST_ROWS = 1000

/** Between two reads. A long answer costs the controller more, so it is asked for less often. */
export const refreshInterval = (size: number) => (size > PAGE_ROWS ? 15_000 : 5_000)

export interface ListPage<T> {
  rows: T[]
  has_more: boolean
  /** An append-only history keeps its place across refreshes. Null marks its last page. */
  next?: (() => Promise<ListPage<T>>) | null
}

interface Loaded<T> extends ListPage<T> {
  /** How many of the newest rows were asked for. */
  size: number
  /** The serialized key, to tell the rows from those of other filters. */
  of: string
  readAt: string
}

/** A list of the newest rows, as the table shows it. */
export interface ListState<T> {
  /** Undefined until the first answer. */
  rows: T[] | undefined
  /** The rows still belong to the filters from before; the new ones are on their way. */
  isOld: boolean
  /** Whether there are older rows than these. */
  hasMore: boolean | "maybe"
  /** The list is as long as it can get. */
  isFull: boolean
  /** The last read failed. The rows, if any, are from `readAt`. */
  error: Error | undefined
  readAt: string | null
  /** The last read failed or takes too long, so the rows say nothing about now. */
  isStale: boolean
  retry: () => void
  /** Makes the list longer. Answers with the ID of the first older row, or null when that is of no use any more. */
  loadMore: () => Promise<string | null>
  more: "idle" | "loading" | "failed"
  showLatest?: () => void
}

export interface ListSource<T> {
  /** Of the SWR key. The live feed refreshes what begins with `events`, `mitigations` and `signal-groups`. */
  name: string
  /** The newest rows. */
  read: (limit: number) => Promise<ListPage<T>>
  idOf: (row: T) => string
  /** Rows read at first and with each Load more. Defaults to PAGE_ROWS. */
  pageSize?: number
  /** Milliseconds between two reads, for a list that is costly to search. */
  interval?: number
}

/** An unchanged row keeps its object, so that it is not drawn again. */
function keepRows<T extends object>(rows: T[], known: T[], idOf: (row: T) => string): T[] {
  const before = new Map(known.map((row) => [idOf(row), row]))

  return rows.map((row) => {
    const last = before.get(idOf(row))

    return last && JSON.stringify(last) === JSON.stringify(row) ? last : row
  })
}

/**
 * The newest rows of the controller, read again while the list is open. Every read
 * asks for all of them at once, so a row that changed or came late is right the next
 * time, wherever it stands. `query` is what the filters ask for, or null to ask for nothing.
 */
export function useList<T extends object>(source: ListSource<T>, query: object | null): ListState<T> {
  const { cache } = useSWRConfig()
  const key = query === null ? null : [source.name, "list", JSON.stringify(query)]
  const of = unstable_serialize(key)
  const [more, setMore] = useState<{
    of: string
    state: ListState<T>["more"]
    history?: Loaded<T>
    pending?: Loaded<T>
  } | null>(null)
  if (more && more.of !== of) setMore(null)
  const shownNow = useRef(of)

  useEffect(() => { shownNow.current = of }, [of])

  const read = async (size: number, known: Loaded<T> | undefined): Promise<Loaded<T>> => {
    const page = await source.read(size)

    return { ...page, rows: keepRows(page.rows, known?.rows ?? [], source.idOf), size, of, readAt: new Date(controllerNow()).toISOString() }
  }

  // SAFETY: only this hook writes under its key.
  const loaded = () => cache.get(of)?.data as Loaded<T> | undefined
  const pageSize = source.pageSize ?? PAGE_ROWS
  const sizeOf = (known: Loaded<T> | undefined) => known?.size ?? pageSize

  // A number, because with a new function SWR would begin to wait again each time that something is drawn.
  const interval = source.interval ?? refreshInterval(sizeOf(loaded()))

  const { data, error, mutate } = useSWR(key, () => read(sizeOf(loaded()), loaded()), {
    refreshInterval: interval, revalidateOnFocus: true, keepPreviousData: true,
  })

  const isOld = data !== undefined && data.of !== of
  // A longer list is read less often, which alone does not make it old. Rows for other filters go on aging, by how often they were read.
  const isLate = useIsLate(data?.of ?? of, () => (data ? controllerNow() - Date.parse(data.readAt) - ((source.interval ?? refreshInterval(data.size)) - refreshInterval(0)) : 0))
  // Rows for other filters are no answer to these ones.
  const latest = key === null || (isOld && error) ? undefined : data
  // Freeze the cursor's base during the request. Only a successful append pins the history.
  const history = more?.history
  const shown = more?.pending ?? history ?? latest
  // A rolling time filter can also lose rows from the end without a new first row.
  const changed = history && latest && (latest.rows.length === 0 ||
    source.idOf(history.rows[0]) !== source.idOf(latest.rows[0]) ||
    (!latest.has_more && latest.rows.length !== history.rows.length))
  const state = more?.state ?? "idle"

  const loadMore = async () => {
    if (!data || isOld || state === "loading") return null
    const base = history ?? data
    const before = new Set(base.rows.map(source.idOf))
    const request = { of, state: "loading" as const, history, pending: base.next ? base : undefined }
    // A filter change can retire this request, even if the reader later returns to the same filters.
    const settle = (next: typeof more) => setMore((last) => (last === request ? next : last))
    setMore(request)

    try {
      if (base.next) {
        const page = await base.next()
        const rows = base.rows.slice()
        for (const row of page.rows) {
          const id = source.idOf(row)
          if (!before.has(id)) {
            before.add(id)
            rows.push(row)
          }
        }
        settle({ of, state: "idle", history: { ...base, ...page, rows } })
        const first = rows[base.rows.length]

        return first && shownNow.current === of ? source.idOf(first) : null
      }
      const longer = await mutate((known) => read(Math.min(MOST_ROWS, sizeOf(known) + pageSize), known), { revalidate: false })
      settle(null)
      const rows = longer?.rows ?? []
      const next = rows[rows.findLastIndex((row) => before.has(source.idOf(row))) + 1]

      return next && shownNow.current === of ? source.idOf(next) : null
    } catch {
      settle({ of, state: "failed", history })

      return null
    }
  }

  return {
    rows: shown?.rows, isOld: shown !== undefined && isOld, hasMore: shown?.has_more ?? false, isFull: !history && (shown?.size ?? 0) >= MOST_ROWS,
    error, readAt: latest?.readAt ?? null, isStale: error !== undefined || isLate, retry: () => { void mutate() }, loadMore, more: state,
    showLatest: changed && state !== "loading" ? () => setMore(null) : undefined,
  }
}
