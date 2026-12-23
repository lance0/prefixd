"use client"

import { useState } from "react"
import { unstable_serialize, useSWRConfig } from "swr"
import { useSWR } from "@/hooks/use-swr"
import { controllerNow } from "@/lib/controller-clock"

/** Rows that are read at first, and with each "Load more". */
export const PAGE_ROWS = 100

/** The controller sends no more in one answer. */
const MOST_ROWS = 1000

const REFRESH_INTERVAL = 5_000

export interface ListPage<T> {
  rows: T[]
  /** Continues after the last row. */
  next_cursor: string | null
  has_more: boolean
  /** The time filter of this read. It moves on, so rows that were loaded before can fall out of it. */
  start?: string
}

interface Loaded<T> extends ListPage<T> {
  /** The serialized key, to tell the rows from those of other filters. */
  of: string
  readAt: string
}

/** A list that is read in pages, as the table shows it. */
export interface ListState<T> {
  /** Undefined until the first answer. */
  rows: T[] | undefined
  /** The rows still belong to the filters from before; the new ones are on their way. */
  isOld: boolean
  /** The controller has older rows than these. */
  hasMore: boolean
  /** The last read failed. The rows, if any, are from `readAt`. */
  error: Error | undefined
  readAt: string | null
  retry: () => void
  /** Loads older rows. Answers with the ID of the first of them. */
  loadMore: () => Promise<string | null>
  more: "idle" | "loading" | "failed"
}

export interface ListSource<T> {
  /** Of the SWR key. The live feed refreshes what begins with `events`, `mitigations` and `signal-groups`. */
  name: string
  read: (page: { limit: number; cursor?: string }) => Promise<ListPage<T>>
  idOf: (row: T) => string
  /** The time that orders the list, newest first. */
  timeOf: (row: T) => string
  /** Milliseconds between two reads, for a list that is costly to search. */
  interval?: number
  /** Older rows can change too, so all that are loaded are read again and not only the newest. */
  isChanging?: boolean
}

/** An unchanged row keeps its object, so that it is not drawn again. */
function keepRows<T extends object>(rows: T[], known: T[], idOf: (row: T) => string): T[] {
  const before = new Map(known.map((row) => [idOf(row), row]))

  return rows.map((row) => {
    const last = before.get(idOf(row))

    return last && JSON.stringify(last) === JSON.stringify(row) ? last : row
  })
}

/** The newest rows, and after them the ones that were loaded before. */
export function joinRows<T extends object>(page: ListPage<T>, known: ListPage<T> | undefined, { idOf, timeOf }: Pick<ListSource<T>, "idOf" | "timeOf">): ListPage<T> {
  if (!known) return page
  const rows = keepRows(page.rows, known.rows, idOf)
  const ids = new Set(rows.map(idOf))
  const last = rows.at(-1)

  // With so many new rows that some are on no page, the list begins again.
  if (!page.has_more || !last || !known.rows.some((row) => ids.has(idOf(row)))) return { ...page, rows }
  const end = Date.parse(timeOf(last))
  const older = known.rows.filter((row) => !ids.has(idOf(row)) && Date.parse(timeOf(row)) <= end)
  const start = page.start === undefined ? -Infinity : Date.parse(page.start)
  const left = older.filter((row) => Date.parse(timeOf(row)) >= start)

  if (older.length === 0) return { ...page, rows }

  // Everything after a row that fell out of the time is out of it too.
  return left.length < older.length ? { rows: [...rows, ...left], next_cursor: null, has_more: false } : { rows: [...rows, ...older], next_cursor: known.next_cursor, has_more: known.has_more }
}

/** As many of the newest rows as were loaded before, all from this read. */
async function readAgain<T extends object>({ read, idOf }: ListSource<T>, known: T[]): Promise<ListPage<T>> {
  let page = await read({ limit: Math.min(MOST_ROWS, Math.max(PAGE_ROWS, known.length)) })

  while (page.has_more && page.next_cursor && page.rows.length < known.length) {
    const next = await read({ limit: Math.min(MOST_ROWS, known.length - page.rows.length), cursor: page.next_cursor })

    if (next.rows.length === 0) break
    page = { ...next, rows: [...page.rows, ...next.rows] }
  }

  return { ...page, rows: keepRows(page.rows, known, idOf) }
}

/**
 * A list of the controller, newest first, that is read again while it is open.
 * `query` is what the filters ask for, or null to ask for nothing.
 */
export function useList<T extends object>(source: ListSource<T>, query: object | null): ListState<T> {
  const { cache } = useSWRConfig()
  const key = query === null ? null : [source.name, "list", JSON.stringify(query)]
  const of = unstable_serialize(key)
  const [more, setMore] = useState<{ of: string; state: "loading" | "failed" } | null>(null)

  const { data, error, mutate } = useSWR(key, async (): Promise<Loaded<T>> => {
    // SAFETY: only this hook writes under its key.
    const known = () => cache.get(of)?.data as Loaded<T> | undefined
    const page = source.isChanging ? await readAgain(source, known()?.rows ?? []) : joinRows(await source.read({ limit: PAGE_ROWS }), known(), source)

    return { ...page, of, readAt: new Date(controllerNow()).toISOString() }
  }, { refreshInterval: source.interval ?? REFRESH_INTERVAL, revalidateOnFocus: true, keepPreviousData: true })

  const isOld = data !== undefined && data.of !== of
  // Rows for other filters are no answer to these ones.
  const shown = isOld && error ? undefined : data

  const loadMore = async () => {
    const cursor = data?.next_cursor

    if (!data || isOld || !cursor || more?.state === "loading") return null
    let first: string | null = null
    setMore({ of, state: "loading" })

    try {
      await mutate(async (known) => {
        const page = await source.read({ limit: PAGE_ROWS, cursor })

        if (!known) return known
        const ids = new Set(known.rows.map(source.idOf))
        const rows = page.rows.filter((row) => !ids.has(source.idOf(row)))
        first = rows[0] ? source.idOf(rows[0]) : null

        return { ...known, rows: [...known.rows, ...rows], next_cursor: page.next_cursor, has_more: page.has_more }
      }, { revalidate: false })
      setMore(null)
    } catch {
      setMore({ of, state: "failed" })
    }

    return first
  }

  return {
    rows: shown?.rows, isOld: shown !== undefined && isOld, hasMore: shown?.has_more ?? false, error, readAt: shown?.readAt ?? null,
    retry: () => { void mutate() }, loadMore, more: more?.of === of ? more.state : "idle",
  }
}
