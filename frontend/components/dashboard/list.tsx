"use client"

import { memo, useEffect, useEffectEvent, useId, useMemo, useRef, useState, type ReactNode } from "react"
import { Download, Inbox, LoaderCircle, Search, SearchX, TriangleAlert, X } from "lucide-react"
import { elementOf } from "@/components/dashboard/details"
import { StaleState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Skeleton } from "@/components/ui/skeleton"
import { toast } from "@/components/ui/toast"
import type { ListState } from "@/hooks/use-list"
import { apiErrorMessage } from "@/lib/api"
import { controllerNow } from "@/lib/controller-clock"
import { downloadCsv } from "@/lib/csv"
import { SEARCH_MAX_BYTES, searchProblem } from "@/lib/search-text"
import { cn } from "@/lib/utils"

// How every list page looks: one row of filters, and one card with the rows.

/* The filters ---------------------------------------------------------------- */

/** One row; on a phone the search is above the others. `onClear` is given while a filter is set. */
export function Filters({ onClear, children }: { onClear: (() => void) | null; children: ReactNode }) {
  return (
    <div role="search" aria-label="Filters" className="grid grid-cols-2 gap-2 @max-3xs:grid-cols-1 sm:flex sm:flex-wrap sm:items-start">
      {children}
      {onClear ? <Button variant="ghost" onClick={onClear} className="justify-self-start text-muted-foreground"><X aria-hidden="true" />Clear filters</Button> : null}
    </div>
  )
}

/** The controller is asked after a pause in typing, and at once on Enter. */
const PAUSE_MS = 300

interface TextFilterProps {
  label: string
  placeholder: string
  value: string
  /** `isStep` is false while the same word is still being changed. */
  onChange: (value: string, isStep: boolean) => void
  /** For the question that the page is about. */
  isWide?: boolean
}

export function TextFilter({ label, placeholder, value, onChange, isWide = false }: TextFilterProps) {
  const [text, setText] = useState(value)
  const [last, setLast] = useState({ value, sent: value })
  const isTyping = useRef(false)
  const note = useId()
  // As it is in the address until it is edited, because that is what the list was asked for.
  const wanted = text === value ? value : text.trim()
  const problem = searchProblem(wanted)
  const isValid = problem === null

  // Changed from elsewhere, such as by Back; an answer to what was typed here changes nothing.
  if (last.value !== value) {
    setLast({ value, sent: value })

    if (value !== last.sent) setText(value)
  }

  const send = () => {
    if (!isValid || wanted === value) return
    setLast({ value: last.value, sent: wanted })
    onChange(wanted, !isTyping.current)
    isTyping.current = true
  }

  const sendLater = useEffectEvent(send)

  useEffect(() => {
    const timer = setTimeout(() => sendLater(), PAUSE_MS)

    return () => clearTimeout(timer)
  }, [text])

  return (
    <div className={cn("col-span-full sm:w-40 sm:grow", isWide ? "sm:max-w-96" : "sm:max-w-72")}>
      <div className="relative">
        <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          type="search"
          aria-label={label}
          placeholder={placeholder}
          value={text}
          maxLength={SEARCH_MAX_BYTES}
          aria-invalid={!isValid || undefined}
          aria-describedby={isValid ? undefined : note}
          onChange={(event) => setText(event.target.value)}
          onKeyDown={(event) => { if (event.key === "Enter") send() }}
          onBlur={() => { isTyping.current = false }}
          spellCheck={false}
          autoComplete="off"
          className="pl-9 [&::-webkit-search-cancel-button]:hidden"
        />
      </div>
      {isValid ? null : <p id={note} role="alert" className="pt-1.5 text-destructive">{problem} {text === value ? "So nothing is shown." : "The list shows the search before it."}</p>}
    </div>
  )
}

export interface Option {
  value: string
  label: string
}

/** `options` begins with the one that filters nothing. A value from a link that is not among them is added. `rest` says why others are not there, and `isWide` makes room for long ones. */
export function SelectFilter({ label, value, options, rest, isWide = false, onChange }: { label: string; value: string; options: Option[]; rest?: string; isWide?: boolean; onChange: (value: string) => void }) {
  const all = options.some((option) => option.value === value) ? options : [...options, { value, label: value }]

  return (
    <NativeSelect aria-label={label} value={value} onChange={(event) => onChange(event.target.value)} className={cn("w-full", isWide ? "max-sm:col-span-full sm:w-64" : "sm:w-35 @5xl:w-42")}>
      {all.map((option) => <NativeSelectOption key={option.value} value={option.value}>{option.label}</NativeSelectOption>)}
      {rest ? <NativeSelectOption disabled>{rest}</NativeSelectOption> : null}
    </NativeSelect>
  )
}

const HOUR_MS = 3_600_000

const SINCE = new Map([["1h", ["Last hour", HOUR_MS]], ["24h", ["Last 24 hours", 24 * HOUR_MS]], ["7d", ["Last 7 days", 168 * HOUR_MS]], ["30d", ["Last 30 days", 720 * HOUR_MS]]] as const)

export const SINCE_OPTIONS: Option[] = [{ value: "", label: "Any time" }, ...Array.from(SINCE, ([value, [label]]) => ({ value, label }))]

/** The time of a `since` filter now, or undefined for any time. */
export function sinceTime(since: string): string | undefined {
  // SAFETY: a key that is not in the map finds nothing.
  const found = SINCE.get(since as "1h")

  return found && new Date(controllerNow() - found[1]).toISOString()
}

export function SinceFilter({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return <SelectFilter label="Time" value={value} options={SINCE_OPTIONS} onChange={onChange} />
}

/** A filter that comes from a link or from the details, and can only be taken away. */
export function FilterChip({ label, value, onRemove }: { label: string; value: string; onRemove: () => void }) {
  return (
    <span className="col-span-full inline-flex min-h-9 max-w-full items-center justify-self-start rounded-lg bg-secondary pl-3 max-md:min-h-10">
      <span className="shrink-0 text-muted-foreground">{label}&nbsp;</span>
      <span className="truncate" title={value}>{value}</span>
      <button type="button" onClick={onRemove} aria-label={`Remove the filter ${label} ${value}`} className="inline-flex size-9 shrink-0 items-center justify-center rounded-lg text-muted-foreground hover:text-foreground"><X aria-hidden="true" className="size-3.5" /></button>
    </span>
  )
}

interface ExportButtonProps {
  /** Of the file; the day is added. */
  name: string
  headers: string[]
  /** Every row that matches the filters, not only the loaded ones. */
  read: () => Promise<string[][]>
  isEmpty: boolean
}

export function ExportButton({ name, headers, read, isEmpty }: ExportButtonProps) {
  const [isReading, setIsReading] = useState(false)

  const save = async () => {
    if (isReading) return
    setIsReading(true)

    try {
      downloadCsv(`${name}-${new Date().toISOString().slice(0, 10)}.csv`, headers, await read())
    } catch (error) {
      toast.error("The export failed. No file was downloaded.", { description: error instanceof Error ? apiErrorMessage(error) : undefined, subject: "export" })
    } finally {
      setIsReading(false)
    }
  }

  return (
    <>
      <Button variant="outline" size="sm" onClick={() => { void save() }} disabled={isEmpty && !isReading} aria-disabled={isReading || undefined} className="max-md:w-9 max-md:px-0" title="Everything that matches the filters. Times are in UTC.">
        {isReading ? <LoaderCircle aria-hidden="true" className="animate-spin motion-reduce:animate-none" /> : <Download aria-hidden="true" />}<span className="max-md:sr-only">Export CSV</span>
      </Button>
      <span role="status" className="sr-only">{isReading ? "Reading everything that matches…" : ""}</span>
    </>
  )
}

/* The rows ------------------------------------------------------------------- */

/** A name that a detector or a person chose: one line, whatever it has in it, and in full on hover. */
export function Name({ children, className }: { children: string; className?: string }) {
  return <bdi title={children} className={cn("block truncate", className)}>{children}</bdi>
}

interface ItemRowProps {
  id: string
  /** Names it, and opens its details. */
  name: ReactNode
  /** The quiet second line. */
  below?: ReactNode
  /** The grid of a list that has room for columns. */
  columns: string
  isSelected: boolean
  onSelect: (id: string) => void
  /** The other cells. */
  children: ReactNode
}

/** One line of a list that is not about time. On a narrow list two columns are left. */
export function ItemRow({ id, name, below, columns, isSelected, onSelect, children }: ItemRowProps) {
  return (
    <li className="border-t first:border-t-0">
      <div
        onClick={() => onSelect(id)}
        className={cn("grid min-h-14 cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 px-4 py-2.5 @max-3xs:grid-cols-1 @max-3xs:px-2.5", columns, isSelected ? "bg-foreground/5" : "hover:bg-foreground/3")}
      >
        <span className="min-w-0">
          <button type="button" data-item={id} aria-current={isSelected || undefined} className="block max-w-full rounded-sm py-0.5 text-left font-medium">{name}</button>
          <span className="flex min-w-0 items-center gap-2 text-[0.8125rem] text-muted-foreground @max-2xl:mb-0.5">{below}</span>
        </span>
        {children}
      </div>
    </li>
  )
}

export interface Column<T> {
  label: string
  cell: (row: T) => ReactNode
  /** For the header and the cells. Hide what a narrow table has no room for with `@max-2xl:hidden` and wider. */
  className?: string
  /** The one that names the row and opens its details. On a narrow table it takes the whole width. */
  isMain?: boolean
  /** What tells the row from others with the same name, for a screen reader. The time is added. */
  says?: (row: T) => string
  /** What stands behind the name, outside of the button. */
  after?: (row: T) => ReactNode
  /** The second line of a narrow table, for what its other columns say. The time stands at its end. */
  below?: (row: T) => ReactNode
}

/** The boxes to pick several rows for one action. Give functions that stay the same. */
export interface Picking<T> {
  picked: ReadonlySet<string>
  canPick: (row: T) => boolean
  onPick: (ids: string[], isPicked: boolean) => void
  /** "Select the rule for 203.0.113.10" */
  label: (row: T) => string
  allLabel: string
}

interface RowProps<T> extends Partial<Pick<Picking<T>, "onPick" | "label">> {
  row: T
  id: string
  columns: Column<T>[]
  at: string
  isSelected: boolean
  onSelect: (id: string) => void
  /** Null for a row that cannot be picked. */
  isPicked: boolean | null
  /** `at` is when it ends. */
  isByEnd: boolean
}

function Row<T>({ row, id, columns, at, isByEnd, isSelected, onSelect, isPicked, onPick, label: nameOf }: RowProps<T>) {
  const { formatTime } = useTimeFormat()

  return (
    <tr onClick={() => onSelect(id)} className={cn("h-12 cursor-pointer border-t hover:bg-foreground/3 @max-2xl:h-16", (isSelected || isPicked) && "bg-foreground/5 hover:bg-foreground/5")}>
      {onPick && nameOf ? <td className="w-10 pl-4 @max-3xs:w-6.5 @max-3xs:pl-2.5" onClick={(event) => event.stopPropagation()}>{isPicked === null ? null : <Checkbox checked={isPicked} onCheckedChange={(next) => onPick([id], next)} aria-label={nameOf(row)} className="block" />}</td> : null}
      {columns.map(({ label, cell, className, isMain, says, after, below }) => (isMain ? (
        <td key={label} className={cn("max-w-0 min-w-0 px-4 @max-2xl:py-2", onPick ? "@max-3xs:px-2" : "@max-3xs:px-2.5", className)}>
          <span className="flex min-w-0 items-center gap-2.5 @max-3xs:flex-wrap @max-3xs:gap-y-0">
            <button type="button" data-item={id} aria-current={isSelected || undefined} className="max-w-full shrink-0 truncate rounded-sm py-0.5 text-left">{cell(row)}<span className="sr-only">, {says ? `${says(row)}, ` : null}{isByEnd ? "ends " : null}{formatTime(at)}</span></button>
            {after?.(row)}
          </span>
          <span className="mt-0.5 flex min-w-0 items-center gap-2 text-xs text-muted-foreground @max-3xs:flex-wrap @2xl:hidden">{below?.(row)}<span className="ml-auto shrink-0"><DayTime at={at} /></span></span>
        </td>
      ) : <td key={label} className={cn("px-4 @max-2xl:hidden", className)}>{cell(row)}</td>))}
      <td className="w-28 px-4 text-right @max-2xl:hidden"><DayTime at={at} /></td>
    </tr>
  )
}

// SAFETY: `memo` keeps the props but loses the type parameter.
const MemoRow = memo(Row) as typeof Row

/** The rows of one day, which are next to each other. The first ones need no heading while they are from today. */
function useDays<T>(rows: T[], timeOf: (row: T) => string): { key: string; label: string | null; rows: T[] }[] {
  const { dateKey } = useTimeFormat()

  return useMemo(() => {
    const now = controllerNow()
    const today = dateKey(now)
    const yesterday = dateKey(now - 24 * HOUR_MS)

    return Array.from(Map.groupBy(rows, (row) => dateKey(timeOf(row))), ([key, day], index) => {
      // "2026-Dec-04"
      const [year, month, date] = key.split("-")

      return { key, rows: day, label: key === today ? (index === 0 ? null : "Today") : key === yesterday ? "Yesterday" : `${Number(date)} ${month}${today.startsWith(year) ? "" : ` ${year}`}` }
    })
  }, [rows, timeOf, dateKey])
}

/** The time of a row on its day; the heading above has the day. */
function DayTime({ at }: { at: string }) {
  const { formatClock, formatTime } = useTimeFormat()

  return <time dateTime={at} title={formatTime(at)} className="whitespace-nowrap text-muted-foreground tabular-nums">{formatClock(Date.parse(at)).slice(0, 8)}</time>
}

/** In the place of the rows. */
function Message({ icon: Icon, isFailure = false, title, children, action }: { icon: typeof Inbox; isFailure?: boolean; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div role={isFailure ? "alert" : undefined} className="flex min-h-72 flex-col items-center justify-center px-6 py-10 text-center text-balance">
      <Icon aria-hidden="true" className={cn("size-5", isFailure ? "text-destructive" : "text-muted-foreground")} />
      <p className="mt-3 font-medium">{title}</p>
      {children ? <p className="mt-1 max-w-[56ch] text-muted-foreground first-letter:uppercase">{children}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  )
}

/** In the place of the rows when the address asks for something that no list can show. */
export function Refusal({ children, onClear }: { children: string; onClear: () => void }) {
  return <Message icon={SearchX} title="Nothing is shown for these filters" action={<Button variant="outline" size="sm" onClick={onClear}>Clear filters</Button>}>{children}</Message>
}

export interface ListProps<T extends object> {
  /** "reports": what the rows are, in the plural. */
  name: string
  list: ListState<T>
  columns: Column<T>[]
  idOf: (row: T) => string
  timeOf: (row: T) => string
  selected: string | null
  onSelect: (id: string) => void
  /** Of the filters in the address. */
  refusal: string | null
  /** The rows are sorted by when they end, the next one first. `timeOf` is that time then. */
  isByEnd?: boolean
  /** Clears the filters, or null when none is set. */
  onClear: (() => void) | null
  /** Nothing exists and no filter is set. */
  empty: { title: string; detail: string; action?: ReactNode }
  /** Why the rows could not be read. */
  failure: (error: Error) => string
  /** Where the older rows are when the list is full. */
  elsewhere?: string
  /** What the list leaves out besides older rows. */
  note?: ReactNode
  picking?: Picking<T>
}

/** How much of everything the rows are. Only an answer that had more says for certain that there is more. */
function extentWords(name: string, count: number, { hasMore, isFull }: Pick<ListState<never>, "hasMore" | "isFull">, { isFiltered, isByEnd, elsewhere }: { isFiltered: boolean; isByEnd: boolean; elsewhere: string }): string {
  if (!hasMore) return count === 1 ? "Only this one." : `All ${count.toLocaleString("en-US")} ${name}${isFiltered ? " that match" : ""}.`

  return `The ${isByEnd ? "next" : "newest"} ${count.toLocaleString("en-US")} ${name}${isByEnd ? " to end" : ""}. There ${hasMore === "maybe" ? "can be" : "are"} ${isByEnd ? "later" : "older"} ones${isFull ? `, which this list cannot show. ${elsewhere}` : "."}`
}

/**
 * The columns that are given, and the time as the last one. The rows, and what stands in their place: loading, nothing there, nothing for
 * these filters, not readable. Rows that could not be read again stay, and say so.
 */
export function List<T extends object>({ name, list, columns, idOf, timeOf, selected, onSelect, refusal, isByEnd = false, onClear, empty, failure, elsewhere = "A filter can find them.", note, picking: offered }: ListProps<T>) {
  const { isOld, hasMore, isFull, error, isStale, readAt, retry, loadMore, more } = list
  // That there was nothing for the filters from before says nothing about these ones.
  const rows = isOld && list.rows?.length === 0 ? undefined : list.rows
  const days = useDays(rows ?? NOTHING, timeOf)
  const { timeZone } = useTimeFormat()
  const pickable = offered ? (rows ?? []).filter(offered.canPick).map(idOf) : []
  const picking = pickable.length > 0 ? offered : undefined

  const loadAndGoOn = async (button: HTMLElement) => {
    const first = await loadMore()
    const { activeElement: focused } = document

    // Goes on where the button was, which is gone after the last rows, but not when somebody already went elsewhere.
    if (first && (focused === button || focused === document.body)) requestAnimationFrame(() => elementOf(first)?.focus({ preventScroll: true }))
  }

  if (refusal !== null && onClear) return <Card className="gap-0 py-0"><Refusal onClear={onClear}>{refusal}</Refusal></Card>

  return (
    <Card role="region" aria-label={name[0].toUpperCase() + name.slice(1)} aria-busy={isOld || undefined} className="@container gap-0 py-0">
      {isStale && rows ? <div className="border-b px-4"><StaleState title={`The ${name} could not be read again.`} readAt={readAt} onRetry={retry} /></div> : null}
      {!rows ? (error ? (
        <Message icon={TriangleAlert} isFailure title={`The ${name} could not be loaded`} action={<Button variant="outline" size="sm" onClick={retry}>Retry</Button>}>{failure(error)}</Message>
      ) : (
        <div role="status" aria-label={`Loading ${name}`} className="[animation:appear_0s_300ms_both]">
          {[0, 1, 2, 3, 4, 5, 6, 7].map((line) => <div key={line} className="flex h-12 items-center px-4 not-first:border-t"><Skeleton className="h-4 w-full" /></div>)}
        </div>
      )) : rows.length === 0 ? (isStale ? (
        <Message icon={Inbox} title={`No ${name} when they were last read`} action={onClear ? <Button variant="outline" size="sm" onClick={onClear}>Clear filters</Button> : null}>There can be some by now.</Message>
      ) : onClear ? (
        <Message icon={SearchX} title={`No ${name} match these filters`} action={<Button variant="outline" size="sm" onClick={onClear}>Clear filters</Button>}>There may be others outside of them.</Message>
      ) : (
        <Message icon={Inbox} title={empty.title} action={empty.action}>{empty.detail}</Message>
      )) : (
        <table inert={isOld} className={cn("w-full transition-opacity", isOld && "opacity-60")}>
          <thead>
            <tr className="h-9 bg-muted/40 text-xs text-muted-foreground @max-2xl:sr-only">
              {picking ? <th scope="col" className="w-10 pl-4 @max-3xs:w-6.5"><span className="sr-only @2xl:hidden">Pick</span><Checkbox checked={pickable.every((id) => picking.picked.has(id))} indeterminate={pickable.some((id) => picking.picked.has(id)) && !pickable.every((id) => picking.picked.has(id))} onCheckedChange={(next) => picking.onPick(pickable, next)} aria-label={picking.allLabel} className="block @max-2xl:hidden" /></th> : null}
              {columns.map(({ label, className, isMain }) => <th key={label} scope="col" className={cn("px-4 text-left font-normal whitespace-nowrap", !isMain && "@max-2xl:hidden", className)}>{label}</th>)}
              <th scope="col" aria-sort={isByEnd ? "ascending" : "descending"} className="w-28 px-4 text-right font-normal whitespace-nowrap @max-2xl:hidden">{isByEnd ? "Ends" : "Time"} ({timeZone === "UTC" ? "UTC" : "local"})</th>
            </tr>
          </thead>
          {days.map((day, index) => (
            <tbody key={day.key} className={cn(index === 0 && "@max-2xl:[&>tr:first-child]:border-t-0")}>
              {day.label ? <tr className="border-t"><th scope="rowgroup" colSpan={columns.length + (picking ? 2 : 1)} className="h-9 px-4 pt-1 text-left text-xs font-medium">{day.label}</th></tr> : null}
              {day.rows.map((row) => <MemoRow key={idOf(row)} row={row} id={idOf(row)} columns={columns} at={timeOf(row)} isByEnd={isByEnd} isSelected={idOf(row) === selected} onSelect={onSelect} isPicked={picking?.canPick(row) ? picking.picked.has(idOf(row)) : null} onPick={picking?.onPick} label={picking?.label} />)}
            </tbody>
          ))}
        </table>
      )}
      {rows && (rows.length > 0 || note) ? (
        <div className="flex min-h-13 flex-wrap items-center justify-between gap-x-6 gap-y-2 border-t px-4 py-2 text-muted-foreground">
          <p className="text-pretty">
            {rows.length > 0 ? <span role="status" className="tabular-nums">{isOld ? "Loading what matches the filters now…" : extentWords(name, rows.length, list, { isFiltered: onClear !== null, isByEnd, elsewhere })}</span> : null}{" "}{note}
            {more === "failed" ? <span role="alert" className="block text-destructive">The {isByEnd ? "later" : "older"} {name} could not be loaded. Try again.</span> : null}
          </p>
          {hasMore && !isFull ? <Button variant="outline" size="sm" disabled={isOld} aria-disabled={more === "loading" || undefined} onClick={(event) => { void loadAndGoOn(event.currentTarget) }}>{more === "loading" ? <LoaderCircle aria-hidden="true" className="animate-spin motion-reduce:animate-none" /> : null}Load more</Button> : null}
        </div>
      ) : null}
    </Card>
  )
}

const NOTHING: never[] = []
