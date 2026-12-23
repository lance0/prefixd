"use client"

import type { ReactNode } from "react"
import { ArrowRight, Eye, FlaskConical } from "lucide-react"
import { WithDetails } from "@/components/dashboard/details"
import { Name } from "@/components/dashboard/list"
import { NoPlaybookPanel, PlaybookPanel } from "@/components/dashboard/playbook-panel"
import { PlaybookTestPanel, type PlaybookTest, type TestOpener } from "@/components/dashboard/playbook-test"
import { EmptyState } from "@/components/dashboard/states"
import { useTimeFormat } from "@/components/time-zone-provider"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { useNames } from "@/hooks/use-overview"
import { useUrlFilters } from "@/hooks/use-url-filters"
import type { ConfigPlaybook, ConfigPlaybooksResponse } from "@/lib/api"
import { playbookMode, samePlaybook } from "@/lib/playbook-mode"
import { thenWords, whenWords } from "@/lib/playbook-words"
import { cn } from "@/lib/utils"

/** What stands for each playbook in the address: its name, or its place while a draft has no name for it or has it twice. A name can look like a place. */
export function playbookIds(playbooks: ConfigPlaybook[]): string[] {
  const names = playbooks.map(({ name }) => name)

  return names.map((name, index) => {
    if (name && names.indexOf(name) === index) return name
    let place = `#${index + 1}`

    while (names.includes(place)) place = `#${place}`

    return place
  })
}

/** Whether it acts. What only observes stands out, because nothing comes of it. */
function Mode({ isObserving, className }: { isObserving: boolean; className?: string }) {
  return isObserving
    ? <span className={cn("inline-flex items-center gap-1.5 font-medium text-warning", className)}><Eye aria-hidden="true" className="size-3.5 shrink-0" />Observes</span>
    : <span className={cn("text-muted-foreground", className)}>Enforced</span>
}

export function TestButton({ test, from, ...props }: { test: PlaybookTest; from: TestOpener } & Pick<React.ComponentProps<typeof Button>, "size" | "variant" | "children">) {
  return <Button variant="outline" {...props} data-opens={from} aria-expanded={test.openFrom === from} onClick={() => test.setOpenFrom(from)}><FlaskConical aria-hidden="true" />{props.children}</Button>
}

interface PlaybooksViewProps {
  /** The title of the page, with the buttons of this view. */
  header: ReactNode
  playbooks: ConfigPlaybook[]
  /** A key for each playbook that stays with it when the order changes. */
  keys?: string[]
  /** What the controller uses now. */
  loaded: ConfigPlaybooksResponse
  test: PlaybookTest | null
  /** Beside the count, above the list. */
  aside?: ReactNode
  /** Between the title and the list. */
  notices?: ReactNode
  /** For the open playbook, in its details. */
  actions?: (index: number) => ReactNode
  /** The playbook that is edited, below its row. */
  editing?: number
  /** Stands below a row: its form, or why it could not be saved. */
  below?: (index: number) => ReactNode
  /** Below the list. */
  children?: ReactNode
}

/** The playbooks in their order, each as one sentence, with the details of one of them or the test beside it. */
export function PlaybooksView({ header, playbooks, keys, loaded, test, aside, notices, actions, editing, below, children }: PlaybooksViewProps) {
  const { formatMoment } = useTimeFormat()
  const { selected, select } = useUrlFilters(NO_FILTERS)
  const ids = playbookIds(playbooks)
  const openFrom = test?.openFrom ?? null
  const index = selected === null ? -1 : ids.indexOf(selected)
  const observing = playbooks.filter((playbook) => playbookMode(playbook) === "observe").length

  return (
    <WithDetails
      id={openFrom ?? selected}
      onSelect={(id) => { test?.setOpenFrom(null); select(id) }}
      panel={test && openFrom ? (props) => <PlaybookTestPanel {...props} test={test} />
        : selected === null ? null
          : index < 0 ? (props) => <NoPlaybookPanel {...props} name={selected} />
            : (props) => (
              <PlaybookPanel
                {...props}
                playbook={playbooks[index]}
                index={index}
                total={playbooks.length}
                actions={actions?.(index)}
                isDraft={!loaded.playbooks[index] || !samePlaybook(loaded.playbooks[index], playbooks[index])}
                isObserving={loaded.playbooks.some((playbook) => playbook.name === playbooks[index].name && playbookMode(playbook) === "observe")}
              />
            )}
    >
      {header}
      {notices}
      <Card className="gap-0 py-0">
        <div className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b px-4 py-2">
          <p>{`${playbooks.length} ${playbooks.length === 1 ? "playbook" : "playbooks"}`}{observing > 0 ? <span className="text-muted-foreground">, {observing} only {observing === 1 ? "observes" : "observe"}</span> : null}</p>
          {aside}
        </div>
        {playbooks.length === 0
          ? <div className="px-4"><EmptyState title="No playbooks" description="Without one, reports are recorded and no rule is made." /></div>
          : <PlaybookRows playbooks={playbooks} keys={keys ?? ids} ids={ids} selected={openFrom ? null : selected} editing={editing} onSelect={(id) => { test?.setOpenFrom(null); select(id) }} below={below} />}
        <p className="border-t px-4 py-3 text-pretty text-muted-foreground">A report that matches none of them gets no rule. Loaded <time dateTime={loaded.loaded_at}>{formatMoment(loaded.loaded_at)}</time>.</p>
      </Card>
      {children}
    </WithDetails>
  )
}

const NO_FILTERS: readonly never[] = []

interface PlaybookRowsProps extends Pick<PlaybooksViewProps, "playbooks" | "editing" | "below"> {
  keys: string[]
  ids: string[]
  selected: string | null
  onSelect: (id: string) => void
}

const COLUMNS = "@2xl:grid-cols-[1.25rem_minmax(0,1.25fr)_minmax(0,1fr)_5.5rem] @4xl:grid-cols-[1.25rem_minmax(0,1.3fr)_minmax(0,1fr)_minmax(0,.9fr)_5.5rem]"

function PlaybookRows({ playbooks, keys, ids, selected, onSelect, editing, below }: PlaybookRowsProps) {
  const { byId } = useNames()

  return (
    <ol aria-label="Playbooks, in the order they are tried" className="@container">
      {playbooks.map((playbook, index) => {
        const id = ids[index]
        const isEdited = editing === index
        const isObserving = playbookMode(playbook) === "observe"
        const [when, then, name] = [whenWords(playbook.match, byId), thenWords(playbook), playbook.name || "No name"]

        return (
          <li key={keys[index]} className="border-t first:border-t-0">
            <div
              onClick={isEdited ? undefined : () => onSelect(id)}
              className={cn(
                "grid min-h-14 grid-cols-[1.25rem_minmax(0,1fr)] items-center gap-x-4 px-4 py-2.5", COLUMNS,
                isEdited ? "bg-foreground/3" : selected === id ? "cursor-pointer bg-foreground/5" : "cursor-pointer hover:bg-foreground/3",
              )}
            >
              <span aria-hidden="true" className="text-right text-muted-foreground tabular-nums max-@2xl:self-start max-@2xl:pt-0.5">{index + 1}</span>
              <span className="min-w-0">
                {isEdited ? <span className="block truncate py-0.5 font-medium">{when}</span> : (
                  <button type="button" data-item={id} aria-current={selected === id || undefined} className="relative block max-w-full truncate rounded-sm py-0.5 text-left font-medium">
                    {when}<span className="sr-only">. {then}. {name}, {isObserving ? "observes" : "enforced"}</span>
                  </button>
                )}
                <span className="mt-0.5 flex min-w-0 items-center gap-3 text-muted-foreground @2xl:hidden">
                  <span className="truncate">{then}</span>{isObserving ? <Mode isObserving className="ml-auto shrink-0" /> : null}
                </span>
                <Name className="mt-0.5 block font-mono text-xs text-muted-foreground @4xl:hidden">{name}</Name>
              </span>
              <span className="flex min-w-0 items-center gap-2.5 text-muted-foreground @max-2xl:hidden">
                <ArrowRight aria-hidden="true" className="size-3.5 shrink-0" /><span className={cn("truncate", !isObserving && "text-foreground")}>{then}</span>
              </span>
              <Name className="font-mono text-[13px] text-muted-foreground @max-4xl:hidden">{name}</Name>
              <Mode isObserving={isObserving} className="@max-2xl:hidden" />
            </div>
            {below?.(index)}
          </li>
        )
      })}
    </ol>
  )
}
