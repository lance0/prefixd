"use client"

import { useEffect, useRef, useState, type ReactNode } from "react"
import { useRouter } from "next/navigation"
import { Autocomplete } from "@base-ui/react/autocomplete"
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { useEvents, useMitigations } from "@/hooks/use-api"
import { usePermissions } from "@/hooks/use-permissions"
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { openAddRule } from "@/lib/add-rule"
import { formatConfidence } from "@/lib/confidence"
import { ALL_PAGES, pagesFor } from "@/lib/navigation"
import { ruleWords } from "@/lib/rule-words"

const RESULTS = 5

/** The controller refuses a longer search. */
const MAX_BYTES = 256

/** Waits for a pause in typing before it asks the controller. */
const PAUSE_MS = 200

interface Result {
  id: string
  label: string
  content: ReactNode
  open: () => void
}

interface ResultGroup {
  value: string
  items: Result[]
}

function searchable(text: string): boolean {
  return text !== "" && !text.includes("\0") && new TextEncoder().encode(text).length <= MAX_BYTES
}

function isAddress(text: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return text.split(".").every((part) => Number(part) <= 255)

  return text.includes(":") && URL.canParse(`http://[${text}]`)
}

/** What was typed, once typing has paused. */
function usePaused(text: string): string {
  const [paused, setPaused] = useState(text)

  useEffect(() => {
    const timer = setTimeout(() => setPaused(text), PAUSE_MS)

    return () => clearTimeout(timer)
  }, [text])

  return paused
}

function Line({ main, detail, end }: { main: ReactNode; detail?: ReactNode; end?: ReactNode }) {
  return (
    <>
      <span className="min-w-0 wrap-anywhere">{main}{detail ? <span className="text-muted-foreground"> {detail}</span> : null}</span>
      {end ? <span className="shrink-0 text-sm text-muted-foreground">{end}</span> : null}
    </>
  )
}

const plain = (value: string) => value.replaceAll("_", " ")

function SearchBody({ close }: { close: () => void }) {
  const router = useRouter()
  const permissions = usePermissions()
  const [typed, setTyped] = useState("")
  const text = typed.trim()
  const asked = usePaused(text)
  const valid = searchable(asked)
  const rules = useMitigations(valid ? { q: asked, limit: RESULTS } : null)
  const reports = useEvents(valid ? { q: asked, limit: RESULTS } : null)
  // Until the answer for this text is here, rows of the last text must not look like it.
  const answered = valid && asked === text

  const goTo = (href: string) => {
    close()

    if (confirmLeave(href)) router.push(href)
  }

  const words = text.toLowerCase().split(/\s+/)

  const found = (names: string) => {
    const name = names.toLowerCase()

    return words.every((word) => name.includes(word))
  }

  const pages = pagesFor(ALL_PAGES, permissions).filter((page) => found(`${page.label} ${page.also}`))

  const actions = [
    ...(permissions.canWithdraw ? [{
      id: "add-rule", label: "Add rule", also: "mitigate now create", content: <Line main="Add rule" end="n" />,
      open: () => {
        close()
        openAddRule()
      },
    }] : []),
    {
      id: "active", label: "View active rules", also: "mitigations", content: <Line main="View active rules" />,
      open: () => goTo("/mitigations?status=active"),
    },
  ].filter((action) => found(`${action.label} ${action.also}`))

  // What the controller finds comes last: it arrives late and must not move the marked line.
  const groups: ResultGroup[] = [
    {
      value: "Pages",
      items: pages.map(({ href, label, key }) => ({ id: href, label, content: <Line main={label} end={key ? `g ${key}` : null} />, open: () => goTo(href) })),
    },
    { value: "Actions", items: actions },
    {
      value: "Address",
      items: isAddress(text) ? [{
        id: "address", label: `Everything about ${text}`, content: <Line main={`Everything about ${text}`} />,
        open: () => goTo(`/ip-history?ip=${encodeURIComponent(text)}`),
      }] : [],
    },
    {
      value: "Rules",
      items: (answered ? rules.data?.mitigations ?? [] : []).map((rule) => ({
        id: rule.mitigation_id,
        label: `${rule.victim_ip} ${rule.status}`,
        content: <Line main={rule.victim_ip} detail={`${ruleWords(rule)}${rule.customer_id ? `, ${rule.customer_id}` : ""}`} end={rule.status} />,
        open: () => goTo(`/mitigations/${rule.mitigation_id}`),
      })),
    },
    {
      value: "Reports",
      items: (answered ? reports.data?.events ?? [] : []).map((report) => ({
        id: report.event_id,
        label: report.victim_ip,
        content: <Line main={report.victim_ip} detail={`${plain(report.vector)}, ${report.source}`} end={<>Confidence <span>{formatConfidence(report.confidence)}</span></>} />,
        open: () => goTo(`/events?id=${encodeURIComponent(report.event_id)}`),
      })),
    },
  ].filter((group) => group.items.length > 0)

  const failed = answered ? [...(rules.error ? ["Rules"] : []), ...(reports.error ? ["Reports"] : [])] : []
  const waiting = text !== "" && searchable(text) && (!answered || rules.isLoading || reports.isLoading)

  const status = text !== "" && !searchable(text) ? "This text is too long to search for."
    : failed.length > 0 ? `${failed.join(" and ")} could not be searched. There may be matches.`
      : waiting ? "Searching…"
        : text !== "" && groups.length === 0 ? "Nothing found." : ""

  return (
    <Autocomplete.Root
      inline
      open
      items={groups}
      filter={null}
      autoHighlight="always"
      keepHighlight
      value={typed}
      // The dialog closes with the choice, so what was chosen need not appear in the field.
      onValueChange={(value, { reason }) => { if (reason !== "item-press") setTyped(value) }}
      itemToStringValue={(item: Result) => item.label}
    >
      <Autocomplete.Input
        aria-label="Search"
        placeholder="Address, rule, report or page"
        maxLength={MAX_BYTES}
        className="h-14 w-full shrink-0 border-b bg-transparent pr-14 pl-6 outline-hidden placeholder:text-muted-foreground max-md:pl-4"
      />
      <Autocomplete.Status className="px-6 text-sm text-muted-foreground not-empty:pt-4 max-md:px-4">{status}</Autocomplete.Status>
      <Autocomplete.List className="min-h-0 flex-1 overflow-y-auto pb-2">
        {(group: ResultGroup) => (
          <Autocomplete.Group key={group.value} items={group.items}>
            <Autocomplete.GroupLabel className="px-6 pt-4 pb-1 text-sm text-muted-foreground max-md:px-4">{group.value}</Autocomplete.GroupLabel>
            <Autocomplete.Collection>
              {(item: Result) => (
                <Autocomplete.Item
                  key={item.id}
                  value={item}
                  onClick={item.open}
                  className="flex min-h-10 cursor-pointer scroll-my-2 items-center justify-between gap-4 px-6 py-2 data-highlighted:bg-muted dark:data-highlighted:bg-border max-md:min-h-11 max-md:px-4"
                >
                  {item.content}
                </Autocomplete.Item>
              )}
            </Autocomplete.Collection>
          </Autocomplete.Group>
        )}
      </Autocomplete.List>
    </Autocomplete.Root>
  )
}

interface SearchProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Finds pages, actions, addresses, rules and reports. It loads nothing while closed. */
export function Search({ open, onOpenChange }: SearchProps) {
  const popup = useRef<HTMLDivElement>(null)

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        ref={popup}
        aria-describedby={undefined}
        initialFocus={() => popup.current?.querySelector("input") ?? true}
        className="top-[10dvh] flex max-h-[80dvh] translate-y-0 flex-col gap-0 overflow-hidden p-0 max-md:p-0"
      >
        <DialogTitle className="sr-only">Search</DialogTitle>
        <SearchBody close={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  )
}
