"use client"

import { useEffect, useRef, useState, type ReactNode } from "react"
import { useRouter } from "next/navigation"
import { Autocomplete } from "@base-ui/react/autocomplete"
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { Address } from "@/components/dashboard/rule-parts"
import { useConfigSettings, useEvents, useMitigations } from "@/hooks/use-api"
import { useSingleKeyShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { usePermissions } from "@/hooks/use-permissions"
import { confirmLeave } from "@/hooks/use-unsaved-changes"
import { openAddRule } from "@/lib/add-rule"
import { readBlackholeSettings } from "@/lib/api"
import { formatConfidence } from "@/lib/confidence"
import { ALL_PAGES, LIVE, pagesFor, WALL } from "@/lib/navigation"
import { outcomeOf } from "@/lib/report"
import { ruleAddress } from "@/lib/rule-row"
import { ruleWords } from "@/lib/rule-words"
import { isSearchable, SEARCH_MAX_BYTES } from "@/lib/search-text"

const RESULTS = 5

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
      {end ? <span className="shrink-0 text-xs text-muted-foreground">{end}</span> : null}
    </>
  )
}

const plain = (value: string) => value.replaceAll("_", " ")

function SearchBody({ close, openResult }: { close: () => void; openResult: () => void }) {
  const router = useRouter()
  const permissions = usePermissions()
  const { data: config } = useConfigSettings()
  const canBlackhole = permissions.isAdmin && readBlackholeSettings(config?.settings)?.enabled !== false
  const [singleKeys] = useSingleKeyShortcuts()
  const [typed, setTyped] = useState("")
  const text = typed.trim()
  const asked = usePaused(text)
  const valid = asked !== "" && isSearchable(asked)
  const rules = useMitigations(valid ? { q: asked, limit: RESULTS } : null)
  const reports = useEvents(valid ? { q: asked, limit: RESULTS } : null)
  // Until the answer for this text is here, rows of the last text must not look like it.
  const answered = valid && asked === text

  const goTo = (href: string) => {
    const leaves = confirmLeave(href)

    if (leaves) openResult()
    close()
    if (leaves) router.push(href)
  }

  const words = text.toLowerCase().split(/\s+/)

  const found = (names: string) => {
    const name = names.toLowerCase()

    return words.every((word) => name.includes(word))
  }

  const pages = pagesFor([...ALL_PAGES, LIVE, WALL], permissions).filter((page) => found(`${page.label} ${page.also}`))

  const actions = [
    ...(permissions.canWithdraw ? [{
      id: "add-rule", label: "Add rule", also: "mitigate now create", content: <Line main="Add rule" end={singleKeys ? "n" : null} />,
      open: () => {
        close()
        openAddRule()
      },
    }, {
      id: "custom-rule", label: "Add a custom rule", also: "flowspec create", content: <Line main="Add a custom rule" />,
      open: () => {
        close()
        openAddRule("rule")
      },
    }] : []),
    ...(canBlackhole ? [{
      id: "blackhole", label: "Blackhole an address", also: "rtbh null route", content: <Line main="Blackhole an address" />,
      open: () => {
        close()
        openAddRule("blackhole")
      },
    }] : []),
    {
      id: "active", label: "View active rules", also: "mitigations", content: <Line main="View active rules" />,
      open: () => goTo("/mitigations?status=active"),
    },
  ].filter((action) => found(`${action.label} ${action.also}`))

  const allFor = (name: "rules" | "reports", data: { has_more?: boolean } | undefined, failed: boolean): Result[] => {
    if (failed || !data || data.has_more === false) return []
    const label = `All ${name} for ${asked}`

    return [{
      id: `all-${name}`, label, content: <Line main={label} />,
      open: () => goTo(name === "rules" ? `/mitigations?status=all&q=${encodeURIComponent(asked)}` : `/events?q=${encodeURIComponent(asked)}`),
    }]
  }

  const ruleItems: Result[] = [
    ...(answered ? rules.data?.mitigations ?? [] : []).map((rule) => {
      const target = ruleAddress(rule)

      return {
        id: rule.mitigation_id,
        label: `${target} ${rule.status}`,
        content: <Line main={<Address>{target}</Address>} detail={`${ruleWords(rule)}${rule.customer_id ? `, ${rule.customer_id}` : ""}`} end={rules.isOld ? "out of date" : rule.status} />,
        open: () => goTo(`/mitigations/${rule.mitigation_id}`),
      }
    }),
    ...(answered ? allFor("rules", rules.data, rules.error !== undefined) : []),
  ]
  const reportItems: Result[] = [
    ...(answered ? reports.data?.events ?? [] : []).map((report) => ({
      id: report.event_id,
      label: report.victim_ip,
      content: <Line main={<Address>{report.victim_ip}</Address>} detail={`${plain(report.vector)}, ${report.source}, ${outcomeOf(report).label.toLowerCase()}`} end={<>Confidence <span>{formatConfidence(report.confidence)}</span></>} />,
      open: () => goTo(`/events?id=${encodeURIComponent(report.event_id)}`),
    })),
    ...(answered ? allFor("reports", reports.data, reports.error !== undefined) : []),
  ]

  // Append late results below the marked line, whichever request finishes first.
  const [reportsFirstFor, setReportsFirstFor] = useState<string | null>(null)
  const reportsFirst = reportItems.length > 0 && (!ruleItems.length || reportsFirstFor === asked)

  if (reportsFirstFor !== (reportsFirst ? asked : null)) setReportsFirstFor(reportsFirst ? asked : null)

  const ruleGroup = { value: "Rules", items: ruleItems }
  const reportGroup = { value: "Reports", items: reportItems }
  const groups: ResultGroup[] = [
    {
      value: "Pages",
      items: pages.map(({ href, label, key }) => ({ id: href, label, content: <Line main={label} end={singleKeys && key ? `g ${key}` : null} />, open: () => goTo(href) })),
    },
    { value: "Actions", items: actions },
    {
      value: "Address",
      items: isAddress(text) ? [{
        id: "address", label: `Everything about ${text}`, content: <Line main={`Everything about ${text}`} />,
        open: () => goTo(`/ip-history?ip=${encodeURIComponent(text)}`),
      }] : [],
    },
    reportsFirst ? reportGroup : ruleGroup,
    reportsFirst ? ruleGroup : reportGroup,
  ].filter((group) => group.items.length > 0)

  const failed = answered ? [...(rules.error ? ["Rules"] : []), ...(reports.error ? ["Reports"] : [])] : []
  const waiting = text !== "" && isSearchable(text) && (!answered || rules.isLoading || reports.isLoading)

  const status = text !== "" && !isSearchable(text) ? "This text is too long to search for."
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
        maxLength={SEARCH_MAX_BYTES}
        className="h-12 w-full shrink-0 border-b bg-transparent pr-14 pl-4 text-base outline-hidden placeholder:text-muted-foreground"
      />
      <Autocomplete.Status className="px-4 text-muted-foreground not-empty:pt-4">{status}</Autocomplete.Status>
      <Autocomplete.List className="min-h-0 flex-1 overflow-y-auto p-2 pt-0">
        {(group: ResultGroup) => (
          <Autocomplete.Group key={group.value} items={group.items}>
            <Autocomplete.GroupLabel className="px-2 pt-3 pb-1 text-xs text-muted-foreground">{group.value}</Autocomplete.GroupLabel>
            <Autocomplete.Collection>
              {(item: Result) => (
                <Autocomplete.Item
                  key={item.id}
                  value={item}
                  onClick={item.open}
                  className="flex min-h-9 cursor-pointer scroll-my-2 items-center justify-between gap-4 rounded-md px-2 py-1.5 data-highlighted:bg-accent max-md:min-h-11"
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
  /** Where focus goes when a result opens a page, since the place it was opened from may be gone. */
  returnFocus?: () => HTMLElement | null
}

/** Finds pages, actions, addresses, rules and reports. It loads nothing while closed. */
export function Search({ open, onOpenChange, returnFocus }: SearchProps) {
  const popup = useRef<HTMLDivElement>(null)
  const [resultOpened, setResultOpened] = useState(false)

  useEffect(() => {
    if (open) setResultOpened(false)
  }, [open])

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        ref={popup}
        aria-describedby={undefined}
        initialFocus={() => popup.current?.querySelector("input") ?? true}
        finalFocus={resultOpened ? () => returnFocus?.() ?? true : true}
        className="top-[10dvh] flex max-h-[80dvh] translate-y-0 flex-col gap-0 overflow-hidden p-0 max-md:p-0"
      >
        <DialogTitle className="sr-only">Search</DialogTitle>
        <SearchBody close={() => onOpenChange(false)} openResult={() => setResultOpened(true)} />
      </DialogContent>
    </Dialog>
  )
}
