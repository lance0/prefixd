"use client"

import { useEffect, useRef, useState, type ReactNode } from "react"
import { usePathname, useSearchParams } from "next/navigation"
import { Plus, Search as SearchIcon } from "lucide-react"
import { AddRuleForms } from "@/components/dashboard/add-rule"
import { ControllerStrip } from "@/components/dashboard/controller-strip"
import { LivePanel } from "@/components/dashboard/live-panel"
import { NowProvider, useNowView } from "@/components/dashboard/now-provider"
import { Search } from "@/components/dashboard/search"
import { SectionNav } from "@/components/dashboard/section-nav"
import { ShortcutsDialog } from "@/components/dashboard/shortcuts-dialog"
import { MenuButtons, Sidebar, useCollapsed } from "@/components/dashboard/sidebar"
import { ViewSwitch, WallButton } from "@/components/dashboard/view-switch"
import { Button } from "@/components/ui/button"
import { Kbd } from "@/components/ui/kbd"
import { useKeyboardShortcuts, useSingleKeyShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { addressesInNeed, type InNeed } from "@/hooks/use-now"
import { usePermissions } from "@/hooks/use-permissions"
import { openAddRule } from "@/lib/add-rule"
import { OVERVIEW, placeOf } from "@/lib/navigation"
import { speakerIsSilent } from "@/lib/rule-state"

/** A new item is announced at most this often. */
const ANNOUNCE_EVERY_MS = 10_000

/**
 * "New: 203.0.113.9 needs you." for each address that was not there before. The first list is not
 * news, and neither is the first complete one; it counts once no rule is still being `checked`
 * against the speaker. What was new before that, and still waits for its turn, stays news. While the
 * speaker is `unreadable` or the list is not complete, an address that is missing here has not gone
 * away. The `count` tells two messages with the same text apart.
 */
function useNews(inNeed: InNeed | null | undefined, checked: boolean, unreadable: boolean): { text: string; count: number } {
  const [news, setNews] = useState({ text: "", count: 0 })
  const known = useRef<Set<string> | null>(null)
  const unsaid = useRef<ReadonlySet<string>>(new Set())
  const sawAll = useRef(false)
  const saidAt = useRef(Number.NEGATIVE_INFINITY)
  // Joined, so the same list in a new array changes nothing.
  const list = inNeed ? inNeed.addresses.join("\n") : null
  const isComplete = inNeed?.isComplete ?? false
  const isPartial = unreadable || !isComplete

  useEffect(() => {
    if (list === null) return
    const current = list === "" ? [] : list.split("\n")
    let before = known.current

    if (!before || (isComplete && !sawAll.current)) {
      if (!checked) return
      before = new Set(current.filter((address) => !unsaid.current.has(address)))
      sawAll.current = isComplete
    }

    const old = before
    const added = current.filter((address) => !old.has(address))
    unsaid.current = new Set(added)

    // An address that went away is news when it comes back.
    known.current = isPartial ? old : new Set(current.filter((address) => old.has(address)))

    if (added.length === 0) return

    const say = () => {
      saidAt.current = performance.now()
      known.current = new Set(isPartial ? [...old, ...current] : current)
      unsaid.current = new Set()
      const text = added.length === 1 ? `New: ${added[0]} needs you.` : `New: ${added.length} addresses need you.`
      setNews(({ count }) => ({ text, count: count + 1 }))
    }

    const timer = setTimeout(say, Math.max(0, saidAt.current + ANNOUNCE_EVERY_MS - performance.now()))

    return () => clearTimeout(timer)
  }, [list, checked, isComplete, isPartial])

  return news
}

/** Says what is new to a screen reader. A new element, because the same text in the old one is not read again. */
export function News() {
  const view = useNowView()
  const { context } = view
  const unreadable = context.speakerEvidence.speaker.state === "error" || speakerIsSilent(context)
  const { text, count } = useNews(addressesInNeed(view), view.rules.every(({ state }) => state.id !== "checking"), unreadable)

  return <span role="status" aria-label="News" className="sr-only">{text ? <span key={count}>{text}</span> : null}</span>
}

/** Tells the page how much of the window the bar and its warnings take, for what sticks below them. */
function useBarHeight() {
  const bar = useRef<HTMLElement>(null)

  useEffect(() => {
    const element = bar.current

    if (!element || !("ResizeObserver" in window)) return
    const observer = new ResizeObserver(() => document.documentElement.style.setProperty("--bar", `${element.offsetHeight}px`))
    observer.observe(element)

    return () => observer.disconnect()
  }, [])

  return bar
}

/** Everything around a page: menu, warnings, search, shortcuts and the Add rule forms. */
export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const { section } = placeOf(pathname, useSearchParams().get("tab"))
  const [searchOpen, setSearchOpen] = useState(false)
  const [shortcutsOpen, setShortcutsOpen] = useState(false)
  const { canWithdraw } = usePermissions()
  const [singleKeys] = useSingleKeyShortcuts()
  const [collapsed, toggle] = useCollapsed()
  const bar = useBarHeight()
  const wideSearch = useRef<HTMLButtonElement>(null)
  const smallSearch = useRef<HTMLButtonElement>(null)
  const showShortcuts = () => setShortcutsOpen(true)

  useKeyboardShortcuts({
    canAddRule: canWithdraw,
    onSearch: () => setSearchOpen(true),
    onToggleHelp: showShortcuts,
  })

  return (
    <NowProvider>
      <div className="flex min-h-dvh">
        <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-popover focus:p-3 focus:shadow-lg">Skip to content</a>
        <Sidebar collapsed={collapsed} onToggle={toggle} onShortcuts={showShortcuts} />
        <div className="flex min-w-0 flex-1 flex-col">
          <header ref={bar} className="@container/bar sticky top-0 z-20 border-b bg-background">
            {/* Large text takes a second line. */}
            <div className="flex min-h-14 flex-wrap items-center gap-2 px-4 py-1.5 @max-[23rem]/bar:gap-x-1 lg:px-6">
              <MenuButtons collapsed={collapsed} onToggle={toggle} onShortcuts={showShortcuts} />
              {pathname === OVERVIEW.href ? <><ViewSwitch /><WallButton /></> : <span className="min-w-0 flex-1 truncate font-medium @max-3xs/bar:sr-only">{section.label}</span>}
              <div className="ml-auto flex shrink-0 items-center gap-1 sm:gap-2">
                <LivePanel />
                <Button ref={wideSearch} variant="outline" onClick={() => setSearchOpen(true)} aria-keyshortcuts={singleKeys ? "/ Meta+K Control+K" : "Meta+K Control+K"} className="w-44 justify-start px-2.5 font-normal text-muted-foreground max-lg:hidden">
                  <SearchIcon />Search{singleKeys ? <Kbd aria-hidden="true" className="ml-auto">/</Kbd> : null}
                </Button>
                <Button ref={smallSearch} variant="ghost" size="icon" aria-label="Search" onClick={() => setSearchOpen(true)} className="text-muted-foreground lg:hidden"><SearchIcon /></Button>
                {canWithdraw ? <Button data-add-rule onClick={() => openAddRule()} className="max-sm:size-10 max-sm:p-0"><Plus /><span className="max-sm:sr-only">Add rule</span></Button> : null}
              </div>
            </div>
            <ControllerStrip />
          </header>
          <SectionNav />
          <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-7xl min-w-0 flex-1 px-4 pb-16 outline-hidden has-data-wide:max-w-none lg:px-6">{children}</main>
        </div>
      </div>
      <News />
      <Search open={searchOpen} onOpenChange={setSearchOpen} returnFocus={() => [wideSearch.current, smallSearch.current].find((button) => button?.checkVisibility()) ?? null} />
      <ShortcutsDialog open={shortcutsOpen} onOpenChange={setShortcutsOpen} />
      <AddRuleForms />
    </NowProvider>
  )
}
