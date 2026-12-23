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
import { useKeyboardShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { addressesInNeed } from "@/hooks/use-now"
import { usePermissions } from "@/hooks/use-permissions"
import { openAddRule } from "@/lib/add-rule"
import { OVERVIEW, placeOf } from "@/lib/navigation"

/** A new item is announced at most this often. */
const ANNOUNCE_EVERY_MS = 10_000

/**
 * "New: 203.0.113.9 needs you." for each address that was not there before. The first list is not
 * news; it is complete once no rule is still being `checked` against the speaker. The `count`
 * tells two messages with the same text apart.
 */
function useNews(addresses: string[] | null | undefined, checked: boolean): { text: string; count: number } {
  const [news, setNews] = useState({ text: "", count: 0 })
  const known = useRef<Set<string> | null>(null)
  const saidAt = useRef(Number.NEGATIVE_INFINITY)
  // Joined, so the same list in a new array changes nothing.
  const list = addresses ? addresses.join(" ") : null

  useEffect(() => {
    if (list === null) return
    const current = list === "" ? [] : list.split(" ")
    const before = known.current

    if (!before) {
      if (checked) known.current = new Set(current)

      return
    }

    const added = current.filter((address) => !before.has(address))

    // An address that went away is news when it comes back.
    known.current = new Set(current.filter((address) => before.has(address)))

    if (added.length === 0) return

    const say = () => {
      saidAt.current = performance.now()
      known.current = new Set(current)
      const text = added.length === 1 ? `New: ${added[0]} needs you.` : `New: ${added.length} addresses need you.`
      setNews(({ count }) => ({ text, count: count + 1 }))
    }

    const timer = setTimeout(say, Math.max(0, saidAt.current + ANNOUNCE_EVERY_MS - performance.now()))

    return () => clearTimeout(timer)
  }, [list, checked])

  return news
}

/** Says what is new to a screen reader. A new element, because the same text in the old one is not read again. */
export function News() {
  const view = useNowView()
  const { text, count } = useNews(addressesInNeed(view), view.rules.every(({ state }) => state.id !== "checking"))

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
  const [collapsed, toggle] = useCollapsed()
  const bar = useBarHeight()
  const searchButtons = useRef<(HTMLButtonElement | null)[]>([])
  const showShortcuts = () => setShortcutsOpen(true)
  const openSearch = () => {
    // A shortcut has no trigger; page content can unmount after the search opens a result,
    // so the persistent search button becomes the opener whose place focus returns to.
    const active = document.activeElement
    if (active === document.body || (active instanceof Element && active.closest("main") !== null)) {
      searchButtons.current.find((button) => button?.checkVisibility())?.focus()
    }
    setSearchOpen(true)
  }

  useKeyboardShortcuts({
    canAddRule: canWithdraw,
    onSearch: openSearch,
    onToggleHelp: showShortcuts,
  })

  return (
    <NowProvider>
      <div className="flex min-h-dvh">
        <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-popover focus:p-3 focus:shadow-lg">Skip to content</a>
        <Sidebar collapsed={collapsed} onToggle={toggle} onShortcuts={showShortcuts} />
        <div className="flex min-w-0 flex-1 flex-col">
          <header ref={bar} className="sticky top-0 z-20 border-b bg-background">
            <div className="flex h-14 items-center gap-2 px-4 lg:px-6">
              <MenuButtons collapsed={collapsed} onToggle={toggle} onShortcuts={showShortcuts} />
              {pathname === OVERVIEW.href ? <><ViewSwitch /><WallButton /></> : <span className="truncate font-medium">{section.label}</span>}
              <div className="ml-auto flex shrink-0 items-center gap-1 sm:gap-2">
                <LivePanel />
                <Button ref={(element) => { searchButtons.current[0] = element }} variant="outline" onClick={openSearch} aria-keyshortcuts="/ Meta+K Control+K" className="w-44 justify-start px-2.5 font-normal text-muted-foreground max-lg:hidden">
                  <SearchIcon />Search<Kbd aria-hidden="true" className="ml-auto">/</Kbd>
                </Button>
                <Button ref={(element) => { searchButtons.current[1] = element }} variant="ghost" size="icon" aria-label="Search" onClick={openSearch} className="text-muted-foreground lg:hidden"><SearchIcon /></Button>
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
      <Search open={searchOpen} onOpenChange={setSearchOpen} />
      <ShortcutsDialog open={shortcutsOpen} onOpenChange={setShortcutsOpen} />
      <AddRuleForms />
    </NowProvider>
  )
}
