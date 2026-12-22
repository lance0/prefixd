"use client"

import { useEffect, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { usePathname, useSearchParams } from "next/navigation"
import { AddRuleForms } from "@/components/dashboard/add-rule"
import { ControllerStrip } from "@/components/dashboard/controller-strip"
import { LivePanel } from "@/components/dashboard/live-panel"
import { Search } from "@/components/dashboard/search"
import { SectionNav } from "@/components/dashboard/section-nav"
import { ShortcutsDialog } from "@/components/dashboard/shortcuts-dialog"
import { Button } from "@/components/ui/button"
import { UserMenu } from "@/components/user-menu"
import { useHealthDetail } from "@/hooks/use-api"
import { useKeyboardShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { addressesInNeed, useNow } from "@/hooks/use-now"
import { usePermissions } from "@/hooks/use-permissions"
import { openAddRule } from "@/lib/add-rule"
import { HISTORY, NOW, placeOf, SETTINGS } from "@/lib/navigation"

/** A new item is announced at most this often. */
const ANNOUNCE_EVERY_MS = 10_000

/**
 * "New: 203.0.113.9 needs you." for each address that was not there before. The first list is not
 * news; it is complete once no rule is still being `checked` against the speaker.
 */
function useNews(addresses: string[] | null | undefined, checked: boolean): string {
  const [news, setNews] = useState("")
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
      setNews(added.length === 1 ? `New: ${added[0]} needs you.` : `New: ${added.length} addresses need you.`)
    }

    const timer = setTimeout(say, Math.max(0, saidAt.current + ANNOUNCE_EVERY_MS - performance.now()))

    return () => clearTimeout(timer)
  }, [list, checked])

  return news
}

const menuLink = "flex min-h-10 items-center rounded-sm text-muted-foreground hover:text-ink aria-[current]:font-semibold aria-[current]:text-ink phone:h-14 phone:flex-1 phone:justify-center"

/** The menu entry Now, with how many addresses need a person while another page is open. */
function NowLink({ current }: { current: "page" | "true" | undefined }) {
  const view = useNow()
  const addresses = addressesInNeed(view)
  const news = useNews(addresses, view.rules.every(({ state }) => state.id !== "checking"))
  const count = addresses?.length ?? 0

  return (
    <>
      <Link href={NOW.href} aria-current={current} className={menuLink}>
        {NOW.label}
        {!current && addresses === null ? (
          <span className="ml-1.5 font-semibold text-act" title="Count unknown"><span aria-hidden="true">?</span><span className="sr-only">, count unknown</span></span>
        ) : null}
        {!current && count > 0 ? (
          <span className="ml-1.5 font-semibold text-act"><span aria-hidden="true">{count}</span><span className="sr-only">, {count} need{count === 1 ? "s" : ""} you</span></span>
        ) : null}
      </Link>
      <span role="status" aria-label="News" className="sr-only">{news}</span>
    </>
  )
}

function Location() {
  const { data: health, error } = useHealthDetail()

  return <span className="ml-2 min-w-0 truncate text-muted-foreground">{(!error && health?.pop) || "Location unknown"}</span>
}

/** Everything around a page: menu, warnings, search, shortcuts and the Add rule forms. */
export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const { section } = placeOf(pathname, useSearchParams().get("tab"))
  const [searchOpen, setSearchOpen] = useState(false)
  const [shortcutsOpen, setShortcutsOpen] = useState(false)
  const { canWithdraw } = usePermissions()
  const onNow = pathname === NOW.href

  useKeyboardShortcuts({
    canAddRule: canWithdraw,
    onSearch: () => setSearchOpen(true),
    onToggleHelp: () => setShortcutsOpen(true),
  })

  return (
    <div className="min-h-dvh">
      <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:top-4 focus:left-4 focus:z-50 focus:rounded-md focus:border focus:bg-popover focus:p-3">Skip to content</a>
      <header>
        <div className="page-width flex h-16 items-center phone:h-13">
          <Link href={NOW.href} className="rounded-sm text-[19px] font-bold text-held">prefixd</Link>
          <Location />
          <nav aria-label="Main" className="ml-12 flex gap-6 phone:fixed phone:inset-x-0 phone:bottom-0 phone:z-40 phone:ml-0 phone:items-center phone:gap-0 phone:border-t phone:bg-background phone:pb-[env(safe-area-inset-bottom)]">
            <NowLink current={onNow ? "page" : section === null ? "true" : undefined} />
            {[HISTORY, SETTINGS].map((entry) => (
              <Link key={entry.label} href={entry.pages[0].href} aria-current={entry === section ? "true" : undefined} className={menuLink}>{entry.label}</Link>
            ))}
            {onNow && canWithdraw ? <Button variant="outline" className="mr-4 hidden phone:inline-flex" onClick={() => openAddRule()}>Add rule</Button> : null}
          </nav>
          <div className="ml-auto flex shrink-0 items-center gap-6 pl-2 phone:gap-5 max-[360px]:gap-3">
            <button type="button" onClick={() => setSearchOpen(true)} aria-keyshortcuts="/ Meta+K Control+K" className="min-h-10 rounded-sm text-muted-foreground hover:text-ink phone:min-h-11">Search</button>
            <LivePanel />
            <UserMenu onShortcuts={() => setShortcutsOpen(true)} />
          </div>
        </div>
        <ControllerStrip />
      </header>
      <SectionNav />
      <main id="main-content" tabIndex={-1} data-section={section ? "" : undefined} className="page-width min-w-0 pb-24 outline-hidden">{children}</main>
      <Search open={searchOpen} onOpenChange={setSearchOpen} />
      <ShortcutsDialog open={shortcutsOpen} onOpenChange={setShortcutsOpen} />
      <AddRuleForms />
    </div>
  )
}
