"use client"

import { useRef, useState, type MouseEvent, type ReactElement } from "react"
import Link from "next/link"
import { usePathname, useSearchParams } from "next/navigation"
import { Crosshair, History, LayoutDashboard, Menu, NotebookText, PanelLeft, Settings, Shield } from "lucide-react"
import { Bat } from "@/components/bat"
import { useNowView } from "@/components/dashboard/now-provider"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { UserMenu } from "@/components/user-menu"
import { useHealthDetail } from "@/hooks/use-api"
import { useMedia } from "@/hooks/use-media"
import { addressesInNeed } from "@/hooks/use-now"
import { useStored } from "@/hooks/use-stored"
import { OVERVIEW, placeOf, SECTIONS } from "@/lib/navigation"
import { cn } from "@/lib/utils"

const ICONS = new Map([
  ["Overview", LayoutDashboard], ["Rules", Shield], ["Attacks", Crosshair], ["History", History], ["Playbooks", NotebookText], ["Settings", Settings],
])

/** Whether the menu shows only its icons: as chosen in this browser, or else by the width of the window. */
export function useCollapsed(): [boolean, () => void] {
  const [chosen, choose] = useStored("prefixd-menu")
  const isWide = useMedia("(min-width: 1024px)")
  const collapsed = chosen === null ? !isWide : chosen === "icons"

  return [collapsed, () => choose(collapsed ? "full" : "icons")]
}

interface Count {
  shown: string
  said: string
  urgent: boolean
}

/** What a menu entry counts while another page is open. */
function useCounts(current: string): Map<string, Count> {
  const view = useNowView()
  const counts = new Map<string, Count>()
  const inNeed = addressesInNeed(view)
  const isKnown = view.status === "current"

  if (current !== OVERVIEW.label && inNeed === null) counts.set(OVERVIEW.label, { shown: "?", said: "count unknown", urgent: true })

  if (current !== OVERVIEW.label && inNeed && inNeed.addresses.length > 0) {
    const { addresses: { length }, isComplete } = inNeed
    counts.set(OVERVIEW.label, { shown: `${length}${isComplete ? "" : "+"}`, said: `${isComplete ? "" : "at least "}${length} address${length === 1 ? " needs" : "es need"} you`, urgent: true })
  }

  if (isKnown && view.rules.length > 0) counts.set("Rules", { shown: String(view.rules.length), said: `${view.rules.length} active`, urgent: false })

  return counts
}

const row = "flex h-9 w-full items-center gap-2.5 rounded-md px-2.5 text-left outline-offset-0 max-md:h-11"

/** An icon says its name while the words are hidden. */
function Named({ name, collapsed, children }: { name: string; collapsed: boolean; children: ReactElement }) {
  if (!collapsed) return children

  return (
    <Tooltip>
      <TooltipTrigger render={children} />
      <TooltipContent side="right">{name}</TooltipContent>
    </Tooltip>
  )
}

interface MenuProps {
  collapsed: boolean
  onShortcuts: () => void
  /** Closes the drawer. */
  onLeave?: () => void
}

/** Brand, menu and operator; the same in the sidebar and in the drawer of a phone. */
function MainMenu({ collapsed, onShortcuts, onLeave }: MenuProps) {
  const pathname = usePathname()
  const { section } = placeOf(pathname, useSearchParams().get("tab"))
  const counts = useCounts(section.label)
  const { data: health, error } = useHealthDetail()
  const location = (!error && health?.pop) || "Location unknown"
  const words = cn("min-w-0 flex-1 truncate", collapsed && "sr-only")

  return (
    <>
      <Link href={OVERVIEW.href} onClick={onLeave} title={collapsed ? location : undefined} className="m-2 mb-0 flex h-12 items-center gap-2.5 rounded-lg px-1">
        <Bat />
        <span className={cn("grid min-w-0 leading-tight", collapsed && "sr-only")}>
          <span className="font-semibold">prefixd</span>
          <span className="truncate text-xs text-muted-foreground">{location}</span>
        </span>
      </Link>
      <nav aria-label="Main" className="min-h-0 flex-1 overflow-y-auto p-2">
        <ul className="grid gap-0.5">
          {SECTIONS.map(({ label, pages: [first] }) => {
            const Icon = ICONS.get(label) ?? Shield
            const count = counts.get(label)

            return (
              <li key={label}>
                <Named name={count ? `${label}, ${count.said}` : label} collapsed={collapsed}>
                  <Link
                    href={first.href}
                    onClick={onLeave}
                    aria-current={label !== section.label ? undefined : pathname === first.href ? "page" : "true"}
                    className={cn(row, "relative text-muted-foreground hover:bg-sidebar-accent hover:text-foreground aria-[current]:bg-sidebar-accent aria-[current]:font-medium aria-[current]:text-foreground")}
                  >
                    <Icon aria-hidden="true" className="size-4 shrink-0" />
                    <span className={words}>{label}</span>
                    {count ? (
                      <span className={cn("shrink-0 text-xs font-medium tabular-nums", count.urgent ? "rounded-full bg-destructive px-1.5 leading-5 text-destructive-foreground" : "text-muted-foreground", collapsed && (count.urgent ? "absolute -top-0.5 -right-0.5 px-1 text-[0.625rem] leading-4" : "sr-only"))}>
                        <span aria-hidden="true">{count.shown}</span><span className="sr-only">, {count.said}</span>
                      </span>
                    ) : null}
                  </Link>
                </Named>
              </li>
            )
          })}
        </ul>
      </nav>
      <div className="p-2"><UserMenu collapsed={collapsed} onShortcuts={onShortcuts} /></div>
    </>
  )
}

/** A pointer that moved further than this between press and release was dragging. */
const DRAG_PX = 4

/**
 * The menu beside every page from a tablet's width on. A click where nothing else is
 * to press folds it. That is an extra for the pointer: the button in the header does
 * the same, with a name and with the keyboard.
 */
export function Sidebar({ collapsed, onToggle, onShortcuts }: Omit<MenuProps, "onLeave"> & { onToggle: () => void }) {
  const pressed = useRef<{ x: number; y: number } | null>(null)

  function onClick({ target, currentTarget, clientX, clientY }: MouseEvent) {
    const from = pressed.current
    pressed.current = null

    // A click in the open user menu also arrives here, although it is drawn elsewhere.
    if (!(target instanceof Element) || !currentTarget.contains(target) || target.closest("a, button")) return

    if (from && Math.hypot(clientX - from.x, clientY - from.y) > DRAG_PX) return
    onToggle()
  }

  // The width changes at once: labels show in the same frame that the sidebar fits them, never clipped during a transition.
  return (
    <aside
      aria-label="Menu"
      id="sidebar"
      onPointerDown={({ clientX, clientY }) => { pressed.current = { x: clientX, y: clientY } }}
      onClick={onClick}
      className={cn("sticky top-0 flex h-dvh shrink-0 flex-col border-r border-sidebar-border bg-sidebar transition-[border-color] duration-150 hover:not-has-[:is(a,button):hover]:border-foreground/30 max-md:hidden", collapsed ? "w-13 cursor-e-resize" : "w-58 cursor-w-resize")}
    >
      <MainMenu collapsed={collapsed} onShortcuts={onShortcuts} />
    </aside>
  )
}

/** Shows or hides the words of the sidebar; on a phone it opens the menu as a drawer. */
export function MenuButtons({ collapsed, onToggle, onShortcuts }: { collapsed: boolean; onToggle: () => void; onShortcuts: () => void }) {
  const [open, setOpen] = useState(false)

  return (
    <>
      <Button variant="ghost" size="icon-sm" aria-label="Menu labels" aria-pressed={!collapsed} aria-controls="sidebar" onClick={onToggle} className="-ml-1.5 text-muted-foreground max-md:hidden"><PanelLeft /></Button>
      <Button variant="ghost" size="icon" aria-label="Open the menu" aria-haspopup="dialog" onClick={() => setOpen(true)} className="-ml-2 text-muted-foreground md:hidden"><Menu /></Button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="left" showCloseButton={false} className="w-68 gap-0 bg-sidebar">
          <SheetTitle className="sr-only">Menu</SheetTitle>
          <MainMenu collapsed={false} onShortcuts={onShortcuts} onLeave={() => setOpen(false)} />
        </SheetContent>
      </Sheet>
    </>
  )
}
