"use client"

import { useEffect } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Expand } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useStored } from "@/hooks/use-stored"
import { LIVE, OVERVIEW, WALL } from "@/lib/navigation"

export type View = "overview" | "live"

const VIEWS = [
  { view: "overview", page: OVERVIEW, href: "/?view=overview" },
  { view: "live", page: LIVE, href: LIVE.href },
] as const

/** The view that the address names, and without one the view that this browser had last. */
export function useView(): View {
  const asked = useSearchParams().get("view")
  const [last] = useStored("prefixd-view")

  return (asked ?? last) === "live" ? "live" : "overview"
}

/** Overview or Live. Both are links, so each has its own address. */
export function ViewSwitch() {
  const current = useView()
  const [last, remember] = useStored("prefixd-view")

  useEffect(() => { if (last !== current) remember(current) }, [last, current, remember])

  return (
    <nav aria-label="View" className="flex rounded-lg bg-muted p-[3px]">
      {VIEWS.map(({ view, page, href }) => (
        <Link key={view} href={href} replace scroll={false} aria-current={view === current ? "page" : undefined} className="flex h-7 items-center rounded-md px-3 @max-[23rem]/bar:px-2 font-medium text-muted-foreground hover:text-foreground aria-[current]:bg-background aria-[current]:text-foreground aria-[current]:shadow-xs max-md:h-9 dark:aria-[current]:bg-foreground/12">
          {page.label}
        </Link>
      ))}
    </nav>
  )
}

/** Opens the wall over the whole screen. The browser allows that only for a click. */
export function WallButton() {
  const router = useRouter()

  if (useView() !== "live") return null

  function open() {
    // Refused or not known to the browser: the wall then fills the window.
    void document.documentElement.requestFullscreen?.().catch(() => {})
    router.push(WALL.href)
  }

  return <Button variant="ghost" size="icon" aria-label="Wall mode" title="Wall mode" onClick={open} className="text-muted-foreground"><Expand /></Button>
}
