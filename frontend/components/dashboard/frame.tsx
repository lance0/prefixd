"use client"

import { useEffect, type ReactNode } from "react"
import dynamic from "next/dynamic"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { Stopped } from "@/components/dashboard/wall/stopped"
import { ErrorBoundary } from "@/components/error-boundary"
import { isWall, OVERVIEW, RETURN_KEY } from "@/lib/navigation"

const Wall = dynamic(() => import("@/components/dashboard/wall/wall"), { ssr: false })

/** The query of the wall that sent someone to the sign-in, once. */
function takeReturn(): string | null {
  try {
    const query = window.sessionStorage.getItem(RETURN_KEY)
    window.sessionStorage.removeItem(RETURN_KEY)

    return query !== null && isWall(OVERVIEW.href, new URLSearchParams(query)) ? query : null
  } catch {
    return null
  }
}

/** The dashboard with its menu, or the wall, which has none of it. */
export function DashboardFrame({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const isOnWall = isWall(pathname, useSearchParams())
  const router = useRouter()

  // Every kind of sign-in ends on the main page.
  useEffect(() => {
    if (pathname !== OVERVIEW.href) return
    const query = takeReturn()

    if (query !== null && !isOnWall) router.replace(`${OVERVIEW.href}?${query}`)
  }, [pathname, isOnWall, router])

  if (!isOnWall) return children

  return <div data-wall className="h-dvh overflow-hidden"><ErrorBoundary fallback={<Stopped />}><Wall /></ErrorBoundary></div>
}
