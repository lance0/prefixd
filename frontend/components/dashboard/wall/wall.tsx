"use client"

import { useEffect, useEffectEvent, useRef, useState, type ReactNode } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Minimize2 } from "lucide-react"
import { useForcedTheme } from "@/components/theme-provider"
import { NowProvider } from "@/components/dashboard/now-provider"
import { News } from "@/components/dashboard/shell"
import { LastGood, Message } from "@/components/dashboard/wall/message"
import { WallScreen } from "@/components/dashboard/wall/screen"
import { Button } from "@/components/ui/button"
import { WebSocketProvider } from "@/components/websocket-provider"
import { useHealth } from "@/hooks/use-api"
import { useAuth } from "@/hooks/use-auth"
import { useRulesReadAt } from "@/hooks/use-now"
import { usePermissions } from "@/hooks/use-permissions"
import { useReloadOnUpgrade } from "@/hooks/use-reload-on-upgrade"
import { useWakeLock } from "@/hooks/use-wake-lock"
import { controllerNow } from "@/lib/controller-clock"
import { LIVE, RETURN_KEY } from "@/lib/navigation"
import { cn } from "@/lib/utils"

/** The pointer and the exit button go away after this long without a movement. */
const IDLE_MS = 3_000

function usePointer(): boolean {
  const [isMoving, setIsMoving] = useState(false)

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined
    let last: string | null = null

    const show = () => {
      clearTimeout(timer)
      setIsMoving(true)
      timer = setTimeout(() => setIsMoving(false), IDLE_MS)
    }

    // The browser also reports a move when only the page under the pointer changed.
    const move = ({ screenX, screenY }: PointerEvent) => {
      const place = `${screenX} ${screenY}`

      if (last !== null && last !== place) show()
      last = place
    }

    window.addEventListener("pointermove", move)
    window.addEventListener("pointerdown", show)

    return () => {
      clearTimeout(timer)
      window.removeEventListener("pointermove", move)
      window.removeEventListener("pointerdown", show)
    }
  }, [])

  return isMoving
}

/** Someone may sign in in another tab. */
const ASK_AGAIN_MS = 30_000

function SignedOut() {
  const { refresh } = useAuth()
  const query = useSearchParams().toString()
  const readAt = useRulesReadAt()

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined
    let isOver = false

    // One after the other: a new question makes the answer to the last one void.
    const wait = () => {
      timer = setTimeout(() => {
        void refresh().then(() => {
          if (!isOver) wait()
        })
      }, ASK_AGAIN_MS)
    }

    wait()

    return () => {
      isOver = true
      clearTimeout(timer)
    }
  }, [refresh])

  function remember() {
    try {
      window.sessionStorage.setItem(RETURN_KEY, query)
    } catch {
      // The sign-in then ends on the main page.
    }
  }

  return (
    <Message title="Signed out" action={<Button size="lg" className="h-14 px-8 text-xl" nativeButton={false} role="link" render={<Link href="/login" onClick={remember} />}>Sign in</Button>}>
      {readAt === null ? null : <LastGood at={controllerNow() - performance.now() + readAt} />}
      <p className="text-xl">Someone has to sign in to see attacks and rules here.</p>
    </Message>
  )
}

function Content(): ReactNode {
  const { operator, isAuthenticated, isRetrying } = useAuth()
  const { settled, authDisabled, apiOnly } = usePermissions()
  const { data: health } = useHealth()

  if (!settled) return <Message title="Connecting" isCalm />

  if (authDisabled || (isAuthenticated && !apiOnly)) {
    return (
      <WebSocketProvider key={`${operator?.id}:${operator?.role}`} quiet>
        <NowProvider><WallScreen /><News /></NowProvider>
      </WebSocketProvider>
    )
  }

  // Without an answer nobody knows whether the session has ended.
  if (isRetrying || !health) return <Message title="Connection lost"><p className="text-xl">The controller does not answer. This screen keeps trying.</p></Message>

  return <SignedOut />
}

/** The Live view for a screen that nobody touches. Its sizes are in `rem`, and app/globals.css makes a `rem` a part of the screen. */
export default function Wall() {
  const router = useRouter()
  const theme = useSearchParams().get("theme")
  const isMoving = usePointer()
  const hasLeft = useRef(false)

  useForcedTheme(theme === "light" || theme === "dark" ? theme : undefined)
  useWakeLock()
  useReloadOnUpgrade()

  function leave() {
    if (hasLeft.current) return
    hasLeft.current = true

    if (document.fullscreenElement) void document.exitFullscreen().catch(() => {})
    router.replace(LIVE.href)
  }

  const onLeave = useEffectEvent(leave)

  useEffect(() => {
    const onKey = ({ key }: KeyboardEvent) => { if (key === "Escape") onLeave() }

    // In full screen the browser keeps the first Escape for itself.
    const onFullscreen = () => { if (!document.fullscreenElement) onLeave() }

    hasLeft.current = false
    window.addEventListener("keydown", onKey)
    document.addEventListener("fullscreenchange", onFullscreen)

    return () => {
      window.removeEventListener("keydown", onKey)
      document.removeEventListener("fullscreenchange", onFullscreen)
    }
  }, [])

  return (
    <div className={cn("relative size-full", !isMoving && "cursor-none")}>
      <Content />
      {/* It can always be reached with a keyboard. While it is hidden, a touch does not press it by accident. */}
      <Button
        variant="outline"
        onClick={leave}
        className={cn("absolute right-6 bottom-6 z-20 h-12 min-h-[44px] gap-2.5 bg-background px-5 text-base transition-opacity focus-visible:pointer-events-auto focus-visible:opacity-100", !isMoving && "pointer-events-none opacity-0")}
      >
        <Minimize2 className="size-5" />Leave wall mode
      </Button>
    </div>
  )
}
