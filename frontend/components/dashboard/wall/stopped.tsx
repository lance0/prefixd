"use client"

import { useEffect } from "react"
import { Message } from "@/components/dashboard/wall/message"
import { reloadWhenUp } from "@/lib/reload"

/** After a fault in the page itself. Nobody is there to try again. */
export function Stopped() {
  useEffect(() => {
    const left = new AbortController()
    const timer = setInterval(() => { void reloadWhenUp(left.signal) }, 60_000)

    return () => {
      left.abort()
      clearInterval(timer)
    }
  }, [])

  return <Message title="This screen stopped"><p className="text-xl">A fault in the page. It loads again in a minute.</p></Message>
}
