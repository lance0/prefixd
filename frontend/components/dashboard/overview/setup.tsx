"use client"

import Link from "next/link"
import { Card } from "@/components/ui/card"
import { useEverySecond } from "@/hooks/use-controller-now"
import type { OverviewData } from "@/hooks/use-overview"
import { useSWR } from "@/hooks/use-swr"
import * as api from "@/lib/api"
import type { EventsResponse, HealthResponse } from "@/lib/api"
import { STALE_AFTER_MS } from "@/lib/freshness"
import { noRouterSetUp, Ready, ROUTER_GUIDE } from "./parts"

const REFRESH = 5_000
const SPEAKER_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/reference/speaker-backends.md"
const DETECTOR_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/README.md#start-by-task"
const DRY_RUN_GUIDE = "https://github.com/lance0/prefixd/blob/main/docs/cookbook/dry-run-rollout.md"
const LINK = "shrink-0 rounded-sm underline underline-offset-4 hover:text-foreground"
/** Polls until a report is stored. Outside of the hook, since a new function restarts the timer. */
const untilReport = (latest?: { value: EventsResponse }) => (latest && latest.value.events.length > 0 ? 0 : REFRESH)

/** One answer; a failed or an old one is no answer. */
function useSetupRead<T>(key: string, read: () => Promise<T>, enabled: boolean, refreshInterval: number | ((latest?: { value: T }) => number) = REFRESH) {
  const { data, error, isLoading } = useSWR(
    enabled ? key : null,
    async () => ({ value: await read(), receivedAt: performance.now() }),
    { refreshInterval },
  )
  // Without the short time other views give a cached answer: an old one could show a finished step as open.
  const isOld = useEverySecond(() => (data && performance.now() - data.receivedAt <= STALE_AFTER_MS ? 0 : 1)) === 1

  return enabled && data && !error && !isLoading && !isOld ? data.value : undefined
}

function healthKnown(health: HealthResponse | undefined): health is HealthResponse {
  return health !== undefined
    && health.status !== "standby"
    && (health.mode === "dry-run" || health.mode === "enforced")
    && typeof health.gobgp?.status === "string"
    && health.gobgp.status !== "unsupported"
}

function Guide({ href, children, inside }: { href: string; children: string; inside?: boolean }) {
  return inside
    ? <Link href={href} className={LINK}>{children}</Link>
    : <a href={href} target="_blank" rel="noopener noreferrer" className={LINK}>{children}<span className="sr-only"> (opens in a new tab)</span></a>
}

interface Line {
  title: string
  detail: string
  href: string
  link: string
  inside?: boolean
}

export function setupLines(health: HealthResponse, totalCustomers: number): Line[] {
  const lines: Line[] = []

  if (health.gobgp.status !== "connected") {
    lines.push({ title: "Connect the speaker", detail: "The controller cannot reach its speaker.", href: SPEAKER_GUIDE, link: "Speaker backends" })
  }

  if (noRouterSetUp(health)) {
    lines.push({ title: "Connect a router", detail: "No router is set up yet, so no rule leaves the speaker.", href: ROUTER_GUIDE, link: "Router configuration" })
  }

  if (totalCustomers === 0) {
    lines.push({ title: "Add your customers", detail: "No customer addresses are loaded.", href: "/inventory", link: "Customers", inside: true })
  }

  lines.push({ title: "Send a report from a detector", detail: "No report is stored yet.", href: DETECTOR_GUIDE, link: "Detector guides" })

  return lines
}

/** Quiet Overview and Live: the setup steps until a report is stored, otherwise the ready list. */
export function Setup({ data }: { data: OverviewData }) {
  const health = data.health
  const reports = useSetupRead("setup-reports", () => api.getEvents({ limit: 1 }), true, untilReport)
  const applies = data.status === "current" && data.rules.length === 0 && reports?.events.length === 0 && healthKnown(health)
  const inventory = useSetupRead("setup-inventory", api.getConfigInventory, applies)

  if (!applies || !health || !inventory || typeof inventory.total_customers !== "number") return <Ready health={health} />

  const lines = setupLines(health, inventory.total_customers)

  return (
    <Card className="gap-0 py-0" role="region" aria-label="Set up prefixd">
      <h2 className="flex h-14 items-center border-b px-4 font-medium">Set up prefixd</h2>
      <ul className="divide-y">
        {lines.map((line) => (
          <li key={line.title} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3">
            <div className="min-w-0">
              <p className="font-medium">{line.title}</p>
              <p className="text-pretty text-muted-foreground">{line.detail}</p>
            </div>
            <Guide href={line.href} inside={line.inside}>{line.link}</Guide>
          </li>
        ))}
      </ul>
      {health.mode === "dry-run" ? (
        <p className="border-t px-4 py-3 text-pretty text-muted-foreground">
          Dry run: rules are not sent yet. <Guide href={DRY_RUN_GUIDE}>Dry-run rollout</Guide>
        </p>
      ) : null}
    </Card>
  )
}
