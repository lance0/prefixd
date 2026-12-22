import { describe, expect, it } from "vitest"
import type { ReactElement } from "react"
import { act, screen, waitFor } from "@testing-library/react"
import SignalGroupDetailPage from "@/app/(dashboard)/correlation/groups/[id]/page"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import {
  holdReads, installErrorRetryEnvironment, loading, page, runRetryPanelTest,
} from "./support/error-retry-panels"

const controller = useFakeController()

installErrorRetryEnvironment()

const views: [string, number, () => ReactElement, string?][] = [
  ["signal group detail", 1, () => page(<SignalGroupDetailPage params={Promise.resolve({ id: "group-1" })} />)],
  ["signal groups", 1, () => <GroupsTab />],
  ["audit log", 1, () => <AuditLogContentLive />],
  ["events", 1, () => <EventsContentLive />],
  ["mitigations", 1, () => <MitigationsContentLive />],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    await runRetryPanelTest(controller, _name, panels, view, url)
  })

  it("keeps the IP history error, which has no Retry button", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    const reads = holdReads(controller)
    const { mutate } = renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.10" })
    await waitFor(() => expect(loading()).toHaveLength(1))

    while (reads.waiting() > 0) await reads.failAll()

    const alert = await screen.findByRole("alert")
    expect(loading()).toHaveLength(0)

    await act(async () => { void mutate()(() => true) })
    expect(reads.waiting()).toBeGreaterThan(0)
    expect(screen.getByRole("alert")).toBe(alert)
    expect(loading()).toHaveLength(0)
  })
})
