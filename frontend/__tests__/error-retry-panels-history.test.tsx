import { describe, it } from "vitest"
import type { ReactElement } from "react"
import SignalGroupDetailPage from "@/app/(dashboard)/correlation/groups/[id]/page"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { useFakeController } from "./support/fake-controller"
import { installErrorRetryEnvironment, page, runRetryPanelTest } from "./support/error-retry-panels"

const controller = useFakeController()

installErrorRetryEnvironment()

const views: [string, number, () => ReactElement, string?][] = [
  ["signal group detail", 1, () => page(<SignalGroupDetailPage params={Promise.resolve({ id: "group-1" })} />)],
  ["signal groups", 1, () => <GroupsTab />],
  ["audit log", 1, () => <AuditLogContentLive />],
  ["events", 1, () => <EventsContentLive />],
  ["one address", 1, () => <IpHistoryPage />, "/ip-history?ip=203.0.113.10"],
  ["mitigations", 1, () => <MitigationsContentLive />],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    await runRetryPanelTest(controller, _name, panels, view, url)
  })
})
