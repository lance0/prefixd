import { describe, expect, it } from "vitest"
import { screen, waitFor, within } from "@testing-library/react"
import { ActivityFeedLive } from "@/components/dashboard/activity-feed-live"
import { useFakeController } from "./support/fake-controller"
import { AUDIT, roleGatedTools } from "./support/role-gated-fetches"

const controller = useFakeController()
const { renderAs } = roleGatedTools(controller)

describe("overview recent activity", () => {
  it("shows a viewer events only, without requesting the audit or reporting an error", async () => {
    await renderAs("viewer", <ActivityFeedLive />)
    const feed = await screen.findByRole("region", { name: "Recent activity" })

    expect(await within(feed).findByText(/needs the operator role/)).toBeInTheDocument()
    expect(controller.calls("GET", AUDIT)).toHaveLength(0)
    expect(controller.calls("GET", "/v1/events").length).toBeGreaterThan(0)
    expect(within(feed).queryByRole("alert")).not.toBeInTheDocument()
    expect(within(feed).queryByRole("link", { name: "View audit log" })).not.toBeInTheDocument()
  })

  it.each(["operator", "admin"] as const)("requests the audit for %s", async (role) => {
    await renderAs(role, <ActivityFeedLive />)

    await waitFor(() => expect(controller.calls("GET", AUDIT).length).toBeGreaterThan(0))
    expect(await screen.findByRole("link", { name: "View audit log" })).toHaveAttribute("href", "/audit-log")
  })
})
