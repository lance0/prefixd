import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import ConfigPage from "@/app/(dashboard)/config/page"
import SignalGroupsPage from "@/app/(dashboard)/correlation/groups/page"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { sampleGroups, setupCorrelation } from "./support/correlation"

const controller = useFakeController()

setupCorrelation(controller)

describe("running settings, now under System", () => {
  beforeEach(() => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
    controller.route("GET", "/v1/safelist", () => json([]))
    controller.route("GET", "/v1/pops", () => json([]))
  })

  it("load when a person opens them, for every role, and can be tried again", async () => {
    controller.route("GET", "/v1/config/settings", () => failure(500))
    renderApp(<AdminPage />, { url: "/admin" })
    const button = await screen.findByRole("button", { name: "Show running settings" })
    await settle()
    expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(0)
    fireEvent.click(button)
    expect(await screen.findByText("The settings could not be loaded")).toBeInTheDocument()
    controller.route("GET", "/v1/config/settings", () => json({ settings: { pop: "iad1" }, loaded_at: "2026-12-22T12:00:00Z" }))
    const alert = screen.getByText("The settings could not be loaded").closest("[data-slot=card]")

    if (!(alert instanceof HTMLElement)) throw new Error("no card")
    await act(async () => { fireEvent.click(within(alert).getByRole("button", { name: "Retry" })) })
    expect(await screen.findByLabelText("Running settings", { selector: "pre" })).toHaveTextContent('"pop": "iad1"')
    fireEvent.click(screen.getByRole("button", { name: "Hide running settings" }))
    expect(screen.queryByLabelText("Running settings", { selector: "pre" })).not.toBeInTheDocument()
  })
})

describe("signal groups, now under History", () => {
  it.each([[sampleGroups, false, "2 wait for more reports."], [sampleGroups.slice(0, 1), false, "1 waits for more reports."], [sampleGroups, true, "More than 2 wait for more reports."], [[], false, "None waits for more reports."]] as const)("counts the attacks that wait for more reports: %#", async (groups, more, shown) => {
    controller.route("GET", "/v1/signal-groups", ({ query }) => {
      const page = groups.slice(0, Number(query.get("limit") ?? 50))

      return json({ groups: page, count: page.length, next_cursor: null, has_more: more || page.length < groups.length })
    })
    renderApp(<SignalGroupsPage />, { url: "/correlation/groups" })
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Attacks")
    await waitFor(() => expect(controller.calls("GET", "/v1/signal-groups").length).toBeGreaterThan(1))
    await settle()
    expect(screen.getByText(/together\./)).toHaveTextContent(`together. ${shown}`)
  })

  it("are no tab of the old page any more", async () => {
    renderApp(<CorrelationPage />, { url: "/correlation" })
    await settle()
    expect(screen.queryAllByRole("tab")).toEqual([])
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Detectors")
  })
})

describe("the configuration page", () => {
  it("has the alerts at their old address, as a page of their own", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: [], events: [], revision: "a" }))
    renderApp(<ConfigPage />, { url: "/config?tab=alerting" })
    await settle()
    expect(screen.getByText("No alerts are sent")).toBeVisible()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Alerts")
    expect(screen.getByRole("button", { name: "Reload" })).toBeVisible()
    expect(screen.queryByRole("list", { name: /^Playbooks/ })).not.toBeInTheDocument()
  })

  it.each(["/config", "/config?tab=nothing"])("opens playbooks at %s", async (url) => {
    signIn(controller, "credentials", operatorResponse("admin"))
    renderApp(<ConfigPage />, { url })
    await settle()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Playbooks")
  })
})
