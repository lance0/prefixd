import { choose } from "./support/native-select"
import { fireEvent, screen, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { NotificationPreferencesPanel } from "@/components/dashboard/notification-preferences"
import { json, operatorResponse, renderApp, useFakeController } from "./support/fake-controller"
import { expectUniqueIds, setupConfigurationLabels } from "./support/configuration-labels"

const controller = useFakeController()

setupConfigurationLabels(controller)

describe("operator configuration accessible names", () => {
  it("keeps user and self-password controls associated with their visible labels", async () => {
    controller.route("GET", "/v1/operators", () => json({ operators: [{ ...operatorResponse("admin"), created_at: "2026-10-24T00:00:00Z", created_by: null, last_login_at: null }], count: 1 }))
    renderApp(<AdminPage />, { url: "/admin?tab=users" })
    fireEvent.click(await screen.findByRole("button", { name: "Add person" }))
    const create = within(await screen.findByRole("dialog", { name: "Add a person" }))
    expect(create.getByLabelText("Username", { exact: true })).toBeVisible()
    expect(create.getByLabelText("Password", { exact: true })).toHaveAttribute("type", "password")
    expect(within(create.getByRole("group", { name: "Role" })).getByRole("radio", { checked: true })).toHaveAccessibleName(/^Operator/)
    fireEvent.click(create.getByRole("button", { name: "Cancel" }))
    fireEvent.click(await screen.findByRole("button", { name: "alice" }))
    fireEvent.click(screen.getByRole("button", { name: "Change password for alice" }))
    const password = within(await screen.findByRole("dialog", { name: "Change password" }))
    expect(password.getByLabelText("Current password", { exact: true })).toHaveAttribute("type", "password")
    expect(password.getByLabelText("New password", { exact: true })).toHaveAttribute("type", "password")
    expectUniqueIds()
  })

  it("keeps safelist inputs named after typing replaces their placeholders", async () => {
    controller.route("GET", "/v1/safelist", () => json([]))
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    fireEvent.click(await screen.findByRole("button", { name: "Protect an address" }))
    const prefix = await screen.findByRole("textbox", { name: "Address or prefix" })
    fireEvent.change(prefix, { target: { value: "192.0.2.0/24" } })
    expect(screen.getByRole("textbox", { name: "Address or prefix" })).toHaveValue("192.0.2.0/24")
    expect(screen.getByRole("textbox", { name: "Reason (optional)" })).toBeVisible()
  })

  it("keeps quiet-hour purposes named with Off and selected times", async () => {
    controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
    renderApp(<NotificationPreferencesPanel />)
    const start = await screen.findByRole("combobox", { name: "Quiet hours start (UTC)" })
    const startId = start.id
    expect(within(start).getByRole("option", { selected: true })).toHaveTextContent("Off")
    await choose(start, "22:00")
    expect(within(screen.getByRole("combobox", { name: "Quiet hours start (UTC)" })).getByRole("option", { selected: true })).toHaveTextContent("22:00")
    expect(screen.getByRole("combobox", { name: "Quiet hours start (UTC)" }).id).toBe(startId)
    expect(within(screen.getByRole("combobox", { name: "Quiet hours end (UTC)" })).getByRole("option", { selected: true })).toHaveTextContent("08:00")
    expectUniqueIds()
  })
})
