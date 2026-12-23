import { describe, expect, it } from "vitest"
import type { ReactElement } from "react"
import { act, fireEvent, screen, waitFor } from "@testing-library/react"
import AdminPage from "@/app/(dashboard)/admin/page"
import LoginPage from "@/app/login/page"
import { NotificationPreferencesPanel } from "@/components/dashboard/notification-preferences"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import {
  holdReads, installErrorRetryEnvironment, loading, runRetryPanelTest,
} from "./support/error-retry-panels"

const controller = useFakeController()

installErrorRetryEnvironment()

const views: [string, number, () => ReactElement, string?][] = [
  ["admin status", 2, () => <AdminPage />, "/admin"],
  ["admin safelist", 1, () => <AdminPage />, "/admin?tab=safelist"],
  ["admin people, directory accounts and tokens", 3, () => <AdminPage />, "/admin?tab=users"],
  ["admin API tokens", 3, () => <AdminPage />, "/admin?tab=tokens"],
  ["notification preferences", 1, () => <NotificationPreferencesPanel />],
]

describe("a panel whose retry fails again", { timeout: 15_000 }, () => {
  it.each(views)("keeps its error and focused Retry button: %s", async (_name, panels, view, url = "/") => {
    await runRetryPanelTest(controller, _name, panels, view, url)
  })

  it("keeps the login page's explanation while the mode is retried", async () => {
    controller.route("GET", "/v1/auth/me", () => failure(401))
    const reads = holdReads(controller, ["/v1/health"])
    const { mutate } = renderApp(<LoginPage />)
    await waitFor(() => expect(loading()).toHaveLength(1))

    while (reads.waiting() > 0) await reads.failAll()

    const text = "How to sign in could not be read. Reload to try again."
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(text))

    await act(async () => { void mutate()(() => true) })
    expect(reads.waiting()).toBeGreaterThan(0)
    expect(screen.getByRole("status")).toHaveTextContent(text)
  })

  it("replaces the error with the data once a retry succeeds", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    const reads = holdReads(controller)
    renderApp(<AdminPage />, { url: "/admin?tab=safelist" })
    await waitFor(() => expect(loading()).toHaveLength(1))

    while (reads.waiting() > 0) await reads.failAll()

    expect(await screen.findByText("The protected addresses could not be loaded")).toBeInTheDocument()

    controller.route("GET", "/v1/safelist", () => json([{
      prefix: "198.51.100.1/32", reason: "loopback", added_by: "alice", added_at: "2026-12-21T00:00:00Z", expires_at: null,
    }]))
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText("198.51.100.1/32")).toBeInTheDocument()
    expect(screen.queryByText("The protected addresses could not be loaded")).not.toBeInTheDocument()
  })
})
