import { describe, expect, it } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import { AuditLogContentLive } from "@/components/dashboard/audit-log-content-live"
import { useFakeController } from "./support/fake-controller"
import { AUDIT, roleGatedTools } from "./support/role-gated-fetches"

const controller = useFakeController()
const { renderAs } = roleGatedTools(controller)

describe("audit log page", () => {
  it("explains the role limit to a viewer instead of a raw API error", async () => {
    await renderAs("viewer", <AuditLogContentLive />, "/audit-log")

    expect(await screen.findByText("This page needs the operator role")).toBeInTheDocument()
    expect(controller.calls("GET", AUDIT)).toHaveLength(0)
    expect(screen.queryByRole("alert")).not.toBeInTheDocument()
    expect(screen.queryByText(/API error/)).not.toBeInTheDocument()
  })

  it.each(["operator", "admin"] as const)("loads the audit for %s", async (role) => {
    await renderAs(role, <AuditLogContentLive />, "/audit-log")

    // The list, and once the names of all actions.
    await waitFor(() => expect(controller.calls("GET", AUDIT)).toHaveLength(2))
    expect(screen.queryByText("This page needs the operator role")).not.toBeInTheDocument()
  })
})
