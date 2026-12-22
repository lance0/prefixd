import { describe, expect, it } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import AdminPage from "@/app/(dashboard)/admin/page"
import { useFakeController } from "./support/fake-controller"
import { OPERATORS, roleGatedTools } from "./support/role-gated-fetches"

const controller = useFakeController()
const { renderAs } = roleGatedTools(controller)

describe("administration page", () => {
  it.each(["viewer", "operator"] as const)("does not list operator accounts for %s", async (role) => {
    await renderAs(role, <AdminPage />, "/admin")

    expect(controller.calls("GET", OPERATORS)).toHaveLength(0)
    expect(screen.queryByRole("tab", { name: /Users/ })).not.toBeInTheDocument()
  })

  it("lists operator accounts for an admin", async () => {
    await renderAs("admin", <AdminPage />, "/admin?tab=users")

    await waitFor(() => expect(controller.calls("GET", OPERATORS)).toHaveLength(1))
    expect(await screen.findByText("No operators configured")).toBeInTheDocument()
  })
})
