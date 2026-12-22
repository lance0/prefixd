import { describe, expect, it } from "vitest"
import { screen, waitFor } from "@testing-library/react"
import { CacheTab } from "@/components/dashboard/correlation/cache-tab"
import { useFakeController } from "./support/fake-controller"
import { CACHE, roleGatedTools } from "./support/role-gated-fetches"

const controller = useFakeController()
const { renderAs } = roleGatedTools(controller)

describe("corroborator cache tab", () => {
  it.each(["viewer", "operator"] as const)("explains the role limit to %s without requesting the cache", async (role) => {
    await renderAs(role, <CacheTab />, "/correlation?tab=cache")

    expect(await screen.findByText("The corroborator cache needs the admin role")).toBeInTheDocument()
    expect(controller.calls("GET", CACHE)).toHaveLength(0)
  })

  it("loads the cache for an admin", async () => {
    await renderAs("admin", <CacheTab />, "/correlation?tab=cache")

    await waitFor(() => expect(controller.calls("GET", CACHE)).toHaveLength(1))
    expect(await screen.findByText("No corroborator signals cached")).toBeInTheDocument()
  })
})
