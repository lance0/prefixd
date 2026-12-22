import { cleanup } from "@testing-library/react"
import { afterEach, beforeEach, describe, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { expectReloadStatus } from "./support/config-reload"

const controller = useFakeController()

beforeEach(() => signIn(controller, "credentials", operatorResponse("admin")))

afterEach(cleanup)

describe("configuration reload status", () => {
  it("admin page shows restart-required keys and the controller's failure reason", async () => {
    renderApp(<AdminPage />, { url: "/admin" })
    await expectReloadStatus(controller, "Reload configuration")
  })
})
