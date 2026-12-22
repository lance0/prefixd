import { Suspense } from "react"
import { act, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { failure, json, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { diversion, mitigation, serveDiversions } from "./support/diverted-indicator"

const controller = useFakeController()

async function renderDetail(response: () => Response) {
  signIn(controller, "none", null)
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/mitigations/mit-1", () => json(mitigation))
  serveDiversions(controller, response)
  await act(async () => { renderApp(<Suspense fallback={null}><MitigationDetailPage params={Promise.resolve({ id: "mit-1" })} /></Suspense>, { url: "/mitigations/mit-1" }) })
}

describe("Diverted indicator", () => {
  it("shows the diversion in the mitigation detail header", async () => {
    await renderDetail(() => json([diversion({ status: "withdrawing" })]))
    const link = await screen.findByRole("link", { name: "Diversion withdrawing through scrubber profile scrubber-a: open Scrubbers" })

    expect(link.closest("header")).not.toBeNull()
    expect(link).toHaveAttribute("href", "/scrubbers#diversion-operation-1")
  })

  it("shows unknown diversion state on mitigation detail when the read fails", async () => {
    await renderDetail(() => failure(500))
    expect(await screen.findByText("Diversion state unknown")).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /open Scrubbers/ })).not.toBeInTheDocument()
  })
})
