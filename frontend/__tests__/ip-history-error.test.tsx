import { screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import { json, renderApp, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

function serveHistory(body: { code?: string; error: string }, status: number) {
  controller.route("GET", "/v1/ip/not-an-ip/history", () => json(body, status))
}

describe("IP history error messages", () => {
  it("asks for a valid IP address only for a coded 400 validation failure", async () => {
    serveHistory({ code: "validation_failed", error: "invalid request" }, 400)
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=not-an-ip", withoutAuth: true })

    expect(await screen.findByRole("alert")).toHaveTextContent("Enter a valid IP address and try again.")
    expect(screen.getByRole("alert")).not.toHaveTextContent("Retry, or check that the controller API is reachable.")
  })

  it.each([
    ["missing code", 400, { error: "invalid request" }],
    ["wrong code", 400, { code: "not_found", error: "invalid request" }],
    ["fallback status", 422, { code: "validation_failed", error: "invalid request" }],
  ] as const)("keeps the generic message for a %s response", async (_label, status, body) => {
    serveHistory(body, status)
    renderApp(<IpHistoryPage />, { url: "/ip-history?ip=not-an-ip", withoutAuth: true })

    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Retry, or check that the controller API is reachable.")
    expect(alert).not.toHaveTextContent("Enter a valid IP address and try again.")
  })
})
