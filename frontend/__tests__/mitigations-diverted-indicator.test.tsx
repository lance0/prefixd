import { screen, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { diversion, mitigation, serveDiversions } from "./support/diverted-indicator"

const controller = useFakeController()

describe("Diverted indicator", () => {
  it.each(["viewer", "operator"] as const)("links a diverted Mitigations row to Scrubbers for the %s role", async role => {
    signIn(controller, "credentials", operatorResponse(role))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
    controller.route("GET", "/v1/pops", () => json([]))
    const otherHost = { ...mitigation, mitigation_id: "mit-2", victim_ip: "203.0.113.21", dst_prefix: "203.0.113.21/32" }
    const otherPop = { ...mitigation, mitigation_id: "mit-3", pop: "fra1" }

    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation, otherHost, otherPop], count: 3, next_cursor: null, has_more: false }))
    serveDiversions(controller, () => json([diversion()]))
    renderApp(<MitigationsContentLive />, { url: "/mitigations" })
    const links = await screen.findAllByRole("link", { name: "Diverted through scrubber profile scrubber-a: open Scrubbers" })

    expect(links).toHaveLength(1)
    expect(links[0]).toHaveAttribute("href", "/scrubbers#diversion-operation-1")
  })

  it("tells the Mitigations list once when diversion state is unknown, keeping rows quiet", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
    controller.route("GET", "/v1/pops", () => json([]))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [mitigation, { ...mitigation, mitigation_id: "mit-2" }], count: 2, next_cursor: null, has_more: false }))
    serveDiversions(controller, () => failure(500))
    renderApp(<MitigationsContentLive />, { url: "/mitigations" })
    const notice = await screen.findByText(/^Diversion state unknown\./)

    expect(within(notice).getByRole("link", { name: "check Scrubbers" })).toHaveAttribute("href", "/scrubbers")
    expect(screen.getAllByText(/Diversion state unknown/)).toHaveLength(1)
    expect(screen.queryByRole("link", { name: /open Scrubbers/ })).not.toBeInTheDocument()
  })
})
