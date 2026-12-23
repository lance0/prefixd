import { act, screen, waitFor } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import IpHistoryPage from "@/app/(dashboard)/ip-history/page"
import type { ScrubberDiversion } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton } from "./support/list-page"
import { diversion, mitigation, serveDiversions } from "./support/diverted-indicator"

const controller = useFakeController()

async function renderHistory(rows: ScrubberDiversion[] | Response) {
  signIn(controller, "credentials", operatorResponse("viewer"))
  controller.route("GET", "/v1/ip/203.0.113.20/history", () => json({ ip: "203.0.113.20", events: [], mitigations: [mitigation], customer: null, service: null }))
  serveDiversions(controller, () => rows instanceof Response ? rows : json(rows))
  const view = renderApp(<IpHistoryPage />, { url: "/ip-history?ip=203.0.113.20" })
  await waitFor(() => itemButton("mit-1"))
  await waitFor(() => expect(controller.calls("GET", "/v1/diversions").length).toBeGreaterThanOrEqual(1))
  await settle()

  return view
}

describe("Diverted indicator", () => {
  it("shows the diversion on IP history", async () => {
    await renderHistory([diversion()])
    expect(screen.getByRole("link", { name: "Diverted through scrubber profile scrubber-a: open Scrubbers" }).closest("header")).not.toBeNull()
  })

  it("names the VPN routing table of a scoped diversion on IP history", async () => {
    const scoped = diversion()

    scoped.rule.nlri.scope = { family: "ipv4", rd: "64500:40" }
    await renderHistory([scoped])
    expect(screen.getByRole("link", { name: "Diverted · VPNv4 RD 64500:40 through scrubber profile scrubber-a: open Scrubbers" })).toHaveTextContent("Diverted · VPNv4 RD 64500:40")
  })

  it("shows unknown diversion state on IP history when the read fails", async () => {
    await renderHistory(failure(500))
    expect(await screen.findByText("Diversion state unknown")).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /open Scrubbers/ })).not.toBeInTheDocument()
  })

  it("switches a shown Diverted pill to unknown when a later refresh fails", async () => {
    const view = await renderHistory([diversion()])

    expect(screen.getByRole("link", { name: "Diverted through scrubber profile scrubber-a: open Scrubbers" })).toBeInTheDocument()
    serveDiversions(controller, () => failure(500))
    await act(async () => { await view.mutate()("scrubber-diversions").catch(() => {}) })
    expect(await screen.findByText("Diversion state unknown")).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: /open Scrubbers/ })).not.toBeInTheDocument()
  })

  it("shows nothing on IP history for an address that is not diverted", async () => {
    await renderHistory([diversion({}, "203.0.113.99/32")])
    expect(screen.queryByRole("link", { name: /open Scrubbers/ })).not.toBeInTheDocument()
  })
})
