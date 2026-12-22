import { cleanup, fireEvent, screen } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { expectReloadStatus } from "./support/config-reload"

const controller = useFakeController()

beforeEach(() => signIn(controller, "credentials", operatorResponse("admin")))

afterEach(cleanup)

describe("configuration reload status", () => {
  it("config page shows observe switches and the incomplete warning from the server answer", async () => {
    const report = {
      playbook: "edge",
      may_take_over: [
        { playbook: "soft", action: "police" },
        { playbook: "catch-all", action: "discard" },
        { playbook: "wide", action: "blackhole" },
      ],
      may_match_nothing: true,
      needs_confirmation: true,
      live_rules: [],
      live_rule_count: 1,
      unattributed_rule_count: 0,
    }

    controller.route("POST", "/v1/config/reload", () => json({
      reloaded: ["inventory", "playbooks"],
      restart_required: [],
      observe_switches: [report],
      observe_switches_incomplete: true,
      timestamp: "2026-11-14T00:00:00Z",
    }))
    renderApp(<ConfigPage />, { url: "/config" })
    fireEvent.click(await screen.findByRole("button", { name: "Reload" }))
    const status = await screen.findByText(/moved to observe: edge now observes/)
    expect(status).toHaveAttribute("role", "status")
    expect(status).toHaveClass("text-warning")
    expect(status).toHaveTextContent("catch-all may drop the matching traffic")
    expect(status).toHaveTextContent("wide may drop all traffic to the target")
    expect(status).toHaveTextContent("1 active rule recorded under this name")
    expect(status).toHaveTextContent("switch list may be incomplete")
    expect(status).toHaveTextContent("some or all of these reports may match no enforced playbook")
  })

  it("config page shows restart-required keys and the controller's failure reason", async () => {
    renderApp(<ConfigPage />, { url: "/config" })
    await expectReloadStatus(controller, "Reload")
  })
})
