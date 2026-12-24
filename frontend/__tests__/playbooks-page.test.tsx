import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import type { ConfigPlaybook } from "@/lib/api"
import { failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"
import { editPlaybook, findPlaybooks, openPlaybook } from "./support/playbook-editor"
import { file, playbook, PLAYBOOKS, playbookObserveTools, setupPlaybookObserve } from "./support/playbook-observe"

const controller = useFakeController()

setupPlaybookObserve(controller)

const { setupConfig } = playbookObserveTools(controller)
const button = (name: string) => screen.getByRole("button", { name })
const details = () => screen.getByRole("complementary", { name: "Details" })

const big: ConfigPlaybook = {
  ...playbook("big"), match: { vector: "udp_flood", min_bps: 5e9, source: "fastnetmon" }, unban_hold_seconds: 60, correlation: { min_sources: 2 },
  steps: [{ action: "discard" as const, ttl_seconds: 600 }, { action: "police" as const, rate_bps: 1e6, ttl_seconds: 60 }],
}

beforeEach(() => {
  setupConfig(file([big, playbook("edge"), playbook("rest")]))
  windowWidth(1440)
})

async function open(url = "/config") {
  const app = renderApp(<ConfigPage />, { url })
  await findPlaybooks()

  return app
}

describe("the list and its details", () => {
  it("shows the order, opens one playbook in the address, and gives the focus back", async () => {
    await open()
    expect(itemIds()).toEqual(["big", "edge", "rest"])
    itemButton("edge").focus()
    openPlaybook("edge")
    expect(window.location.search).toBe("?id=edge")
    expect(details()).toHaveTextContent("Number 2 of 3")
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "j" })
    expect(window.location.search).toBe("?id=rest")
    fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })
    expect(window.location.search).toBe("")
    expect(itemButton("rest")).toHaveFocus()
  })

  it("says what is set, that later steps never happen, and where to go on", async () => {
    controller.route("GET", "/v1/config/correlation", () => json({ config: { enabled: true, min_sources: 1, confidence_threshold: 0.5, confidence_decay_half_life_seconds: 300, webhook_adapters: [] }, loaded_at: "2026-12-22T08:00:00Z", revision: "c" }))
    await open("/config?id=big")
    await settle()
    expect(details()).toHaveTextContent(/Size5.Gbps or more5,000,000,000 bps/)
    expect(details()).toHaveTextContent("Detectorfastnetmon")
    expect(details()).toHaveTextContent("2 detectors and 50% confidenceSet for this playbook")
    expect(details()).toHaveTextContent(/If the attack ends, its rule stays for 1.min after the last report, but not past its own time/)
    expect(details()).toHaveTextContent(/half after 5.min/)
    expect(within(details()).getAllByText("Not used today")).toHaveLength(1)
    expect(within(details()).queryByText("Customer")).not.toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Reports of UDP flood by fastnetmon" })).toHaveAttribute("href", "/events?vector=udp_flood&source=fastnetmon")
    expect(screen.getByRole("link", { name: "Rules for UDP flood" })).toHaveAttribute("href", "/mitigations?status=all&q=udp_flood")
  })

  it("says that a playbook from a link is gone", async () => {
    await open("/config?id=old")
    expect(details()).toHaveTextContent("There is no playbook with this name now")
  })

  it("says what is an unsaved change, and what is not", async () => {
    await open("/config?id=edge")
    expect(details()).not.toHaveTextContent("Not saved yet")
    fireEvent.click(button("Move edge up"))
    expect(itemIds()).toEqual(["edge", "big", "rest"])
    expect(details()).toHaveTextContent("Not saved yet")
    expect(details()).toHaveTextContent("Number 1 of 3")
    expect(button("Move edge up")).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(button("Discard"))
    expect(itemIds()).toEqual(["big", "edge", "rest"])
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument()
  })
})

describe("the form", () => {
  it("takes the focus at its place in the order, and gives it to the details", async () => {
    await open()
    editPlaybook("edge")
    const form = screen.getByRole("region", { name: "Edit edge" })
    expect(form).toHaveFocus()
    expect(form.closest("li")).toBe(screen.getAllByRole("listitem").find((item) => item.textContent?.startsWith("2")))
    button("Done").focus()
    fireEvent.click(button("Done"))
    expect(details()).toHaveTextContent("edge")
    expect(itemButton("edge")).toHaveFocus()
  })

  it("lets the next step take the place of the first one", async () => {
    setupConfig(file([{ ...big, steps: [big.steps[0], { ...big.steps[1], require_confidence_at_least: 0.9, require_persistence_seconds: 60 }] }]))
    await open()
    editPlaybook("big")
    fireEvent.click(button("Remove step 1, so that step 2 is used"))
    expect(screen.getByLabelText("Rate (bps)")).toHaveValue(1_000_000)
    // The conditions of a later step are refused on the first one.
    expect(button("Save all")).toBeEnabled()
    expect(screen.queryByRole("button", { name: /^Remove step/ })).not.toBeInTheDocument()
  })

  it("marks the field that has to be put right", async () => {
    await open()
    editPlaybook("edge")
    const [rate, ttl] = [screen.getByLabelText("Rate (bps)"), screen.getByLabelText("Step 1 TTL (seconds)")]
    expect(rate).toBeValid()
    expect(ttl).toBeValid()
    fireEvent.change(rate, { target: { value: "" } })
    fireEvent.change(ttl, { target: { value: "86401" } })
    expect(rate).toBeInvalid()
    expect(ttl).toHaveAttribute("aria-invalid", "true")
    expect(button("Save all")).toBeDisabled()
  })

  it("opens what is seldom set only when something in it is, and names it when it is closed", async () => {
    await open()
    editPlaybook("edge")
    expect(screen.getByLabelText("Customer")).not.toBeVisible()
    fireEvent.click(button("Done"))
    editPlaybook("big")
    expect(screen.getByLabelText("Customer")).toBeVisible()
    expect(screen.getByText("detector fastnetmon")).toBeInTheDocument()
    expect(screen.getByText("1, not used today")).toBeInTheDocument()
    expect(screen.getByText(/It has its own settings for detectors/)).toBeVisible()
  })

  it("has the test beside it, which keeps its sample while it is closed", async () => {
    await open()
    editPlaybook("edge")
    fireEvent.click(button("Test this draft"))
    fireEvent.change(within(details()).getByLabelText("Address or network"), { target: { value: "203.0.113.10" } })
    expect(screen.getByRole("region", { name: "Edit edge" })).toBeVisible()
    fireEvent.click(button("Close details"))
    expect(button("Test this draft")).toHaveFocus()
    fireEvent.click(button("Test a report"))
    expect(within(details()).getByLabelText("Address or network")).toHaveValue("203.0.113.10")
    fireEvent.click(button("Close details"))
    expect(button("Test a report")).toHaveFocus()
  })

  it("keeps an error of the controller with its playbook when the order changes", async () => {
    const message = 'playbook[1] ("edge") step[0]: rate_bps is over the limit'
    controller.route("PUT", PLAYBOOKS, () => json({ code: "validation_failed", error: "invalid", details: { errors: [message, "Another problem"] } }, 400))
    await open()
    editPlaybook("edge")
    fireEvent.change(screen.getByLabelText("Rate (bps)"), { target: { value: "9000000000" } })
    fireEvent.click(button("Done"))
    fireEvent.click(button("Save all"))
    fireEvent.click(await screen.findByRole("button", { name: "Save changes" }))
    await screen.findByText(message)
    fireEvent.click(await screen.findByRole("button", { name: "Move edge up" }))
    expect(itemButton("edge").closest("li")).toHaveTextContent(message)
    expect(itemButton("big").closest("li")).not.toHaveTextContent(message)
    expect(screen.getByRole("region", { name: "Unsaved changes" })).toHaveTextContent("Another problem")
    expect(screen.getAllByText(message)).toHaveLength(1)
  })

  it("tests the draft from its form, whatever was tested before", async () => {
    await open()
    fireEvent.click(button("Test a report"))
    fireEvent.click(screen.getByRole("radio", { name: "Loaded playbooks" }))
    fireEvent.change(within(details()).getByLabelText("Detector"), { target: { value: "fastnetmon" } })
    editPlaybook("edge")
    fireEvent.click(button("Test this draft"))
    expect(screen.getByRole("radio", { name: "Your draft" })).toBeChecked()
    expect(within(details()).getByLabelText("Detector")).toHaveValue("fastnetmon")
  })

  it("tells a playbook without a name from one that is named like its place", async () => {
    setupConfig(file([playbook("#3"), playbook("edge")]))
    await open()
    fireEvent.click(button("Add playbook"))
    fireEvent.click(button("Done"))
    expect(itemIds()).toEqual(["#3", "edge", "##3"])
    expect(details()).toHaveTextContent("No nameNumber 3 of 3")
  })

  it("closes for a new playbook without a name, and finds it again", async () => {
    await open()
    fireEvent.click(button("Add playbook"))
    expect(screen.getByRole("region", { name: "Edit the new playbook" })).toHaveFocus()
    fireEvent.click(button("Done"))
    expect(window.location.search).toBe("?id=%234")
    expect(details()).toHaveTextContent("No nameNumber 4 of 4")
  })
})

describe("on a phone", () => {
  beforeEach(() => windowWidth(390))

  it("opens the form from the sheet, and the sheet goes away", async () => {
    await open()
    fireEvent.click(itemButton("edge"))
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    const form = screen.getByRole("region", { name: "Edit edge" })
    await waitFor(() => expect(form).toContainElement(document.activeElement as HTMLElement))
  })
})

describe("who can do what", () => {
  it.each([["viewer", 0], ["operator", 1]] as const)("shows a %s everything, and no button that does nothing", async (role, tests) => {
    signIn(controller, "credentials", operatorResponse(role))
    await open("/config?id=big")
    expect(details()).toHaveTextContent("Number 1 of 3")
    expect(screen.queryAllByRole("button", { name: /Edit|Move|Remove|Add|Reload|YAML|Save/ })).toHaveLength(0)
    expect(screen.queryAllByRole("button", { name: "Test a report" })).toHaveLength(tests)
    expect(screen.queryAllByRole("link", { name: "Changes to the playbooks" })).toHaveLength(tests)
  })

  it("says that the playbooks are from an earlier read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {})
    signIn(controller, "credentials", operatorResponse("viewer"))
    const app = await open()
    controller.route("GET", PLAYBOOKS, () => failure(500))
    await act(async () => { await app.mutate()("config-playbooks") })
    expect(screen.getByText("The playbooks could not be read again.")).toBeVisible()
    expect(itemIds()).toEqual(["big", "edge", "rest"])
  })
})
