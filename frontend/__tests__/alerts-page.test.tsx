import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import type { AlertingDestination } from "@/lib/api"
import { editCommonNews, editDestination, openDestination } from "./support/detectors"
import { confirmSaveReview, deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"

const controller = useFakeController()
const ALERTING = "/v1/config/alerting"
const TEST = "/v1/config/alerting/test"

const slack: AlertingDestination = { type: "slack", webhook_url: "***", channel: "#ddos" }
const pager: AlertingDestination = { type: "pagerduty", routing_key: "***", events_url: "https://events.example.net/v2/enqueue", events: ["mitigation.created", "event.not_owned"], operations: true }
const hook: AlertingDestination = { type: "generic", url: "***", secret: "***", headers: { "X-Token": "***" } }

const serve = (destinations: AlertingDestination[], events: string[] = [], revision = "rev-a") => controller.route("GET", ALERTING, () => json({ destinations, events, revision }))
const puts = () => controller.calls("PUT", ALERTING).map((request) => JSON.parse(request.body ?? ""))
const details = () => screen.getByRole("complementary", { name: "Details" })
const row = (id: string) => itemButton(id).closest("li")!

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  windowWidth(1440)
  serve([slack, pager, hook], ["mitigation.created"])
  controller.route("PUT", ALERTING, (request) => json({ ...JSON.parse(request.body ?? ""), revision: "rev-b" }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], total_playbooks: 0, loaded_at: "2026-12-23T08:00:00Z", revision: "p" }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
})

async function open(url = "/config?tab=alerting") {
  const app = renderApp(<main id="main-content" tabIndex={-1}><ConfigPage /></main>, { url })
  await waitFor(() => expect(itemIds()).toContain("slack-1"))
  await settle()

  return app
}

async function save() {
  fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
  confirmSaveReview()
  await waitFor(() => expect(puts()).toHaveLength(1))

  return puts()[0]
}

describe("where the news goes", () => {
  it("has one line for each destination, with what it gets", async () => {
    await open()
    expect(itemIds()).toEqual(["slack-1", "pagerduty-2", "generic-3"])
    expect(row("slack-1")).toHaveTextContent("#ddos")
    expect(row("slack-1")).toHaveTextContent(/New rule$/)
    expect(row("pagerduty-2")).toHaveTextContent("New rule, attack on an unlisted address, problems in prefixd")
    expect(screen.getByText("2 of 3 destinations use this. The others have a choice of their own.")).toBeVisible()
  })

  it("does not claim that an alert arrived, and tells what is known of the secrets", async () => {
    await open("/config?tab=alerting&id=generic-3")
    expect(details()).toHaveTextContent("Not known whether the last alert arrived")
    expect(details()).toHaveTextContent("URLSet")
    expect(details()).toHaveTextContent("Signing secretNot known whether one is set")
    expect(details()).toHaveTextContent("X-Token")
    expect(document.body.innerHTML).not.toContain("***")
  })

  it("names the variable of a secret and keeps its field away", async () => {
    serve([{ ...slack, webhook_url_env: "SLACK_URL" }])
    await open("/config?tab=alerting&id=slack-1")
    expect(details()).toHaveTextContent("From a variableSLACK_URL")
    await editDestination("slack-1")
    expect(screen.queryByLabelText("Webhook URL")).not.toBeInTheDocument()
    expect(screen.getByText(/The controller reads it from its variable/)).toHaveTextContent("SLACK_URL")
  })

  it("warns when no destination hears about prefixd itself", async () => {
    serve([slack])
    await open()
    expect(screen.getByText("No destination hears about problems in prefixd itself")).toBeVisible()
    serve([])
  })

  it("says that nothing is sent without a destination", async () => {
    serve([])
    renderApp(<ConfigPage />, { url: "/config?tab=alerting" })
    expect(await screen.findByText("No alerts are sent")).toBeVisible()
    expect(screen.queryByRole("button", { name: /^Send/ })).not.toBeInTheDocument()
    expect(screen.queryByText(/No destination hears/)).not.toBeInTheDocument()
  })

  it("keeps the old list for a viewer and says that it is old", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    const { mutate } = await open()
    expect(screen.queryByRole("button", { name: /^(Add|Edit|Remove|Change|Send)/ })).not.toBeInTheDocument()
    controller.route("GET", ALERTING, () => failure(503))
    await act(async () => { await mutate()("alerting-config").catch(() => {}) })
    expect(await screen.findByText("The alerts could not be read again.")).toBeVisible()
    expect(itemButton("slack-1")).toBeVisible()
  })
})

describe("the test", () => {
  it("says that it sends real messages, and shows the answer at each destination", async () => {
    const answer = deferred<Response>()
    controller.route("POST", TEST, () => answer.promise)
    await open("/config?tab=alerting&id=pagerduty-2")
    const [button] = screen.getAllByRole("button", { name: "Send a test message to all 3" })
    fireEvent.click(button)
    expect(button).toBeDisabled()
    expect(button).toHaveTextContent("Sending…")
    answer.resolve(json({ results: [{ index: 0, destination: "slack", status: "ok", error: null }, { index: 1, destination: "pagerduty", status: "error", error: "pagerduty returned 403" }] }))
    expect(await within(row("slack-1")).findByText("Test accepted")).toBeVisible()
    expect(within(row("pagerduty-2")).getByText("Test failed")).toBeVisible()
    expect(details()).toHaveTextContent("The test message failedpagerduty returned 403")
    // No answer for this one, so nothing is said.
    expect(row("generic-3")).not.toHaveTextContent(/Test/)
  })

  it("warns that it can page someone, where there is a pager", async () => {
    await open("/config?tab=alerting&id=slack-1")
    expect(screen.getAllByText(/PagerDuty can page whoever is on call\./)).toHaveLength(2)
    expect(details()).toHaveTextContent("The controller can only test all of them together.")
  })

  it("is not offered for a destination that is not saved, and says what it uses for a changed one", async () => {
    await open()
    await editDestination("slack-1")
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#mine" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(row("slack-1")).toHaveTextContent("Not saved")
    expect(row("pagerduty-2")).not.toHaveTextContent("Not saved")
    expect(details()).toHaveTextContent("Until then a test uses what is saved.")
    expect(within(details()).getByRole("button", { name: "Send a test message to all 3 as saved" })).toBeEnabled()
    fireEvent.click(screen.getByRole("button", { name: "Add destination" }))
    fireEvent.click(await screen.findByRole("menuitem", { name: "Discord" }))
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(details()).toHaveTextContent("Until then nothing is sent there, not even a test.")
    expect(details()).not.toHaveTextContent("Not known whether")
    expect(within(details()).queryByRole("button", { name: /^Send/ })).not.toBeInTheDocument()
  })

  it("does not call a test without an answer a failed destination", async () => {
    controller.route("POST", TEST, () => json({ code: "rate_limited", error: "wait 30 seconds" }, 429))
    await open()
    fireEvent.click(screen.getByRole("button", { name: "Send a test message to all 3" }))
    expect(await screen.findByText(/The test could not be run\./)).toBeVisible()
    expect(screen.queryByText("Test failed")).not.toBeInTheDocument()
  })
})

describe("changing a destination", () => {
  it("keeps a secret that is not typed, also after typing and deleting", async () => {
    await open()
    await editDestination("generic-3")
    const url = screen.getByLabelText("URL")
    expect(url).toHaveValue("")
    fireEvent.change(url, { target: { value: "https://example.net/new" } })
    expect(screen.getByRole("region", { name: "Unsaved changes" })).toBeVisible()
    fireEvent.change(url, { target: { value: "" } })
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText("HMAC Secret (optional)"), { target: { value: "typed" } })
    expect((await save()).destinations).toEqual([
      { ...slack, saved_index: 0 },
      { ...pager, saved_index: 1 },
      { ...hook, secret: "typed", saved_index: 2 },
    ])
  })

  it("removes the signing secret only on purpose, and takes that back", async () => {
    await open()
    await editDestination("generic-3")
    fireEvent.click(screen.getByRole("button", { name: "Remove the secret" }))
    expect(screen.getByText("It will be removed when you save.")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Keep the secret" }))
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Remove the secret" }))
    expect((await save()).destinations[2]).toEqual({ ...hook, secret: "", saved_index: 2 })
  })

  it("lets a stored event go that prefixd never sends or does not know", async () => {
    serve([{ ...slack, events: ["config.reloaded", "attack.started", "mitigation.created"] }])
    await open()
    await editDestination("slack-1")
    const others = within(screen.getByRole("group", { name: "Others" }))
    expect(others.getAllByRole("checkbox")).toHaveLength(2)
    expect(others.getByRole("checkbox", { name: "config.reloaded" })).toHaveAccessibleDescription("prefixd never sends it")
    fireEvent.click(others.getByRole("checkbox", { name: "attack.started" }))
    expect((await save()).destinations[0].events).toEqual(["config.reloaded", "mitigation.created"])
  })

  it("moves the focus into the form, and back to the row or the button", async () => {
    await open()
    await editDestination("slack-1")
    expect(screen.getByRole("region", { name: "Edit Slack destination 1" })).toHaveFocus()
    expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(itemButton("slack-1")).toHaveFocus()
    expect(details()).toHaveTextContent("Slack")
    await editCommonNews()
    expect(screen.getByRole("group", { name: "News for all destinations" })).toHaveFocus()
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(screen.getByRole("button", { name: "Change the news for all destinations" })).toHaveFocus()
  })

  it("puts a refusal at the field of its destination, wherever that is now", async () => {
    controller.route("PUT", ALERTING, () => json({ code: "validation_failed", error: "invalid", details: { errors: ["destination[1] (generic): url must use https", "destination[1] (generic): cannot resolve redacted header X-Token", "destination[0] (pagerduty): routing_key is empty", "events[0]: unknown"] } }, 400))
    await open()
    await openDestination("slack-1")
    fireEvent.click(screen.getByRole("button", { name: "Remove Slack destination 1" }))
    await editDestination("generic-2")
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    const url = screen.getByLabelText("URL")
    await waitFor(() => expect(url).toHaveAttribute("aria-invalid", "true"))
    expect(url).toHaveAccessibleDescription(/^url must use https/)
    expect(screen.getByRole("region", { name: "Edit Generic webhook destination 2" })).toHaveTextContent("cannot resolve redacted header X-Token")
    expect(row("pagerduty-1")).toHaveTextContent("routing_key is empty")
    expect(screen.getByRole("region", { name: "Unsaved changes" })).toHaveTextContent("events[0]: unknown")
    expect(screen.getByRole("region", { name: "Unsaved changes" })).not.toHaveTextContent("url must use https")
  })

  it("follows the controller with the same form open while nothing is changed", async () => {
    const { mutate } = await open()
    await editDestination("slack-1")
    serve([{ ...slack, channel: "#newer" }, pager], [], "rev-c")
    await act(async () => { await mutate()("alerting-config") })
    expect(await screen.findByDisplayValue("#newer")).toBeVisible()
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#mine" } })
    expect((await save()).revision).toBe("rev-c")
  })

  it("discards the draft and gives the focus to the page", async () => {
    await open()
    await openDestination("slack-1")
    fireEvent.click(screen.getByRole("button", { name: "Remove Slack destination 1" }))
    expect(itemIds()).toEqual(["pagerduty-1", "generic-2"])
    screen.getByRole("button", { name: "Discard" }).focus()
    fireEvent.click(screen.getByRole("button", { name: "Discard" }))
    expect(itemIds()).toEqual(["slack-1", "pagerduty-2", "generic-3"])
    expect(screen.getByRole("main")).toHaveFocus()
  })
})

it("shows no details on a phone while the playbooks are open", async () => {
  windowWidth(390)
  await open()
  await openDestination("slack-1")
  fireEvent.click(screen.getByRole("button", { name: "Remove Slack destination 1" }))
  act(() => window.history.pushState(null, "", "/config?id=pagerduty-1"))
  await waitFor(() => expect(screen.getByText("There is no playbook with this name now")).toBeVisible())
  await settle()
  expect(screen.getAllByRole("dialog", { hidden: true })).toHaveLength(1)
})
