import { choose } from "./support/native-select"
import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import type { AlertingDestination } from "@/lib/api"
import { confirmSaveReview, deferred, inToast, settle, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
})

afterEach(() => {
  cleanup()
})

const destinations: AlertingDestination[] = [
  { type: "pagerduty", routing_key: "***", events_url: "https://example.net/pagerduty" },
  { type: "slack", webhook_url: "***", channel: "#alerts" },
]

/** The row that holds a destination's name, summary and test result. */
function destinationRow(label: string) {
  return screen.getByText(label, { selector: ":not(option)" }).parentElement!.parentElement!
}

describe("alerting panel test results", () => {
  it("puts a result on the destination its configuration index names", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    // Two destinations, one result. The result array position is 0, and the
    // matching destination's configuration position is 1.
    controller.route("POST", "/v1/config/alerting/test", () =>
      json({ results: [{ index: 1, destination: "slack", status: "error", error: "slack returned 404" }] }),
    )
    renderApp(<AlertingConfigPanel />)

    fireEvent.click(await screen.findByRole("button", { name: "Test" }))

    await waitFor(() => expect(controller.calls("POST", "/v1/config/alerting/test")).toHaveLength(1))
    expect(await within(destinationRow("Slack")).findByText("slack returned 404")).toBeVisible()
    // Negative control: the old position-based match showed it on the first card.
    expect(within(destinationRow("PagerDuty")).queryByText("slack returned 404")).toBeNull()
  })
})

it("matches edit-mode results to the saved destination each card came from", async () => {
  controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
  // Test runs the saved configuration, so results name saved positions.
  controller.route("POST", "/v1/config/alerting/test", () =>
    json({
      results: [
        { index: 0, destination: "pagerduty", status: "error", error: "pagerduty test failure" },
        { index: 1, destination: "slack", status: "error", error: "slack test failure" },
      ],
    }),
  )
  renderApp(<AlertingConfigPanel />)
  fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
  fireEvent.click(screen.getByRole("button", { name: "Remove PagerDuty destination 1" }))
  await choose(screen.getByRole("combobox"), "Discord")
  fireEvent.click(screen.getByRole("button", { name: "Done" }))

  fireEvent.click(screen.getByRole("button", { name: "Test" }))

  // Slack is now draft card 0 and still saved destination 1.
  expect(await within(destinationRow("Slack")).findByText("slack test failure")).toBeVisible()
  // Negative controls: draft-position matching put saved destination 0's
  // result on Slack and saved destination 1's on the added Discord card.
  expect(screen.queryByText("pagerduty test failure")).toBeNull()
  expect(within(destinationRow("Discord")).queryByText("slack test failure")).toBeNull()
  expect(within(destinationRow("Discord")).queryByText(/test failure/)).toBeNull()
})

it("shows no result on draft cards after the saved configuration changes under the draft", async () => {
  let saved = destinations
  controller.route("GET", "/v1/config/alerting", () => json({ destinations: saved, events: [], revision: "alerting-rev-1" }))
  // The saved configuration now holds only Slack, at index 0.
  controller.route("POST", "/v1/config/alerting/test", () =>
    json({ results: [{ index: 0, destination: "slack", status: "error", error: "slack test failure" }] }),
  )
  const app = renderApp(<AlertingConfigPanel />)
  fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
  // Another operator removes PagerDuty while this draft is open.
  saved = [destinations[1]]
  await act(async () => {
    await app.mutate()("alerting-config")
  })
  await waitFor(() => expect(controller.calls("GET", "/v1/config/alerting")).toHaveLength(2))

  fireEvent.click(screen.getByRole("button", { name: "Test" }))
  await waitFor(() => expect(controller.calls("POST", "/v1/config/alerting/test")).toHaveLength(1))
  await settle()

  // The draft still holds both cards, and neither saved position is trusted:
  // the PagerDuty card's old index 0 now names Slack.
  expect(within(destinationRow("PagerDuty")).queryByText("slack test failure")).toBeNull()
  expect(screen.queryByText("slack test failure")).toBeNull()
})

it("discards an in-flight test result when configuration is saved", async () => {
  const pending = deferred<Response>()
  controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
  controller.route("PUT", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-2" }))
  controller.route("POST", "/v1/config/alerting/test", () => pending.promise)
  renderApp(<AlertingConfigPanel />)
  fireEvent.click(await screen.findByRole("button", { name: "Test" }))
  await waitFor(() => expect(controller.calls("POST", "/v1/config/alerting/test")).toHaveLength(1))
  fireEvent.click(screen.getByRole("button", { name: "Edit" }))
  fireEvent.click(screen.getByRole("checkbox", { name: "mitigation.created" }))
  fireEvent.click(screen.getByRole("button", { name: "Save" }))
  confirmSaveReview()
  await screen.findByRole("button", { name: "Edit" })
  pending.resolve(json({ results: [{ index: 1, destination: "slack", status: "error", error: "obsolete test failure" }] }))
  await settle()
  expect(screen.queryByText("obsolete test failure")).toBeNull()
})

describe("alerting panel options", () => {
  it.each(["event.not_owned", "event.outgoing_only", "attack.unprotected"])("adds %s globally and removes it from an explicit destination filter", async (event) => {
    const saved = [{ ...destinations[0], events: ["mitigation.expired", event] }]
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: saved, events: ["mitigation.created"], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ destinations: saved, events: [], revision: "alerting-rev-2" }))
    renderApp(<AlertingConfigPanel />)
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("checkbox", { name: event }))
    fireEvent.click(screen.getByRole("button", { name: "Edit PagerDuty destination 1" }))
    const filters = within(screen.getByRole("group", { name: "Per-Destination Events" }))
    const toggle = filters.getByRole("checkbox", { name: event })
    expect(toggle).toBeChecked()
    fireEvent.click(toggle)
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.events).toEqual(["mitigation.created", event])
    expect(body.destinations[0].events).toEqual(["mitigation.expired"])
  })

  it("offers only the events prefixd sends", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)

    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))

    expect(screen.getByRole("checkbox", { name: "mitigation.created" })).toBeVisible()
    expect(screen.getByRole("checkbox", { name: "mitigation.withdrawn" })).toBeVisible()
    expect(screen.getByRole("checkbox", { name: "mitigation.expired" })).toBeVisible()
    expect(screen.queryByRole("checkbox", { name: "mitigation.escalated" })).toBeNull()
    expect(screen.queryByRole("checkbox", { name: "config.reloaded" })).toBeNull()
    expect(screen.queryByRole("checkbox", { name: "guardrail.rejected" })).toBeNull()
  })

  it("shows the controller's guidance when a save is refused", async () => {
    const guidance = "events[0]: `mitigation.escalated` was removed; list the events to keep or remove the destination."
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ code: "validation_failed", error: "invalid alerting config", details: { errors: [guidance] } }, 400))
    renderApp(<AlertingConfigPanel />)

    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("checkbox", { name: "mitigation.created" }))
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    confirmSaveReview()

    expect(await screen.findByText(guidance, inToast)).toBeVisible()
  })

  it("labels the Slack channel as legacy-only with an explanation", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)

    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit Slack destination 2" }))

    const channel = screen.getByLabelText("Channel (legacy only)", { exact: true })
    expect(channel).toHaveValue("#alerts")
    expect(channel).toHaveAccessibleDescription(
      "Kept for legacy Slack integrations. An app's incoming webhook always posts to the channel it was created for and ignores this.",
    )
  })
})

describe("alerting panel operational incidents", () => {
  it("opts one destination in with a labeled, keyboard-focusable checkbox", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-2" }))
    renderApp(<AlertingConfigPanel />)

    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit PagerDuty destination 1" }))

    const toggle = screen.getByRole("checkbox", { name: "Operational incidents" })
    expect(toggle).not.toBeChecked()
    expect(toggle).toHaveAccessibleDescription(/operations\.degraded.*operations\.recovered.*Event filters do not apply/)
    // A native button: in the tab order, and Space or Enter activates it.
    expect(toggle.tagName).toBe("BUTTON")
    expect(toggle).not.toHaveAttribute("tabindex", "-1")
    act(() => toggle.focus())
    expect(toggle).toHaveFocus()
    fireEvent.click(toggle)
    expect(toggle).toBeChecked()

    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.destinations[0].operations).toBe(true)
    // The other destination is unchanged: no key, not `false`.
    expect(body.destinations[1]).not.toHaveProperty("operations")
  })

  it("shows the opt-in and removes it cleanly when unchecked", async () => {
    // The saved key comes first, so unchecking and checking again moves it to the end.
    const opted: AlertingDestination[] = [{ operations: true, ...destinations[0] }, destinations[1]]
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: opted, events: [], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-2" }))
    renderApp(<AlertingConfigPanel />)

    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit PagerDuty destination 1" }))
    const toggle = screen.getByRole("checkbox", { name: "Operational incidents" })
    expect(toggle).toBeChecked()

    // Unchecking and checking again leaves nothing to save, whatever the key order.
    fireEvent.click(toggle)
    expect(screen.getByText("Unsaved changes")).toBeVisible()
    fireEvent.click(toggle)
    expect(screen.queryByText("Unsaved changes")).toBeNull()
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(toggle)
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.destinations[0]).not.toHaveProperty("operations")
  })

  it("marks an opted-in destination in the read-only view", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    const opted: AlertingDestination[] = [{ ...destinations[0], operations: true }, destinations[1]]
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: opted, events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)
    await screen.findByText("PagerDuty")

    expect(within(destinationRow("PagerDuty").parentElement!).getByText("operational incidents")).toBeVisible()
    expect(within(destinationRow("Slack").parentElement!).queryByText("operational incidents")).toBeNull()
  })
})
