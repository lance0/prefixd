import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import type { AlertingDestination } from "@/lib/api"
import { confirmSaveReview, deferred, settle, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { editCommonNews, editDestination, openDestination } from "./support/detectors"
import { itemButton, windowWidth } from "./support/list-page"

const controller = useFakeController()

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  windowWidth(1440)
})

afterEach(() => {
  cleanup()
})

const destinations: AlertingDestination[] = [
  { type: "pagerduty", routing_key: "***", events_url: "https://example.net/pagerduty" },
  { type: "slack", webhook_url: "***", channel: "#alerts" },
]

/** The row of a destination: its name, what it gets, and its test result. */
const destinationRow = (id: string) => itemButton(id).closest("li")!

/** The button is above the list and in the details. */
async function sendTest(name: string | RegExp) {
  fireEvent.click((await screen.findAllByRole("button", { name }))[0])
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

    await sendTest(/^Send a test message/)

    await waitFor(() => expect(controller.calls("POST", "/v1/config/alerting/test")).toHaveLength(1))
    expect(await within(destinationRow("slack-2")).findByText("Test failed")).toBeVisible()
    // Negative control: the old position-based match showed it on the first card.
    expect(within(destinationRow("pagerduty-1")).queryByText(/^Test/)).toBeNull()
    await openDestination("slack-2")
    expect(screen.getByText("slack returned 404")).toBeVisible()
    await openDestination("pagerduty-1")
    expect(screen.queryByText("slack returned 404")).toBeNull()
    expect(screen.getByText("Not known whether the last alert arrived")).toBeVisible()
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
  await openDestination("pagerduty-1")
  fireEvent.click(screen.getByRole("button", { name: "Remove PagerDuty destination 1" }))
  fireEvent.click(screen.getByRole("button", { name: "Add destination" }))
  fireEvent.click(await screen.findByRole("menuitem", { name: "Discord" }))
  fireEvent.click(screen.getByRole("button", { name: "Done" }))

  await sendTest(/^Send a test message/)

  // Slack is now draft card 0 and still saved destination 1.
  expect(await within(destinationRow("slack-1")).findByText("Test failed")).toBeVisible()
  await openDestination("slack-1")
  expect(screen.getByText("slack test failure")).toBeVisible()
  // Negative controls: draft-position matching put saved destination 0's
  // result on Slack and saved destination 1's on the added Discord card.
  expect(screen.queryByText("pagerduty test failure")).toBeNull()
  expect(within(destinationRow("discord-2")).queryByText(/^Test/)).toBeNull()
  await openDestination("discord-2")
  expect(screen.queryByText(/test failure/)).toBeNull()
})

it("shows no result on draft cards after the saved configuration changes under the draft", async () => {
  let saved = destinations
  controller.route("GET", "/v1/config/alerting", () => json({ destinations: saved, events: [], revision: "alerting-rev-1" }))
  // The saved configuration now holds only Slack, at index 0.
  controller.route("POST", "/v1/config/alerting/test", () =>
    json({ results: [{ index: 0, destination: "slack", status: "error", error: "slack test failure" }] }),
  )
  const app = renderApp(<AlertingConfigPanel />)
  // A change keeps the draft from following the controller.
  fireEvent.click((await editCommonNews()).getByRole("checkbox", { name: /mitigation\.created/ }))
  // Another operator removes PagerDuty while this draft is open.
  saved = [destinations[1]]
  await act(async () => {
    await app.mutate()("alerting-config")
  })
  await waitFor(() => expect(controller.calls("GET", "/v1/config/alerting")).toHaveLength(2))

  await sendTest(/^Send a test message/)
  await waitFor(() => expect(controller.calls("POST", "/v1/config/alerting/test")).toHaveLength(1))
  await settle()

  // The draft still holds both cards, and neither saved position is trusted:
  // the PagerDuty card's old index 0 now names Slack.
  expect(within(destinationRow("pagerduty-1")).queryByText(/^Test/)).toBeNull()
  expect(within(destinationRow("slack-2")).queryByText(/^Test/)).toBeNull()
})

it("discards an in-flight test result when configuration is saved", async () => {
  const pending = deferred<Response>()
  controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
  controller.route("PUT", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-2" }))
  controller.route("POST", "/v1/config/alerting/test", () => pending.promise)
  renderApp(<AlertingConfigPanel />)
  await sendTest(/^Send a test message/)
  await waitFor(() => expect(controller.calls("POST", "/v1/config/alerting/test")).toHaveLength(1))
  fireEvent.click((await editCommonNews()).getByRole("checkbox", { name: /mitigation\.created/ }))
  fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
  confirmSaveReview()
  await screen.findByRole("button", { name: "Change the news for all destinations" })
  pending.resolve(json({ results: [{ index: 1, destination: "slack", status: "error", error: "obsolete test failure" }] }))
  await settle()
  expect(within(destinationRow("slack-2")).queryByText(/^Test/)).toBeNull()
})

describe("alerting panel options", () => {
  it.each(["event.not_owned", "event.outgoing_only", "attack.unprotected", "attack.ending"])("adds %s globally and removes it from an explicit destination filter", async (event) => {
    const saved = [{ ...destinations[0], events: ["mitigation.expired", event] }]
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: saved, events: ["mitigation.created"], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ destinations: saved, events: [], revision: "alerting-rev-2" }))
    renderApp(<AlertingConfigPanel />)
    fireEvent.click((await editCommonNews()).getByRole("checkbox", { name: new RegExp(event) }))
    await editDestination("pagerduty-1")
    const filters = within(screen.getByRole("group", { name: "Its own choice of news" }))
    const toggle = filters.getByRole("checkbox", { name: new RegExp(event) })
    expect(toggle).toBeChecked()
    fireEvent.click(toggle)
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.events).toEqual(["mitigation.created", event])
    expect(body.destinations[0].events).toEqual(["mitigation.expired"])
  })

  it("offers only the events prefixd sends", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)

    const news = await editCommonNews()
    expect(news.getAllByRole("checkbox").map((box) => box.getAttribute("aria-label") ?? document.querySelector(`label[for="${box.id}"] .font-mono`)?.textContent)).toEqual(["mitigation.created", "mitigation.withdrawn", "mitigation.expired", "event.not_owned", "event.outgoing_only", "attack.unprotected", "attack.ending"])
  })

  it("shows the controller's guidance when a save is refused", async () => {
    const guidance = "events[0]: `mitigation.escalated` was removed; list the events to keep or remove the destination."
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ code: "validation_failed", error: "invalid alerting config", details: { errors: [guidance] } }, 400))
    renderApp(<AlertingConfigPanel />)

    fireEvent.click((await editCommonNews()).getByRole("checkbox", { name: /mitigation\.created/ }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()

    expect(await screen.findByText(guidance)).toBeVisible()
  })

  it("labels the Slack channel as legacy-only with an explanation", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)

    await editDestination("slack-2")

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

    await editDestination("pagerduty-1")

    const toggle = screen.getByRole("checkbox", { name: "Problems in prefixd itself" })
    expect(toggle).not.toBeChecked()
    expect(toggle).toHaveAccessibleDescription(/The choice above does not matter for them\..*operations\.degraded.*operations\.recovered/)
    // A native button: in the tab order, and Space or Enter activates it.
    expect(toggle.tagName).toBe("BUTTON")
    expect(toggle).not.toHaveAttribute("tabindex", "-1")
    act(() => toggle.focus())
    expect(toggle).toHaveFocus()
    fireEvent.click(toggle)
    expect(toggle).toBeChecked()

    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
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

    await editDestination("pagerduty-1")
    const toggle = screen.getByRole("checkbox", { name: "Problems in prefixd itself" })
    expect(toggle).toBeChecked()

    // Unchecking and checking again leaves nothing to save, whatever the key order.
    fireEvent.click(toggle)
    expect(screen.getByRole("region", { name: "Unsaved changes" })).toBeVisible()
    fireEvent.click(toggle)
    expect(screen.queryByRole("region", { name: "Unsaved changes" })).toBeNull()

    fireEvent.click(toggle)
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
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
    await openDestination("pagerduty-1")

    expect(within(destinationRow("pagerduty-1")).getByText(/problems in prefixd$/)).toBeVisible()
    expect(within(destinationRow("slack-2")).queryByText(/problems in prefixd/)).toBeNull()
    expect(screen.getByText("Problems, and when they are over")).toBeVisible()
    expect(screen.queryByRole("button", { name: /^(Edit|Remove|Add|Change|Send)/ })).toBeNull()
  })
})

describe("alerting panel saved_index and secret re-entry", () => {
  const twoSlacks: AlertingDestination[] = [
    { saved_index: 0, type: "slack", webhook_url: "***", channel: "#a" },
    { saved_index: 1, type: "slack", webhook_url: "***", channel: "#b" },
  ]

  it("sends saved_index when renaming or deleting Slack cards so each keeps its own URL", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: twoSlacks, events: [], revision: "rev-1" }))
    controller.route("PUT", "/v1/config/alerting", (req) => {
      const parsed = JSON.parse(String(req.body)) as { destinations: AlertingDestination[]; events: string[] }
      return json({
        destinations: parsed.destinations.map((dest, index) => ({ ...dest, saved_index: index })),
        events: parsed.events,
        revision: "rev-2",
      })
    })
    renderApp(<AlertingConfigPanel />)

    // Rename card 1 (#a -> #b) while keeping card 2 (#b), and add a new Discord card.
    await editDestination("slack-1")
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#b" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: "Add destination" }))
    fireEvent.click(await screen.findByRole("menuitem", { name: "Discord" }))
    fireEvent.change(screen.getByLabelText("Webhook URL"), { target: { value: "https://discord.com/api/webhooks/1/new" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))

    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.destinations[0]).toMatchObject({ type: "slack", channel: "#b", webhook_url: "***", saved_index: 0 })
    expect(body.destinations[1]).toMatchObject({ type: "slack", channel: "#b", webhook_url: "***", saved_index: 1 })
    expect(body.destinations[2]).not.toHaveProperty("saved_index")
  })

  it("removes card 2 and renames card 1 to #b while sending saved_index 0", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: twoSlacks, events: [], revision: "rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ destinations: [{ ...twoSlacks[0], channel: "#b", saved_index: 0 }], events: [], revision: "rev-2" }))
    renderApp(<AlertingConfigPanel />)

    await openDestination("slack-2")
    fireEvent.click(screen.getByRole("button", { name: "Remove Slack destination 2" }))
    await editDestination("slack-1")
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#b" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))

    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.destinations).toHaveLength(1)
    expect(body.destinations[0]).toMatchObject({ type: "slack", channel: "#b", webhook_url: "***", saved_index: 0 })
  })

  it("tells the operator which cards need their secret again when saved alerts change under an open draft", async () => {
    let saved = twoSlacks
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: saved, events: [], revision: "rev-1" }))
    const app = renderApp(<AlertingConfigPanel />)

    // Make a draft edit so the draft stays open when the saved configuration changes.
    fireEvent.click((await editCommonNews()).getByRole("checkbox", { name: /mitigation\.created/ }))
    saved = [{ saved_index: 0, type: "slack", webhook_url: "***", channel: "#c" }]
    await act(async () => {
      await app.mutate()("alerting-config")
    })
    await waitFor(() => expect(controller.calls("GET", "/v1/config/alerting")).toHaveLength(2))

    // Both draft cards lost their saved position and still carry redacted secrets.
    expect(await within(destinationRow("slack-1")).findByText("Enter secret again")).toBeVisible()
    expect(within(destinationRow("slack-2")).getByText("Enter secret again")).toBeVisible()

    // Opening card 1 shows the re-entry guidance instead of "Set. Leave it empty to keep it."
    await editDestination("slack-1")
    const input = screen.getByLabelText("Webhook URL")
    expect(input).toHaveAccessibleDescription(/Saved alerts changed; enter this secret again before saving\./)
    expect(screen.queryByText(/Leave it empty to keep it/)).toBeNull()

    // Entering a new secret clears the card's warning while card 2 still warns.
    fireEvent.change(input, { target: { value: "https://hooks.slack.com/services/T1/B1/new" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(within(destinationRow("slack-1")).queryByText("Enter secret again")).toBeNull()
    expect(within(destinationRow("slack-2")).getByText("Enter secret again")).toBeVisible()

    // Saving after `_source` was cleared must not send stale `saved_index` values.
    controller.route("PUT", "/v1/config/alerting", () => json({ code: "validation_failed", error: "invalid", details: { errors: ["destination[1] (slack): webhook_url cannot be kept without saved_index; enter the secret again"] } }, 400))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const body = JSON.parse(String(controller.calls("PUT", "/v1/config/alerting")[0].body))
    expect(body.destinations[0]).not.toHaveProperty("saved_index")
    expect(body.destinations[1]).not.toHaveProperty("saved_index")
  })

  it("asks for the newer version, not for secrets, while another save blocks this draft", async () => {
    let answer = { destinations: twoSlacks, events: [], revision: "rev-1" }
    controller.route("GET", "/v1/config/alerting", () => json(answer))
    const app = renderApp(<AlertingConfigPanel />)

    fireEvent.click((await editCommonNews()).getByRole("checkbox", { name: /mitigation\.created/ }))
    answer = { ...answer, revision: "rev-2" }
    await act(async () => {
      await app.mutate()("alerting-config")
    })

    expect(await screen.findByText("Review the newer version")).toBeVisible()
    expect(screen.queryByText("Enter secret again")).toBeNull()
    expect(screen.getByRole("button", { name: /Save all/ })).toBeDisabled()

    await editDestination("slack-1")
    expect(screen.getByLabelText("Webhook URL")).not.toHaveAccessibleDescription(/enter this secret again/)
  })
})
