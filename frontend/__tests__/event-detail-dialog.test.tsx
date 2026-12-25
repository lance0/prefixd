import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import type { Event } from "@/lib/api"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, windowWidth } from "./support/list-page"

const controller = useFakeController()

const events: Event[] = [1, 2, 3].map((n) => ({
  event_id: `event-${n}`, external_event_id: null, pop: "iad1", action: "ban", source: "fastnetmon",
  event_timestamp: new Date(Date.UTC(2026, 9, 22, 12) - n * 1000).toISOString(),
  ingested_at: new Date(Date.UTC(2026, 9, 22, 12) - n * 1000).toISOString(),
  victim_ip: `203.0.113.${n}`, vector: "udp_flood", protocol: 17, bps: 1000, pps: 10,
  top_dst_ports_json: "[53]", confidence: 0.9,
}))

let served: Event[] = events

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("operator"))
  served = events
  controller.route("GET", "/v1/events", () => json({ events: served, count: served.length, next_cursor: null, has_more: false }))
})

/** Keyboard activation of a native button: focus it, then the click Enter or Space dispatches. */
async function openByKeyboard(id: string) {
  await waitFor(() => itemButton(id))
  const opener = itemButton(id)
  opener.focus()
  fireEvent.click(opener)

  return opener
}

const page = (url = "/events") => renderApp(<main id="main-content" tabIndex={-1}><EventsContentLive /></main>, { url })

describe("the details of a report on a phone", () => {
  beforeEach(() => windowWidth(390))

  it("move focus into a named modal dialog, contain Tab and restore the opener on Escape", async () => {
    page()
    const opener = await openByKeyboard("event-2")
    const dialog = await screen.findByRole("dialog", { name: "203.0.113.2" })
    await waitFor(() => expect(dialog).toHaveFocus())
    // The covered background leaves the accessibility tree.
    expect(screen.queryAllByRole("table")).toHaveLength(0)

    const first = within(dialog).getByRole("button", { name: "Close details" })
    const last = within(dialog).getByRole("link", { name: "Changes about this address" })
    last.focus()

    // jsdom dispatches Tab but does not advance focus into the adjacent focus guard.
    if (fireEvent.keyDown(last, { key: "Tab" }) && dialog.nextElementSibling instanceof HTMLElement) dialog.nextElementSibling.focus()
    expect(first).toHaveFocus()

    if (fireEvent.keyDown(first, { key: "Tab", shiftKey: true }) && dialog.previousElementSibling instanceof HTMLElement) dialog.previousElementSibling.focus()
    expect(last).toHaveFocus()

    fireEvent.keyDown(last, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await waitFor(() => expect(opener).toHaveFocus())
    expect(window.location.search).toBe("")
  })

  it("open from a link, and close back to the page", async () => {
    served = events.slice(0, 2)
    page("/events?id=event-3")
    const dialog = await screen.findByRole("dialog")
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await waitFor(() => expect(screen.getByRole("main")).toContainElement(document.activeElement as HTMLElement))
  })
})

describe("the details of a report beside the list", () => {
  beforeEach(() => windowWidth(1440))

  it("stay open across live updates of the selected report", async () => {
    const { mutate } = page()
    await openByKeyboard("event-2")
    served = events.map((e) => (e.event_id === "event-2" ? { ...e, bps: 5_000_000_000 } : e))
    await act(async () => { await mutate()(() => true) })
    expect(screen.getByRole("complementary", { name: "Details" })).toHaveTextContent(/5,000,000,000.bps/)
  })

  it("stay open when the report leaves the loaded rows, since it is read by its ID", async () => {
    const { mutate } = page()
    await openByKeyboard("event-2")
    controller.route("GET", "/v1/events", ({ query }) => {
      const rows = events.filter((e) => (query.get("q") ? e.event_id === query.get("q") : e.event_id !== "event-2"))

      return json({ events: rows, count: rows.length, next_cursor: null, has_more: false })
    })
    await act(async () => { await mutate()(() => true) })
    expect(itemIds()).toEqual(["event-1", "event-3"])
    expect(await within(screen.getByRole("complementary", { name: "Details" })).findByRole("heading", { name: "203.0.113.2" })).toBeInTheDocument()
  })

  it("follow J and K, keep the filters, and give the focus back on Escape", async () => {
    page("/events?vector=udp_flood")
    await openByKeyboard("event-1")
    fireEvent.keyDown(document.activeElement!, { key: "j" })
    expect(itemButton("event-2")).toHaveFocus()
    expect(window.location.search).toBe("?vector=udp_flood&id=event-2")
    fireEvent.keyDown(document.activeElement!, { key: "k" })
    expect(window.location.search).toBe("?vector=udp_flood&id=event-1")
    // From inside the details, which are gone after it.
    within(screen.getByRole("complementary", { name: "Details" })).getByRole("button", { name: /close/i }).focus()
    expect(itemButton("event-1")).not.toHaveFocus()
    fireEvent.keyDown(document.activeElement!, { key: "Escape" })
    expect(screen.queryByRole("complementary")).not.toBeInTheDocument()
    expect(itemButton("event-1")).toHaveFocus()
    expect(window.location.search).toBe("?vector=udp_flood")
  })
})
