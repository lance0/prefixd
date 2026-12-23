import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { expect } from "vitest"
import type { Event } from "@/lib/api"
import { type FakeController, json } from "./fake-controller"
import { itemButton, itemIds } from "./list-page"

/** What the page of the detectors reads beside their settings. */
export function serveDetectorReads(controller: FakeController, events: Event[] = []) {
  controller.route("GET", "/v1/events", ({ query }) => {
    const source = query.get("source")
    const found = events.filter((event) => source === null || event.source === source).slice(0, Number(query.get("limit") ?? 50))

    return json({ events: found, count: found.length, next_cursor: null, has_more: false })
  })
  controller.route("GET", "/v1/signals/corroborator/activity", () => json({ sources: [] }))
  controller.route("GET", "/v1/signals/corroborator/cache", () => json({ total: 0, by_source: [], signals: [] }))
}

/** Opens the details of an alert destination. */
export async function openDestination(id: string) {
  await waitFor(() => expect(itemIds()).toContain(id))
  fireEvent.click(itemButton(id))
}

/** Opens the form of an alert destination, unless it is open. */
export async function editDestination(id: string) {
  await waitFor(() => expect(itemIds()).toContain(id))

  if (itemButton(id).tagName !== "BUTTON") return
  fireEvent.click(itemButton(id))
  fireEvent.click(screen.getByRole("button", { name: /^Edit .+ destination \d+$/ }))
}

/** Opens the choice of news for all destinations. */
export async function editCommonNews() {
  fireEvent.click(await screen.findByRole("button", { name: "Change the news for all destinations" }))

  return within(screen.getByRole("group", { name: "News for all destinations" }))
}
