import { screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { EventsContentLive } from "@/components/dashboard/events-content-live"
import { deferred, failure, json, renderApp, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

describe("list states", () => {
  it("shows a failed events fetch as an error rather than an empty list", async () => {
    controller.route("GET", "/v1/events", () => failure(500))
    renderApp(<EventsContentLive />, { withoutAuth: true })
    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load events")
    expect(screen.queryByText("No events yet")).not.toBeInTheDocument()
  })

  it("reports events as loading until a successful empty response arrives", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/events", () => pending.promise)
    renderApp(<EventsContentLive />, { withoutAuth: true })
    expect(await screen.findByRole("status", { name: "Loading events" })).toBeInTheDocument()
    expect(screen.queryByText("No events yet")).not.toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "Search events" })).toBeEnabled()
    pending.resolve(json({ events: [], count: 0, next_cursor: null, has_more: false }))
    expect(await screen.findByText("No events yet")).toBeInTheDocument()
  })
})
