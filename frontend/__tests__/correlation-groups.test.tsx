import { act, fireEvent, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { GroupsTab } from "@/components/dashboard/correlation/groups-tab"
import { failure, json, renderApp, useFakeController } from "./support/fake-controller"
import { correlationTools, sampleGroups, setupCorrelation } from "./support/correlation"

const controller = useFakeController()

setupCorrelation(controller)

const { serveGroups, show } = correlationTools(controller)

describe("GroupsTab", () => {
  it("renders filterable group list", async () => {
    serveGroups(sampleGroups)

    await show(<GroupsTab />, "/v1/signal-groups")

    // Table with data
    expect(screen.getByText("203.0.113.10")).toBeInTheDocument()
    expect(screen.getByText("198.51.100.25")).toBeInTheDocument()
    expect(screen.getByText("88%")).toBeInTheDocument()
    expect(screen.getByText("45%")).toBeInTheDocument()
  })

  it.each([
    [0, "0%", "text-warning"],
    [0.499, "50%", "text-warning"],
    [0.5, "50%", "text-foreground"],
    [0.799, "80%", "text-foreground"],
    [0.8, "80%", "font-medium"],
    [0.95, "95%", "font-medium"],
    [1, "100%", "font-medium"],
    [null, "Unavailable", "text-muted-foreground"],
    [1.5, "Invalid", "text-muted-foreground"],
  ])("classifies confidence %s before rounding its label", async (confidence, label, color) => {
    serveGroups([{ ...sampleGroups[0], derived_confidence: confidence }])
    await show(<GroupsTab />, "/v1/signal-groups")
    expect(screen.getByText(label)).toHaveClass(color)
  })

  it("renders empty state with clear-filters option", async () => {
    serveGroups([])

    await show(<GroupsTab />, "/v1/signal-groups")

    expect(screen.getByText("No signal groups yet")).toBeInTheDocument()
  })

  it("renders loading skeletons", async () => {
    serveGroups("pending")

    const { container } = await show(<GroupsTab />, "/v1/signal-groups")

    const skeletons = container.querySelectorAll("[data-slot='skeleton']")
    expect(skeletons.length).toBeGreaterThan(0)
  })

  it("renders error state", async () => {
    serveGroups(failure(500, "fail"))

    await show(<GroupsTab />, "/v1/signal-groups")

    expect(screen.getByRole("alert")).toHaveTextContent("Unable to load signal groups")
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument()
    expect(screen.queryByText("No signal groups yet")).not.toBeInTheDocument()
  })

  it("shows Load More button when has_more is true", async () => {
    serveGroups(sampleGroups, true)

    await show(<GroupsTab />, "/v1/signal-groups")

    expect(screen.getByText("Load more")).toBeInTheDocument()
  })

  it("keeps Load more usable while a background poll revalidates loaded pages", async () => {
    controller.route("GET", "/v1/signal-groups", ({ query }) => {
      const group = sampleGroups[query.get("cursor") ? 1 : 0]

      return json({ groups: [group], count: 1, next_cursor: group.group_id, has_more: true })
    })
    vi.useFakeTimers()

    try {
      renderApp(<GroupsTab />, { url: "/correlation" })
      await act(() => vi.advanceTimersByTimeAsync(0))
      fireEvent.click(screen.getByRole("button", { name: "Load more" }))
      await act(() => vi.advanceTimersByTimeAsync(0))
      expect(screen.getByText("198.51.100.25")).toBeInTheDocument()
      const loaded = controller.calls("GET", "/v1/signal-groups").length
      serveGroups("pending")
      await act(() => vi.advanceTimersByTimeAsync(5000))
      expect(controller.calls("GET", "/v1/signal-groups").length).toBeGreaterThan(loaded)
      expect(screen.getByRole("button", { name: "Load more" })).toBeEnabled()
    } finally {
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })
})
