import { screen, waitFor } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { SignalsTab } from "@/components/dashboard/correlation/signals-tab"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { deferred, failure, json, operatorResponse, settle, signIn, useFakeController } from "./support/fake-controller"
import { correlationTools, sampleConfig, sampleGroups, samplePlaybooks, setupCorrelation } from "./support/correlation"

const controller = useFakeController()

setupCorrelation(controller)

const { serveConfig, serveEvents, serveGroups, show } = correlationTools(controller)

describe("SignalsTab", () => {
  it("renders source status cards with health indicators", async () => {
    serveGroups(sampleGroups)

    await show(<SignalsTab />, "/v1/config/correlation")

    // Source cards visible (may appear in both cards and weight viz)
    expect(screen.getAllByText("fastnetmon").length).toBeGreaterThan(0)
    expect(screen.getAllByText("alertmanager").length).toBeGreaterThan(0)

    // Type badges
    expect(screen.getByText("detector")).toBeInTheDocument()
    expect(screen.getByText("telemetry")).toBeInTheDocument()

    // Weight display
    expect(screen.getAllByText("1.0").length).toBeGreaterThan(0)
    expect(screen.getAllByText("0.8").length).toBeGreaterThan(0)
  })

  // JSON cannot carry NaN, so the API's invalid confidence is an out-of-range fraction.
  it("preserves zero, missing and invalid confidence in recent signals", async () => {
    serveGroups([0.95, 0, null, 1.5].map((confidence, index) => ({
      ...sampleGroups[0], group_id: `group-${index}`, derived_confidence: confidence,
    })))
    await show(<SignalsTab />, "/v1/signal-groups")

    for (const label of ["95%", "0%", "Unavailable", "Invalid"]) {
      expect(screen.getByText(label)).toBeInTheDocument()
    }
  })

  it("renders loading skeletons while fetching", async () => {
    serveConfig("pending")
    serveGroups("pending")

    const { container } = await show(<SignalsTab />, "/v1/signal-groups")

    // Skeleton elements are rendered
    const skeletons = container.querySelectorAll("[data-slot='skeleton']")
    expect(skeletons.length).toBeGreaterThan(0)
  })

  it("renders empty state when no sources configured", async () => {
    serveConfig({ ...sampleConfig, sources: {} })
    serveEvents([])
    serveGroups([])

    await show(<SignalsTab />, "/v1/config/correlation")

    expect(screen.getByText("No signal sources configured")).toBeInTheDocument()
  })

  it("renders error state on fetch failure", async () => {
    serveConfig(failure(500, "fail"))
    serveGroups([])

    await show(<SignalsTab />, "/v1/config/correlation")

    expect(screen.getByText("Unable to load signal sources")).toBeInTheDocument()
  })

  it("renders recent signals table with group data", async () => {
    serveGroups(sampleGroups)

    await show(<SignalsTab />, "/v1/signal-groups")

    // Table headers
    expect(screen.getByText("Victim IP")).toBeInTheDocument()
    expect(screen.getByText("Vector")).toBeInTheDocument()

    // Group data
    expect(screen.getByText("203.0.113.10")).toBeInTheDocument()
    expect(screen.getByText("198.51.100.25")).toBeInTheDocument()
    expect(screen.getByText("udp flood")).toBeInTheDocument()
    expect(screen.getByText("syn flood")).toBeInTheDocument()
  })
})

describe("ConfigTab", () => {
  it("renders correlation settings form (admin)", async () => {
    await show(<ConfigTab />, "/v1/config/correlation")

    // Settings section
    expect(screen.getByText("Correlation settings")).toBeInTheDocument()
    expect(screen.getByText("Enabled")).toBeInTheDocument()

    // Form fields
    expect(screen.getByLabelText("Window (seconds)")).toBeInTheDocument()
    expect(screen.getByLabelText("Min sources")).toBeInTheDocument()
    expect(screen.getByLabelText("Confidence threshold")).toBeInTheDocument()

    // Signal sources section
    expect(screen.getByText("Signal sources")).toBeInTheDocument()
    expect(screen.getByText("Add source")).toBeInTheDocument()
  })

  it("shows read-only message for non-admin", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))

    await show(<ConfigTab />, "/v1/config/correlation")
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
    await settle()

    expect(screen.getByText("Admin access required to edit settings")).toBeInTheDocument()
    // Add Source button should not be present for non-admin
    expect(screen.queryByText("Add source")).not.toBeInTheDocument()
  })

  it("renders per-playbook overrides with link to Playbooks tab", async () => {
    await show(<ConfigTab />, "/v1/config/playbooks")

    expect(screen.getByText("Per-playbook overrides")).toBeInTheDocument()
    expect(screen.getByText("udp_flood_default")).toBeInTheDocument()
    expect(screen.getByText("Edit in playbooks")).toBeInTheDocument()
  })

  it("labels overrides of observing playbooks", async () => {
    controller.route("GET", "/v1/config/playbooks", () => json({
      ...samplePlaybooks,
      playbooks: [{ ...samplePlaybooks.playbooks[0], name: "udp_observe_only", mode: "observe" }],
    }))

    await show(<ConfigTab />, "/v1/config/playbooks")

    expect(screen.getByText("udp_observe_only").parentElement).toHaveTextContent("Observe")
  })

  it("renders source CRUD cards for admin", async () => {
    await show(<ConfigTab />, "/v1/config/correlation")

    // Source cards
    expect(screen.getByText("fastnetmon")).toBeInTheDocument()
    expect(screen.getByText("alertmanager")).toBeInTheDocument()

    // Edit and Remove buttons visible for admin
    expect(screen.getAllByText("Edit").length).toBe(2)
    expect(screen.getAllByText("Remove").length).toBe(2)
  })

  it("renders loading state", async () => {
    serveConfig("pending")
    controller.route("GET", "/v1/config/playbooks", () => deferred<Response>().promise)

    const { container } = await show(<ConfigTab />, "/v1/config/correlation")

    const skeletons = container.querySelectorAll("[data-slot='skeleton']")
    expect(skeletons.length).toBeGreaterThan(0)
  })
})
