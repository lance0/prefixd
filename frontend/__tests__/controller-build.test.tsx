import { cleanup, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import type { JsonValue } from "@/lib/api"
import { BgpSessionStatus } from "@/components/dashboard/bgp-session-status"
import { json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

let served: ReturnType<typeof health>

function health(build?: JsonValue, version = "0.29.0") {
  return {
    status: "healthy",
    version,
    pop: "edge-1",
    uptime_seconds: 10,
    bgp_sessions: {},
    active_mitigations: 0,
    database: "connected",
    gobgp: { status: "connected" },
    auth_mode: "credentials",
    build,
  }
}

beforeEach(() => {
  served = health()
  signIn(controller, "credentials", operatorResponse("viewer"))
  controller.route("GET", "/v1/health/detail", () => json(served))
  controller.route("GET", "/v1/stats", () => json({ total_active: 0, total_mitigations: 0, total_events: 0, pops: [] }))
  controller.route("GET", "/v1/safelist", () => json([]))
  controller.route("GET", "/v1/pops", () => json([]))
})

afterEach(cleanup)

async function adminBuildRow() {
  renderApp(<AdminPage />, { url: "/admin" })

  const label = await screen.findByText("Build")

  return label.closest("div")!
}

describe("Administration controller build identity", () => {
  it.each([
    ["release", "a1b2c3d4e5f6", false, "release a1b2c3d4e5f6 clean"],
    ["main", "f6e5d4c3b2a1", true, "main f6e5d4c3b2a1 dirty"],
  ] as const)("distinguishes %s at the same version 0.29.0", async (channel, commit, dirty, expected) => {
    served = health({ channel, commit, dirty }, "0.29.0")

    const row = await adminBuildRow()

    expect(row).toHaveTextContent(expected)
    expect(screen.getByText("0.29.0")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Check for updates" })).toBeInTheDocument()
  })

  it("shows unknown when an older controller omits build instead of inferring release from the version", async () => {
    served = health()

    const row = await adminBuildRow()

    expect(row).toHaveTextContent("Buildunknown")
    expect(row).not.toHaveTextContent(/release|main|dev|clean|dirty/)
    expect(screen.getByRole("button", { name: "Check for updates" })).toBeInTheDocument()
  })

  it("keeps malformed values out of the page and unknown dirty state distinct from clean", async () => {
    served = health({ channel: "nightly<script>", commit: "ABCDEF123456", dirty: "false" })

    let row = await adminBuildRow()

    expect(row).toHaveTextContent("Buildunknown")
    expect(row).not.toHaveTextContent(/nightly|script|ABCDEF|clean/)
    cleanup()

    served = health({ channel: "main", commit: "abc123", dirty: "false", path: "/private/build" })

    row = await adminBuildRow()

    expect(row).toHaveTextContent("main unknown dirty unknown")
    expect(row).not.toHaveTextContent(/abc123|private|clean/)
    cleanup()

    served = health({ channel: "release", commit: "0123456789ab", dirty: null })

    row = await adminBuildRow()

    expect(row).toHaveTextContent("release 0123456789ab dirty unknown")
    expect(row).not.toHaveTextContent("clean")
  })
})

describe("session strip compact controller build", () => {
  it.each([
    ["release", "a1b2c3d4e5f6", false],
    ["main", "f6e5d4c3b2a1", true],
  ])("shows the validated %s build beside the same controller version", async (channel, commit, dirty) => {
    served = health({ channel, commit, dirty }, "0.29.0")
    renderApp(<BgpSessionStatus />, { url: "/admin" })

    await waitFor(() => {
      expect(screen.getByLabelText("Speaker and controller health"))
        .toHaveTextContent(`Controller v0.29.0 · ${channel} ${commit} ${dirty ? "dirty" : "clean"} · up 10s`)
    })
  })

  it("adds nothing for an older controller and keeps a known commit when the channel is unreadable", async () => {
    served = health()
    renderApp(<BgpSessionStatus />, { url: "/admin" })

    await waitFor(() => {
      expect(screen.getByLabelText("Speaker and controller health")).toHaveTextContent("Controller v0.29.0 · up 10s")
    })

    const strip = screen.getByLabelText("Speaker and controller health")
    expect(strip).not.toHaveTextContent(/release|main|unknown|dirty/)
    cleanup()

    served = health({ channel: "nightly<script>", commit: "0123456789ab", dirty: false })
    renderApp(<BgpSessionStatus />, { url: "/admin" })

    await waitFor(() => {
      expect(screen.getByLabelText("Speaker and controller health"))
        .toHaveTextContent("Controller v0.29.0 · unknown 0123456789ab clean · up 10s")
    })
    expect(screen.getByLabelText("Speaker and controller health")).not.toHaveTextContent(/nightly|script/)
  })
})
