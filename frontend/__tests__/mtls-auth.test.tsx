import { afterEach, describe, expect, it } from "vitest"
import { fireEvent, screen, waitFor } from "@testing-library/react"
import { RequireAuth } from "@/components/require-auth"
import { AUTH_RETRYING_MESSAGE } from "@/components/auth-retrying-notice"
import { useAuth } from "@/hooks/use-auth"
import { usePermissions } from "@/hooks/use-permissions"
import type { OperatorRole } from "@/lib/auth"
import { failure, json, operatorResponse, renderApp, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

interface AuthProbeHandle {
  auth?: ReturnType<typeof useAuth>
  permissions?: ReturnType<typeof usePermissions>
}

const probe: AuthProbeHandle = {}

function Probe() {
  probe.auth = useAuth()
  probe.permissions = usePermissions()

  return null
}

function health(mode: string) {
  controller.route("GET", "/v1/health", () => json({ status: "ok", version: "test", auth_mode: mode }))
}

function renderProtected() {
  return renderApp(
    <>
      <Probe />
      <RequireAuth>
        <div>Protected</div>
      </RequireAuth>
    </>,
  )
}

describe("mTLS dashboard authentication", () => {
  afterEach(() => {
    probe.auth = undefined
    probe.permissions = undefined
  })

  it.each(["admin", "viewer"] as const)("reaches the dashboard through RequireAuth with the server's mTLS %s role", async (role: OperatorRole) => {
    health("mtls")
    controller.route("GET", "/v1/auth/me", () => json(operatorResponse(role, "mtls-client")))
    const { router } = renderProtected()

    expect(await screen.findByText("Protected")).toBeInTheDocument()
    expect(router.push).not.toHaveBeenCalled()
    expect(probe.auth?.isAuthenticated).toBe(true)
    expect(probe.auth?.operator).toMatchObject({ username: "mtls-client", role })
    expect(probe.permissions?.role).toBe(role)
    expect(probe.permissions?.isAdmin).toBe(role === "admin")
    expect(probe.permissions?.canWithdraw).toBe(role === "admin")
    expect(probe.permissions?.canManageIdentity).toBe(false)
  })

  it.each(["mtls", "credentials"])("sends an unauthenticated %s client to /login", async (mode) => {
    health(mode)
    controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
    const { router } = renderProtected()

    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"))
    expect(screen.queryByText("Protected")).not.toBeInTheDocument()
    expect(probe.auth?.isAuthenticated).toBe(false)
  })

  it("preserves none-mode access through RequireAuth", async () => {
    health("none")
    controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
    const { router } = renderProtected()

    expect(await screen.findByText("Protected")).toBeInTheDocument()
    expect(router.push).not.toHaveBeenCalled()
    expect(probe.permissions?.authDisabled).toBe(true)
  })

  it.each([
    ["network error", () => Promise.reject(new TypeError("Failed to fetch"))],
    ["503", () => failure(503, "session lookup timed out")],
  ] as const)("does not treat an mTLS identity-check %s as authenticated", async (_label, fail) => {
    health("mtls")
    controller.route("GET", "/v1/auth/me", fail)
    const { router } = renderProtected()

    expect(await screen.findByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
    expect(screen.queryByText("Protected")).not.toBeInTheDocument()
    expect(probe.auth?.isAuthenticated).toBe(false)
    expect(probe.auth?.isRetrying).toBe(true)
    expect(router.push).not.toHaveBeenCalled()

    controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
    fireEvent.click(screen.getByRole("button", { name: "Retry now" }))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"))
    expect(screen.queryByText("Protected")).not.toBeInTheDocument()
    expect(probe.auth?.isAuthenticated).toBe(false)
  })
})
