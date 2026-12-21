import { act } from "react"
import { describe, expect, it, vi } from "vitest"
import { screen } from "@testing-library/react"
import { RequireAuth } from "@/components/require-auth"
import { AUTH_RETRYING_MESSAGE } from "@/components/auth-retrying-notice"
import { useAuth } from "@/hooks/use-auth"
import { failure, json, operatorResponse, renderApp, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

interface AuthProbeHandle {
  auth?: ReturnType<typeof useAuth>
}

const probe: AuthProbeHandle = {}

function AuthProbe() {
  probe.auth = useAuth()

  return null
}

function health(oidc = false) {
  controller.route("GET", "/v1/health", () => json({
    status: "ok",
    version: "test",
    auth_mode: "credentials",
    oidc_enabled: oidc,
  }))
}

async function flush(ms = 0) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
}

async function withFakeTimers(run: () => Promise<void>) {
  probe.auth = undefined
  vi.useFakeTimers()

  try {
    await run()
  } finally {
    vi.useRealTimers()
  }
}

function renderProtected(oidc = false) {
  health(oidc)

  return renderApp(
    <>
      <AuthProbe />
      <RequireAuth>
        <div>Protected</div>
      </RequireAuth>
    </>,
  )
}

const unavailable = [
  ["503", () => failure(503, "session lookup timed out")],
  ["network error", () => Promise.reject(new TypeError("Failed to fetch"))],
] as const

describe("auth check retry behavior", () => {
  it("sends a first-load 401 to /login without retrying", async () => {
    await withFakeTimers(async () => {
      health()
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      const { router } = renderProtected()

      await flush()

      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1)

      await flush(3_000)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1)
    })
  })

  it.each(unavailable)("first-load %s shows retrying, backs off, loads on 200, then redirects on 401", async (_label, fail) => {
    await withFakeTimers(async () => {
      health()
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls <= 2 ? fail() : json(operatorResponse("admin", "alice"))
      })

      const { router } = renderApp(
        <>
          <AuthProbe />
          <RequireAuth>
            <div>Protected</div>
          </RequireAuth>
        </>,
      )

      await flush()
      expect(screen.getByText(AUTH_RETRYING_MESSAGE)).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(calls).toBe(1)

      await flush(999)
      expect(calls).toBe(1)
      await flush(1)
      expect(calls).toBe(2)
      expect(screen.getByText(AUTH_RETRYING_MESSAGE)).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()

      await flush(1_999)
      expect(calls).toBe(2)
      await flush(1)
      expect(calls).toBe(3)
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()

      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      await act(async () => { await probe.auth!.refresh() })
      await flush()

      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()
    })
  })

  it("redirects when a first-load retry later answers 401", async () => {
    await withFakeTimers(async () => {
      health()
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls === 1 ? failure(503, "session lookup timed out") : failure(401, "unauthorized")
      })

      const { router } = renderProtected()

      await flush()
      expect(screen.getByText(AUTH_RETRYING_MESSAGE)).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()

      await flush(1_000)
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()

      await flush(3_000)
      expect(calls).toBe(2)
    })
  })

  it.each(unavailable)("after sign-in %s keeps the operator and retries, then recovers", async (_label, fail) => {
    await withFakeTimers(async () => {
      health()
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))

      const { router } = renderApp(
        <>
          <AuthProbe />
          <RequireAuth>
            <div>Protected</div>
          </RequireAuth>
        </>,
      )

      await flush()
      router.push.mockClear()
      await act(async () => { await probe.auth!.login({ username: "alice", password: "pass" }) })
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()

      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls === 1 ? fail() : json(operatorResponse("operator", "alice"))
      })

      await act(async () => { await probe.auth!.refresh() })
      await flush()

      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(screen.getByText(AUTH_RETRYING_MESSAGE)).toBeInTheDocument()
      expect(probe.auth!.isAuthenticated).toBe(true)
      expect(probe.auth!.isRetrying).toBe(true)
      expect(router.push).not.toHaveBeenCalled()

      await flush(1_000)
      expect(calls).toBe(2)
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()
      expect(probe.auth!.isRetrying).toBe(false)
      expect(router.push).not.toHaveBeenCalled()
    })
  })

  it("after sign-in 401 clears the operator and redirects without retrying", async () => {
    await withFakeTimers(async () => {
      health()
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))

      const { router } = renderApp(
        <>
          <AuthProbe />
          <RequireAuth>
            <div>Protected</div>
          </RequireAuth>
        </>,
      )

      await flush()
      router.push.mockClear()
      await act(async () => { await probe.auth!.login({ username: "alice", password: "pass" }) })
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1)

      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      await act(async () => { await probe.auth!.refresh() })
      await flush()

      expect(probe.auth!.isAuthenticated).toBe(false)
      expect(probe.auth!.isRetrying).toBe(false)
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()

      await flush(3_000)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(2)
    })
  })

  it("caps backoff at 30 seconds and stops retrying after unmount", async () => {
    await withFakeTimers(async () => {
      health()
      controller.route("GET", "/v1/auth/me", () => failure(503, "session lookup timed out"))
      const { unmount } = renderProtected()

      await flush()
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1)

      const delays = [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]

      for (const [index, delay] of delays.entries()) {
        await flush(delay - 1)
        expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(index + 1)
        await flush(1)
        expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(index + 2)
      }

      unmount()
      await flush(60_000)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(delays.length + 1)
    })
  })

  it("keeps no-SSO sign-in, sign-out and expired-session behavior", async () => {
    await withFakeTimers(async () => {
      health()
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))
      controller.route("POST", "/v1/auth/logout", () => new Response(null, { status: 204 }))

      const { router } = renderApp(
        <>
          <AuthProbe />
          <RequireAuth>
            <div>Protected</div>
          </RequireAuth>
        </>,
      )

      await flush()
      expect(router.push).toHaveBeenCalledWith("/login")
      router.push.mockClear()

      await act(async () => { await probe.auth!.login({ username: "alice", password: "pass" }) })
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()

      await act(async () => { await probe.auth!.logout() })
      await flush()
      expect(probe.auth!.operator).toBeNull()
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      router.push.mockClear()

      await act(async () => { await probe.auth!.login({ username: "alice", password: "pass" }) })
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()
      act(() => { window.dispatchEvent(new Event("prefixd:auth-expired")) })
      await flush()
      expect(probe.auth!.operator).toBeNull()
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
    })
  })

  it("uses the same retry and 401 rules when OIDC is enabled", async () => {
    await withFakeTimers(async () => {
      health(true)
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls === 1 ? failure(503, "session lookup timed out") : json(operatorResponse("admin", "alice"))
      })

      const { router } = renderApp(
        <>
          <AuthProbe />
          <RequireAuth>
            <div>Protected</div>
          </RequireAuth>
        </>,
      )

      await flush()
      expect(screen.getByText(AUTH_RETRYING_MESSAGE)).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()

      await flush(1_000)
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()

      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      await act(async () => { await probe.auth!.refresh() })
      await flush()
      expect(router.push).toHaveBeenCalledWith("/login")
    })
  })
})
