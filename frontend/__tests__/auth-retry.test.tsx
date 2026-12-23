import { act } from "react"
import { describe, expect, it, vi } from "vitest"
import { fireEvent, screen, within } from "@testing-library/react"
import { RequireAuth } from "@/components/require-auth"
import { AUTH_CHECKING_MESSAGE, AUTH_RETRYING_MESSAGE } from "@/components/auth-retrying-notice"
import { useAuth } from "@/hooks/use-auth"
import { deferred, failure, json, operatorResponse, renderApp, useFakeController } from "./support/fake-controller"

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

function renderProtected(oidc = false, options: { reactStrictMode?: boolean } = {}) {
  health(oidc)

  return renderApp(
    <>
      <AuthProbe />
      <RequireAuth>
        <div>Protected</div>
      </RequireAuth>
    </>,
    { reactStrictMode: options.reactStrictMode },
  )
}

const unavailable = [
  ["503", () => failure(503, "session lookup timed out")],
  ["network error", () => Promise.reject(new TypeError("Failed to fetch"))],
] as const

function bodyReadFailure(error: Error): Response {
  const response = new Response("{}", { status: 200 })

  Object.defineProperty(response, "json", { value: () => Promise.reject(error) })

  return response
}

describe("auth check retry behavior", () => {
  it("announces the checking label while the route guard waits", async () => {
    await withFakeTimers(async () => {
      const pending = deferred<Response>()
      controller.route("GET", "/v1/auth/me", () => pending.promise)
      health()
      renderApp(
        <RequireAuth>
          <div>Protected</div>
        </RequireAuth>,
      )
      const status = screen.getByRole("status")
      expect(status).toBeEmptyDOMElement()
      await flush()

      expect(screen.getByRole("status")).toBe(status)
      expect(status).toHaveTextContent(AUTH_CHECKING_MESSAGE)
      expect(within(status).getByText(AUTH_CHECKING_MESSAGE)).toHaveClass("sr-only")
      expect(status.parentElement!.querySelector("svg")).toHaveAttribute("aria-hidden", "true")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()

      pending.resolve(json(operatorResponse("admin", "alice")))
      await flush()

      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(screen.queryByText(AUTH_CHECKING_MESSAGE)).not.toBeInTheDocument()
    })
  })

  it("sends a first-load 401 to /login without retrying", async () => {
    await withFakeTimers(async () => {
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
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls <= 2 ? fail() : json(operatorResponse("admin", "alice"))
      })
      const { router } = renderProtected()

      await flush()
      expect(screen.getByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
      expect(router.push).not.toHaveBeenCalled()
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(calls).toBe(1)

      await flush(999)
      expect(calls).toBe(1)
      await flush(1)
      expect(calls).toBe(2)
      expect(screen.getByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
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
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls === 1 ? failure(503, "session lookup timed out") : failure(401, "unauthorized")
      })
      const { router } = renderProtected()

      await flush()
      expect(screen.getByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
      expect(router.push).not.toHaveBeenCalled()

      await flush(1_000)
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()

      await flush(3_000)
      expect(calls).toBe(2)
    })
  })

  it("retries immediately and resets backoff when Retry now is pressed", async () => {
    await withFakeTimers(async () => {
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls <= 2 ? failure(503, "session lookup timed out") : json(operatorResponse("admin", "alice"))
      })
      renderProtected()
      await flush()
      expect(calls).toBe(1)

      const status = screen.getByRole("status")
      expect(status).toHaveTextContent(AUTH_RETRYING_MESSAGE)
      expect(status.querySelector("svg")).toHaveAttribute("aria-hidden", "true")
      fireEvent.click(within(status).getByRole("button", { name: "Retry now" }))
      await flush()

      expect(calls).toBe(2)
      expect(screen.getByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
      await flush(999)
      expect(calls).toBe(2)
      await flush(1)
      expect(calls).toBe(3)
      expect(screen.getByText("Protected")).toBeInTheDocument()
    })
  })

  it.each(unavailable)("after sign-in %s keeps the operator and retries, then recovers", async (_label, fail) => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))
      const { router } = renderProtected()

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
      expect(screen.queryByText(AUTH_RETRYING_MESSAGE)).not.toBeInTheDocument()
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

  it("after sign-in a 200 body-read network failure retries and keeps the operator", async () => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))
      const { router } = renderProtected()

      await flush()
      router.push.mockClear()
      await act(async () => { await probe.auth!.login({ username: "alice", password: "pass" }) })
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()

      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls === 1 ? bodyReadFailure(new TypeError("network error")) : json(operatorResponse("operator", "alice"))
      })
      await act(async () => { await probe.auth!.refresh() })
      await flush()

      expect(calls).toBe(1)
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(probe.auth!.isAuthenticated).toBe(true)
      expect(probe.auth!.isRetrying).toBe(true)
      expect(router.push).not.toHaveBeenCalled()

      await flush(1_000)
      expect(calls).toBe(2)
      expect(screen.getByText("Protected")).toBeInTheDocument()
      expect(probe.auth!.isRetrying).toBe(false)
      expect(router.push).not.toHaveBeenCalled()
    })
  })

  it("signs out when a 200 contains malformed JSON", async () => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => new Response("{not-json", { status: 200 }))
      const { router } = renderProtected()

      await flush()

      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1)

      await flush(3_000)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1)
    })
  })

  it("after sign-in 401 clears the operator and redirects without retrying", async () => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))
      const { router } = renderProtected()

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
      controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("operator", "alice")))
      controller.route("POST", "/v1/auth/logout", () => new Response(null, { status: 204 }))
      const { router } = renderProtected()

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
      let calls = 0
      controller.route("GET", "/v1/auth/me", () => {
        calls += 1

        return calls === 1 ? failure(503, "session lookup timed out") : json(operatorResponse("admin", "alice"))
      })
      const { router } = renderProtected(true)

      await flush()
      expect(screen.getByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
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

  it("ignores a late 200 after sign-out", async () => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => json(operatorResponse("admin", "alice")))
      controller.route("POST", "/v1/auth/logout", () => new Response(null, { status: 204 }))
      const { router } = renderProtected()
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()

      const late = deferred<Response>()
      controller.route("GET", "/v1/auth/me", () => late.promise)
      let pending!: Promise<unknown>
      act(() => { pending = probe.auth!.refresh() })
      await flush()
      await act(async () => { await probe.auth!.logout() })
      await flush()
      expect(probe.auth!.operator).toBeNull()

      late.resolve(json(operatorResponse("admin", "alice")))
      await act(async () => { await pending })
      await flush()
      expect(probe.auth!.operator).toBeNull()
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
      expect(router.push).toHaveBeenCalledWith("/login")
    })
  })

  it("ignores a late 200 after auth-expired during a retry", async () => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => json(operatorResponse("admin", "alice")))
      const { router } = renderProtected()
      await flush()
      expect(screen.getByText("Protected")).toBeInTheDocument()

      controller.route("GET", "/v1/auth/me", () => failure(503, "session lookup timed out"))
      await act(async () => { await probe.auth!.refresh() })
      await flush()
      expect(probe.auth!.isRetrying).toBe(true)
      expect(screen.getByText("Protected")).toBeInTheDocument()

      const late = deferred<Response>()
      controller.route("GET", "/v1/auth/me", () => late.promise)
      await flush(1_000)
      const before = controller.calls("GET", "/v1/auth/me").length
      act(() => { window.dispatchEvent(new Event("prefixd:auth-expired")) })
      await flush()
      late.resolve(json(operatorResponse("admin", "alice")))
      await flush(120_000)

      expect(probe.auth!.operator).toBeNull()
      expect(probe.auth!.isRetrying).toBe(false)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(before)
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
    })
  })

  it("StrictMode first-load 503 shows only the retrying notice and one timer per retry", async () => {
    await withFakeTimers(async () => {
      controller.route("GET", "/v1/auth/me", () => failure(503, "session lookup timed out"))
      renderProtected(false, { reactStrictMode: true })
      await flush()
      const initial = controller.calls("GET", "/v1/auth/me").length
      expect(screen.getByRole("status")).toHaveTextContent(AUTH_RETRYING_MESSAGE)
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()

      await flush(1_000)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(initial + 1)
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()

      await flush(2_000)
      expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(initial + 2)
      expect(screen.queryByText("Protected")).not.toBeInTheDocument()
    })
  })
})
