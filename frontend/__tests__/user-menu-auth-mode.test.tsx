import { act, type MouseEvent } from "react"
import { describe, expect, it } from "vitest"
import { fireEvent, screen, waitFor } from "@testing-library/react"
import { toast, type Action } from "sonner"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { RequireAuth } from "@/components/require-auth"
import { UserMenu } from "@/components/user-menu"
import { useAuth } from "@/hooks/use-auth"
import { deferred, failure, json, operatorResponse, renderApp, settle, useFakeController, type Deferred } from "./support/fake-controller"

const controller = useFakeController()

/** Routes the session: a mode, a pending or failed health check, and alice signed in unless `operator` is false. */
function session({ mode = "credentials", health = "ok", auth = "ok", operator = true }: {
  mode?: string
  health?: "ok" | "pending" | "failed"
  auth?: "ok" | "pending"
  operator?: boolean
}) {
  controller.route("GET", "/v1/health", () => health === "pending"
    ? deferred<Response>().promise
    : health === "failed" ? failure(503) : json({ status: "ok", version: "test", auth_mode: mode }))
  controller.route("GET", "/v1/auth/me", () => auth === "pending"
    ? deferred<Response>().promise
    : operator ? json(operatorResponse("admin", "alice")) : failure(401, "unauthorized"))
  controller.route("POST", "/v1/auth/logout", () => new Response(null, { status: 204 }))
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
}

async function openMenu() {
  fireEvent.keyDown(await screen.findByRole("button", { name: "Operator menu for alice" }), { key: "Enter" })
  // Let the auth-loading render's effect cleanup run, and finish any sonner
  // dismissal frames left by the previous test, before a toast can exist.
  await settle()
  await act(async () => {
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()))
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()))
  })
}

/** Lets the request settle and sonner's 0 ms update timer render the toast. */
async function settleLogout(response: Deferred<Response>, result: Response | Error) {
  await act(async () => {
    if (result instanceof Error) response.reject(result)
    else response.resolve(result)
    await response.promise.catch(() => {})
  })
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0))
    await new Promise((resolve) => setTimeout(resolve, 0))
  })
}

/** The Retry callback sonner holds for the sign-out error, as a stale toast would still run it. */
function retryCallback() {
  const entry = toast.getHistory().find((item) => item.id === "logout-failed")

  if (!entry || !("action" in entry)) throw new Error("no sign-out error toast")

  // SAFETY: UserMenu always passes Retry as a sonner Action object, never a React node.
  const action = entry.action as Action
  // SAFETY: the Retry handler reads only preventDefault from its event.
  const click = { preventDefault: () => {} } as MouseEvent<HTMLButtonElement>

  return () => action.onClick(click)
}

interface AuthProbeHandle {
  auth?: ReturnType<typeof useAuth>
}

/** Exposes the session hook so a test can sign another operator in. */
const probe: AuthProbeHandle = {}

function AuthProbe() {
  probe.auth = useAuth()

  return null
}

describe("operator menu authentication mode", () => {
  it.each([
    { pending: "health", mode: "credentials" },
    { pending: "auth", mode: "credentials" },
    { pending: "health", mode: "none" },
    { pending: "auth", mode: "none" },
  ])("waits for $pending before showing the resolved $mode menu", async ({ pending, mode }) => {
    session({ mode })
    const response = deferred<Response>()
    controller.route("GET", pending === "health" ? "/v1/health" : "/v1/auth/me", () => response.promise)
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await settle()
    expect(screen.getByRole("status", { name: "Loading operator menu" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Preferences" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Operator menu for alice" })).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/preferences")).toHaveLength(0)

    await act(async () => response.resolve(pending === "health"
      ? json({ status: "ok", version: "test", auth_mode: mode })
      : json(operatorResponse("admin", "alice"))))
    expect(await screen.findByRole("button", {
      name: mode === "none" ? "Preferences" : "Operator menu for alice",
    })).toBeInTheDocument()
    expect(screen.queryByRole("status", { name: "Loading operator menu" })).not.toBeInTheDocument()
  })

  it.each([
    { label: "mode is none", mode: "none", health: "ok", auth: "ok" },
    { label: "health is loading", mode: undefined, health: "pending", auth: "ok" },
    { label: "health failed", mode: undefined, health: "failed", auth: "ok" },
    { label: "auth is loading", mode: "credentials", health: "ok", auth: "pending" },
  ] as const)("hides a retained named operator when $label", async ({ mode, health, auth }) => {
    session({ mode, health, auth })
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(1))
    await settle()
    expect(screen.queryByRole("button", { name: "Operator menu for alice" })).not.toBeInTheDocument()
    expect(screen.queryByText("alice")).not.toBeInTheDocument()
    expect(screen.queryByText("Sign out")).not.toBeInTheDocument()
    expect(screen.queryByText("Quiet hours (UTC)")).not.toBeInTheDocument()
  })

  it("removes account preferences but keeps browser display settings when mode becomes none", async () => {
    session({})
    const { mutate } = renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Preferences" }))
    expect(await screen.findByRole("dialog", { name: "Preferences" })).toBeInTheDocument()
    expect(await screen.findByText("Quiet hours (UTC)")).toBeInTheDocument()
    controller.route("GET", "/v1/health", () => json({ status: "ok", version: "test", auth_mode: "none" }))
    await act(() => mutate()("health"))
    await waitFor(() => expect(screen.queryByText("Quiet hours (UTC)")).not.toBeInTheDocument())
    expect(screen.getByRole("dialog", { name: "Preferences" })).toBeInTheDocument()
    expect(screen.getByLabelText("Display timezone")).toBeInTheDocument()
    expect(screen.queryByText("alice")).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(0)
  })

  it("preserves named sign out in credentials mode", async () => {
    session({ mode: "credentials" })
    const { router } = renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Sign out" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"))
  })

  it.each([
    { label: "204", respond: () => new Response(null, { status: 204 }), signedOut: true },
    { label: "401", respond: () => failure(401, "unauthorized"), signedOut: true },
    { label: "500", respond: () => failure(500), signedOut: false },
    { label: "503", respond: () => failure(503, "session lookup timed out"), signedOut: false },
    { label: "network error", respond: () => new TypeError("Failed to fetch"), signedOut: false },
  ])("sign out answered by $label redirects only when the session is gone", async ({ respond, signedOut }) => {
    session({ mode: "credentials" })
    const response = deferred<Response>()
    controller.route("POST", "/v1/auth/logout", () => response.promise)
    const { router } = renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Sign out" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1))

    await settleLogout(response, respond())

    if (signedOut) {
      expect(router.push).toHaveBeenCalledWith("/login")
      expect(screen.queryByText("Sign-out did not finish")).not.toBeInTheDocument()
    } else {
      expect(screen.getByText("Sign-out did not finish")).toBeInTheDocument()
      expect(screen.getByRole("button", { name: "Operator menu for alice" })).toBeInTheDocument()
      expect(router.push).not.toHaveBeenCalled()
    }
  })

  it("retries a failed sign out from the keyboard", async () => {
    session({ mode: "credentials" })
    const first = deferred<Response>()
    const second = deferred<Response>()
    let logoutCalls = 0
    controller.route("POST", "/v1/auth/logout", () => {
      logoutCalls += 1

      return logoutCalls === 1 ? first.promise : second.promise
    })
    const { router } = renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Sign out" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1))
    await settleLogout(first, failure(503, "session lookup timed out"))
    const retry = screen.getByRole("button", { name: "Retry" })
    expect(retry.tagName).toBe("BUTTON")
    expect(retry).not.toHaveAttribute("tabindex", "-1")
    retry.focus()
    expect(retry).toHaveFocus()

    fireEvent.click(retry)
    expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(2)
    await settleLogout(second, new Response(null, { status: 204 }))
    expect(router.push).toHaveBeenCalledWith("/login")
    await waitFor(() => expect(screen.queryByText("Sign-out did not finish")).not.toBeInTheDocument())
  })

  it("keeps the error when a retry fails fast", async () => {
    session({ mode: "credentials" })
    const first = deferred<Response>()
    const second = deferred<Response>()
    let logoutCalls = 0
    controller.route("POST", "/v1/auth/logout", () => {
      logoutCalls += 1

      return logoutCalls === 1 ? first.promise : second.promise
    })
    const { router } = renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Sign out" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1))
    await settleLogout(first, failure(503, "session lookup timed out"))
    const retry = screen.getByRole("button", { name: "Retry" })

    fireEvent.click(retry)
    expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(2)
    await settleLogout(second, failure(502, "bad gateway"))

    // A toast sonner has started removing stays mounted for its exit animation.
    expect(screen.getByText("Sign-out did not finish").closest("[data-sonner-toast]")).toHaveAttribute("data-removed", "false")
    expect(screen.getByRole("button", { name: "Dismiss" })).toBeInTheDocument()
    expect(router.push).not.toHaveBeenCalled()
  })

  it.each(["new operator", "unmount"])("drops a stale Retry after the session ends (%s)", async (change) => {
    session({ mode: "credentials" })
    const first = deferred<Response>()
    controller.route("POST", "/v1/auth/logout", () => first.promise)
    const { unmount } = renderApp(<TimeZoneProvider><UserMenu /><AuthProbe /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Sign out" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1))
    await settleLogout(first, failure(503, "session lookup timed out"))
    expect(screen.getByText("Sign-out did not finish")).toBeInTheDocument()
    const staleRetry = retryCallback()

    if (change === "unmount") {
      unmount()
    } else {
      act(() => { window.dispatchEvent(new Event("prefixd:auth-expired")) })
      controller.route("POST", "/v1/auth/login", () => json(operatorResponse("admin", "bob")))
      await act(() => probe.auth!.login({ username: "bob", password: "pass" }))
      expect(await screen.findByRole("button", { name: "Operator menu for bob" })).toBeInTheDocument()
    }

    await act(async () => staleRetry())
    await settle()
    expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1)
    expect(toast.getToasts().some((item) => item.id === "logout-failed")).toBe(false)
    // Sonner keeps a dismissed toast on screen for its exit animation.
    await waitFor(() => expect(screen.queryByText("Sign-out did not finish")).not.toBeInTheDocument())
  })

  it("drops a sign-out failure that lands after the session changed", async () => {
    session({ mode: "credentials" })
    const response = deferred<Response>()
    controller.route("POST", "/v1/auth/logout", () => response.promise)
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Sign out" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/logout")).toHaveLength(1))

    act(() => { window.dispatchEvent(new Event("prefixd:auth-expired")) })
    await act(async () => response.resolve(failure(503, "session lookup timed out")))
    await settle()
    expect(screen.queryByText("Sign-out did not finish")).not.toBeInTheDocument()
    expect(toast.getToasts().some((item) => item.id === "logout-failed")).toBe(false)
  })

  it("restores focus to the named menu after closing preferences", async () => {
    session({})
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await openMenu()
    fireEvent.click(await screen.findByRole("menuitem", { name: "Preferences" }))
    expect(await screen.findByText("Quiet hours (UTC)")).toBeInTheDocument()
    fireEvent.keyDown(screen.getByRole("dialog", { name: "Preferences" }), { key: "Escape" })
    await waitFor(() => expect(screen.getByRole("button", { name: "Operator menu for alice" })).toHaveFocus())
  })

  it("keeps browser preferences available after health fails", async () => {
    session({ health: "failed" })
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    const trigger = await screen.findByRole("button", { name: "Preferences" })
    fireEvent.click(trigger)
    expect(await screen.findByRole("dialog", { name: "Preferences" })).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: "Display timezone" })).toBeInTheDocument()
    expect(screen.queryByText("Quiet hours (UTC)")).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/preferences")).toHaveLength(0)
  })

  it.each([false, true])("keeps dashboard preferences mounted while retrying failed health (recovered: %s)", async (recovered) => {
    session({ health: "failed" })
    const { mutate } = renderApp(<TimeZoneProvider><RequireAuth><UserMenu /></RequireAuth></TimeZoneProvider>)
    fireEvent.click(await screen.findByRole("button", { name: "Preferences" }))
    const dialog = await screen.findByRole("dialog", { name: "Preferences" })
    const timeZone = screen.getByRole("combobox", { name: "Display timezone" })
    timeZone.focus()

    const response = deferred<Response>()
    controller.route("GET", "/v1/health", () => response.promise)
    let revalidation: Promise<unknown> | undefined
    await act(async () => { revalidation = mutate()("health") })
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(2))
    expect(screen.getByRole("dialog", { name: "Preferences" })).toBe(dialog)
    expect(screen.getByRole("combobox", { name: "Display timezone" })).toBe(timeZone)
    expect(timeZone).toBeEnabled()
    expect(timeZone).toHaveFocus()
    expect(screen.queryByRole("status", { name: "Loading operator menu" })).not.toBeInTheDocument()

    await act(async () => {
      response.resolve(recovered
        ? json({ status: "ok", version: "test", auth_mode: "credentials" })
        : failure(503))
      await revalidation
    })
    expect(screen.getByRole("dialog", { name: "Preferences" })).toBe(dialog)
    expect(screen.getByRole("combobox", { name: "Display timezone" })).toBe(timeZone)
    expect(timeZone).toHaveFocus()
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.getByRole("button", {
      name: recovered ? "Operator menu for alice" : "Preferences",
    })).toHaveFocus())
  })

  it("does not grant dashboard access to an anonymous user after health fails or retries", async () => {
    session({ health: "failed", operator: false })
    const { router, mutate } = renderApp(<RequireAuth><UserMenu /></RequireAuth>)
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/login"))
    expect(screen.queryByRole("button", { name: "Preferences" })).not.toBeInTheDocument()
    const response = deferred<Response>()
    controller.route("GET", "/v1/health", () => response.promise)
    let revalidation: Promise<unknown> | undefined
    await act(async () => { revalidation = mutate()("health") })
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(2))
    expect(screen.queryByRole("button", { name: "Preferences" })).not.toBeInTheDocument()
    await act(async () => {
      response.resolve(failure(503))
      await revalidation
    })
    expect(screen.queryByRole("button", { name: "Preferences" })).not.toBeInTheDocument()
  })

  it("has no named controls without an authenticated operator", async () => {
    session({ operator: false })
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
    await settle()
    expect(screen.getByRole("button", { name: "Preferences" })).toBeInTheDocument()
    expect(screen.queryByText("alice")).not.toBeInTheDocument()
  })

  it.each(["none", "mtls"])("offers browser preferences without an account in %s mode", async (mode) => {
    session({ mode, operator: false })
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    const trigger = await screen.findByRole("button", { name: "Preferences" })
    fireEvent.click(trigger)
    expect(await screen.findByRole("dialog", { name: "Preferences" })).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: "Display timezone" })).toBeInTheDocument()
    expect(screen.queryByText("Quiet hours (UTC)")).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/preferences")).toHaveLength(0)
    expect(screen.queryByText("Sign out")).not.toBeInTheDocument()
    fireEvent.keyDown(screen.getByRole("dialog", { name: "Preferences" }), { key: "Escape" })
    await waitFor(() => expect(trigger).toHaveFocus())
  })

  it("hides account preferences and sign-out for an mTLS certificate principal", async () => {
    session({ mode: "mtls", operator: true })
    renderApp(<TimeZoneProvider><UserMenu /></TimeZoneProvider>)
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(1))
    const trigger = await screen.findByRole("button", { name: "Preferences" })
    expect(screen.queryByRole("button", { name: /Operator menu for/ })).not.toBeInTheDocument()
    fireEvent.click(trigger)
    expect(await screen.findByRole("dialog", { name: "Preferences" })).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: "Display timezone" })).toBeInTheDocument()
    expect(screen.queryByText("Quiet hours (UTC)")).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/preferences")).toHaveLength(0)
    expect(screen.queryByText("Sign out")).not.toBeInTheDocument()
  })
})
