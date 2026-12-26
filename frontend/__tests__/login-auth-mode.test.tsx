import { describe, expect, it } from "vitest"
import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import LoginPage from "@/app/login/page"
import { deferred, failure, json, operatorResponse, renderApp, settle, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

/** Text of every alert that has any; the sign-in alert stays mounted empty until sign-in fails. */
const alertTexts = () => screen.queryAllByRole("alert").map((alert) => alert.textContent).filter(Boolean)

/** Routes /v1/health and /v1/auth/me: a mode, a pending or failed health check, and a retained operator. */
function session({ mode, health = "ok", auth = "ok", authenticated = false }: {
  mode?: string
  health?: "ok" | "pending" | "failed"
  auth?: "ok" | "pending"
  authenticated?: boolean
}) {
  controller.route("GET", "/v1/health", () => health === "pending"
    ? deferred<Response>().promise
    : health === "failed" ? failure(503) : json({ status: "ok", version: "test", auth_mode: mode }))
  controller.route("GET", "/v1/auth/me", () => auth === "pending"
    ? deferred<Response>().promise
    : authenticated ? json(operatorResponse("admin")) : failure(401, "unauthorized"))
  controller.route("POST", "/v1/auth/login", () => json(operatorResponse("admin")))
}

describe("login authentication mode", () => {
  it.each([
    { label: "health is loading", health: "pending", auth: "ok", status: "Checking authentication…" },
    { label: "health failed", health: "failed", auth: "ok", status: "How to sign in could not be read" },
    { label: "auth is loading in credentials mode", health: "ok", auth: "pending", status: "Checking authentication…" },
  ] as const)("has no actionable form while $label", async ({ health, auth, status }) => {
    session({ mode: health === "ok" ? "credentials" : undefined, health, auth })
    const { router } = renderApp(<LoginPage />)
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(1))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent(status)
    expect(screen.queryByRole("textbox", { name: "Username" })).not.toBeInTheDocument()
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/auth/login")).toHaveLength(0)
    expect(router.push).not.toHaveBeenCalled()
  })

  it.each([false, true])("redirects anonymous mode without showing a form (retained login=%s)", async (authenticated) => {
    session({ mode: "none", authenticated })
    const { router } = renderApp(<LoginPage />)
    expect(screen.queryByLabelText("Username")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument()
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/"))
    expect(screen.queryByLabelText("Username")).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/auth/login")).toHaveLength(0)
  })

  it("offers one SSO link when the controller has an issuer", async () => {
    session({ mode: "credentials" })
    controller.route("GET", "/v1/health", () => json({ status: "ok", auth_mode: "credentials", oidc_enabled: true }))
    renderApp(<LoginPage />)
    expect(await screen.findByRole("link", { name: "Sign in with SSO" })).toHaveAttribute("href", "/api/prefixd/v1/auth/oidc/login")
  })

  it("offers no SSO link without an issuer", async () => {
    session({ mode: "credentials" })
    renderApp(<LoginPage />)
    await screen.findByRole("textbox", { name: "Username" })
    expect(screen.queryByRole("link", { name: "Sign in with SSO" })).not.toBeInTheDocument()
  })

  it.each([
    ["not_enabled", /SSO is not enabled/],
    ["login_expired", /expired or was already used/],
    ["provider_error", /did not complete the sign-in/],
    ["provider_unavailable", /could not be used/],
    ["invalid_response", /could not be verified/],
    ["no_role", /no prefixd role/],
    ["rate_limited", /Too many sign-in attempts/],
    ["internal_error", /prefixd could not complete/],
  ])("explains the %s SSO error beside a working form", async (code, text) => {
    session({ mode: "credentials" })
    renderApp(<LoginPage />, { url: `/login?sso_error=${code}` })
    await waitFor(() => expect(alertTexts()).toEqual([expect.stringMatching(text)]))
    expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled()
  })

  it.each(["seed-provider-text", "%3Cb%3Eseed-provider-text%3C%2Fb%3E", "", "constructor", "NO_ROLE"])(
    "shows fixed text for the unknown SSO error %j",
    async (code) => {
      session({ mode: "credentials" })
      renderApp(<LoginPage />, { url: `/login?sso_error=${code}&error_description=seed-provider-text` })
      await waitFor(() => expect(alertTexts()).toEqual(["SSO sign-in failed. Try again."]))
      expect(document.body.textContent).not.toContain("seed-provider-text")
    },
  )

  it("shows an SSO error to a signed-in user instead of leaving the page", async () => {
    session({ mode: "credentials", authenticated: true })
    const { router } = renderApp(<LoginPage />, { url: "/login?sso_error=no_role" })
    expect(await screen.findByRole("alert")).toHaveTextContent("no prefixd role")
    const link = screen.getByRole("link", { name: "Continue to the dashboard" })
    expect(link).toHaveAttribute("href", "/")
    link.focus()
    expect(link).toHaveFocus()
    expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument()
    await settle()
    expect(router.push).not.toHaveBeenCalled()
  })

  it("opens the dashboard after a password sign-in that follows an SSO error", async () => {
    session({ mode: "credentials" })
    const { router } = renderApp(<LoginPage />, { url: "/login?sso_error=no_role" })
    fireEvent.change(await screen.findByRole("textbox", { name: "Username" }), { target: { value: "alice" } })
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "correct-password" } })
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/"))
    expect(screen.queryByText("You are still signed in.")).not.toBeInTheDocument()
  })

  it("preserves password sign in for credentials mode", async () => {
    session({ mode: "credentials" })
    const { router } = renderApp(<LoginPage />)
    fireEvent.change(await screen.findByRole("textbox", { name: "Username" }), { target: { value: "alice" } })
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "correct-password" } })
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/auth/login")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/auth/login")[0].body ?? "")).toEqual({ username: "alice", password: "correct-password" })
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/"))
  })

  it("shows one quiet forgotten-password link under the credentials form", async () => {
    session({ mode: "credentials" })
    renderApp(<LoginPage />)
    const link = await screen.findByRole("link", { name: /^Forgot your password\?/ })
    expect(link).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/how-to/deployment.md#forgotten-password")
    expect(link).toHaveAttribute("target", "_blank")
    expect(link.closest("p")).toHaveTextContent(/^Forgot your password\?? \(opens in a new tab\)$/)
    expect(screen.getAllByRole("link", { name: /Forgot your password/ })).toHaveLength(1)
    // Nothing about accounts: no hint whether a username exists or how many.
    expect(document.body).not.toHaveTextContent(/account.*(exist|found|unknown)/i)
  })

  it.each([
    {
      label: "invalid credentials",
      respond: () => json({ error: "seed-server-detail", code: "invalid_credentials" }, 401),
      expected: "Invalid username or password",
    },
    {
      label: "a username or password the controller refuses before lookup",
      respond: () => json({ error: "seed-server-detail", code: "validation_failed" }, 400),
      expected: "Invalid username or password",
    },
    {
      label: "a 401 whose body stream errors",
      respond: () => new Response(new ReadableStream({ start: (stream) => stream.error(new TypeError("seed-network-detail")) }), { status: 401 }),
      expected: "Invalid username or password",
    },
    {
      label: "a 401 whose body never arrives",
      respond: () => new Response(new ReadableStream(), { status: 401 }),
      expected: "Invalid username or password",
    },
    {
      label: "rate limiting",
      respond: () => json({ error: "seed-server-detail", code: "rate_limited", retry_after_seconds: 7 }, 429),
      expected: "Too many sign-in attempts. Wait a moment, then try again.",
    },
    {
      label: "an unavailable sign-in store",
      respond: () => json({ error: "seed-server-detail", code: "lookup_unavailable" }, 503),
      expected: "Can't reach the sign-in store. Check the controller status and try again.",
    },
    {
      label: "an unavailable session store",
      respond: () => json({ error: "seed-server-detail", code: "storage_unavailable" }, 503),
      expected: "Couldn't confirm your session. Reload to see whether you're signed in, then try again.",
    },
    {
      label: "an unknown error code",
      respond: () => json({ error: "seed-server-detail", code: "unexpected_code" }, 500),
      expected: "Sign-in failed (HTTP 500). Try again.",
    },
    {
      label: "a non-JSON error body",
      respond: () => new Response("seed-server-detail", { status: 503 }),
      expected: "Sign-in failed (HTTP 503). Try again.",
    },
    {
      label: "a non-JSON success body",
      respond: () => new Response("seed-server-detail", { status: 200 }),
      expected: "Sign-in failed (HTTP 200). Try again.",
    },
    {
      label: "the dashboard proxy failing to reach the controller",
      respond: () => json({ error: "seed-server-detail", code: "upstream_unreachable" }, 502),
      expected: "Can't reach the controller. Check your connection and try again.",
    },
    {
      label: "a 502 the controller sent",
      respond: () => json({ error: "seed-server-detail", code: "internal_error" }, 502),
      expected: "Sign-in failed (HTTP 502). Try again.",
    },
    ...[200, 503].map((status) => ({
      label: `a body read that fails after HTTP ${status} headers`,
      respond: () => new Response(new ReadableStream({ start: (stream) => stream.error(new TypeError("seed-network-detail")) }), { status }),
      expected: "Can't reach the controller. Check your connection and try again.",
    })),
  ])("shows a readable error for $label", async ({ respond, expected }) => {
    session({ mode: "credentials" })
    controller.route("POST", "/v1/auth/login", respond)
    renderApp(<LoginPage />)
    fireEvent.change(await screen.findByRole("textbox", { name: "Username" }), { target: { value: "alice" } })
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong-password" } })
    expect(screen.getByRole("alert")).toBeEmptyDOMElement()
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }))
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(expected))
    expect(document.body.textContent).not.toContain("seed-server-detail")
    expect(document.body.textContent).not.toContain("seed-network-detail")
  })

  it("shows a readable error when the controller cannot be reached", async () => {
    session({ mode: "credentials" })
    controller.route("POST", "/v1/auth/login", () => Promise.reject(new TypeError("seed-network-detail")))
    renderApp(<LoginPage />)
    fireEvent.change(await screen.findByRole("textbox", { name: "Username" }), { target: { value: "alice" } })
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong-password" } })
    expect(screen.getByRole("alert")).toBeEmptyDOMElement()
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }))
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Can't reach the controller. Check your connection and try again."))
    expect(document.body.textContent).not.toContain("seed-network-detail")
  })

  it("retries a failed mode check repeatedly and shows the form once it succeeds", async () => {
    let calls = 0
    controller.route("GET", "/v1/health", () => {
      calls += 1

      return calls <= 2 ? failure(503) : json({ status: "ok", version: "test", auth_mode: "credentials" })
    })
    controller.route("GET", "/v1/auth/me", () => failure(401, "unauthorized"))
    const { router } = renderApp(<LoginPage />)
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("How to sign in could not be read"))
    expect(screen.queryByRole("textbox", { name: "Username" })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(2))
    await settle()
    expect(screen.getByRole("status")).toHaveTextContent("How to sign in could not be read")
    expect(screen.queryByRole("textbox", { name: "Username" })).not.toBeInTheDocument()
    await waitFor(() => expect(within(screen.getByRole("status")).getByRole("button", { name: "Retry" })).toBeEnabled())

    fireEvent.click(within(screen.getByRole("status")).getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(controller.calls("GET", "/v1/health")).toHaveLength(3))
    expect(await screen.findByRole("textbox", { name: "Username" })).toBeInTheDocument()
    expect(screen.getByLabelText("Password")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled()
    expect(router.push).not.toHaveBeenCalled()
  })

  it("hides decorative icons from screen readers while signing in and after a failure", async () => {
    session({ mode: "credentials" })
    const pending = deferred<Response>()
    controller.route("POST", "/v1/auth/login", () => pending.promise)
    renderApp(<LoginPage />)
    fireEvent.change(await screen.findByRole("textbox", { name: "Username" }), { target: { value: "alice" } })
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong-password" } })
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }))
    await waitFor(() => expect(screen.getByRole("button", { name: "Signing in…" })).toBeDisabled())
    expect(screen.getByRole("button", { name: "Signing in…" }).querySelector("svg")).toHaveAttribute("aria-hidden", "true")

    pending.resolve(json({ error: "seed-server-detail", code: "invalid_credentials" }, 401))
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Invalid username or password"))
    expect(screen.getByRole("alert").querySelector("svg")).toHaveAttribute("aria-hidden", "true")
  })

  it("keeps the form hidden until a known mode resolves, even with a retained operator", async () => {
    session({ health: "failed", authenticated: true })
    const { router } = renderApp(<LoginPage />)
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("How to sign in could not be read"))
    expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument()
    expect(router.push).not.toHaveBeenCalled()
  })

  it("preserves the already authenticated credentials redirect", async () => {
    session({ mode: "credentials", authenticated: true })
    const { router } = renderApp(<LoginPage />)
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/"))
    expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument()
  })

  it.each([false, true])("explains API-only mTLS without a login form (retained session=%s)", async (authenticated) => {
    session({ mode: "mtls", authenticated })
    controller.route("GET", "/v1/health", () => json({ status: "ok", version: "test", auth_mode: "mtls", oidc_enabled: true }))
    const { router } = renderApp(<LoginPage />)
    expect(await screen.findByRole("heading", { name: "Dashboard unavailable in mTLS mode" })).toBeInTheDocument()
    await settle()
    expect(screen.getByText(/mTLS is for API clients/)).toBeInTheDocument()
    expect(screen.getByRole("status")).toHaveTextContent(/http.auth.mode to credentials/)
    expect(screen.queryByRole("textbox", { name: "Username" })).not.toBeInTheDocument()
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Sign in" })).not.toBeInTheDocument()
    expect(screen.queryByRole("link", { name: "Sign in with SSO" })).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/auth/login")).toHaveLength(0)
    expect(router.push).not.toHaveBeenCalled()
  })
})
