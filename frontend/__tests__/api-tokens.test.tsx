import { choose } from "./support/native-select"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { useAuth } from "@/hooks/use-auth"
import { SWRProvider } from "@/components/swr-provider"
import { tokenExpiry, tokenSnippets } from "@/lib/tokens"
import { TIME_ZONE_STORAGE_KEY, TimeZoneProvider } from "@/components/time-zone-provider"
import { FENCE_LOST_MESSAGE, STANDBY_MESSAGE, type ApiToken } from "@/lib/api"
import { itemButton, itemIds, typeAndEnter, windowWidth } from "./support/list-page"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const SECRET = `prefixd_${"seed".repeat(10)}abc`
const created = "2026-11-16T08:00:00Z"

function token(name: string, overrides: Partial<ApiToken> = {}): ApiToken {
  return {
    token_id: `${name}-id`, name, scope: "ingest", source: "fastnetmon", pop: null, created_at: created,
    created_by: "alice", expires_at: null, last_used_at: null, revoked_at: null, revoked_by: null, ...overrides,
  }
}

let tokens: ApiToken[]

beforeEach(() => {
  windowWidth(1440)
  tokens = [
    token("old-fnm", { revoked_at: created, revoked_by: "alice" }),
    token("fnm-pop1", { last_used_at: created, pop: "pop1" }),
    token("ci-deploy", { scope: "operator", source: null, created_by: "bob" }),
  ]
  controller.route("GET", "/v1/tokens", () => json({ tokens, count: tokens.length }))
  controller.route("GET", "/v1/operators", () => json({ operators: [{ operator_id: "alice-id", username: "alice", role: "admin", created_at: created, created_by: null, last_login_at: null }], count: 1 }))
  controller.route("GET", "/v1/config/correlation", () => json({
    config: {
      enabled: true, window_seconds: 60, min_sources: 1, confidence_threshold: 0.5, default_weight: 1,
      sources: { radware: { weight: 1, type: "detector", confidence_mapping: {} } },
      webhook_adapters: [{ name: "kentik", description: "", enabled: true, auth: { type: "bearer" }, fields: { victim_ip: "$.ip" } }],
    },
    loaded_at: created,
  }))
})

afterEach(() => {
  localStorage.clear()
})

async function renderAdmin(mode: string, role: "admin" | "operator" | "viewer" | null, url = "/admin?tab=tokens") {
  signIn(controller, mode, role ? operatorResponse(role) : null)
  await act(async () => { renderApp(<AdminPage />, { url }) })
  await waitFor(() => expect(controller.calls("GET", "/v1/auth/me").length).toBeGreaterThan(0))
  await settle()
  await settle()
}

const row = (name: string) => itemButton(`${name}-id`).closest("li")!
const details = () => within(screen.getByRole("complementary", { name: "Details" }))

/** Opens the details of a token, where its buttons are. */
async function openToken(name: string) {
  await waitFor(() => row(name))
  fireEvent.click(itemButton(`${name}-id`))

  return details()
}

/** The tokens of the list, in order. */
const names = () => itemIds().flatMap((id) => (id?.endsWith("-id") && id !== "alice-id" ? [id.slice(0, -3)] : []))

function secretVisible() {
  return document.body.innerHTML.includes(SECRET)
}

describe("API tokens", { timeout: 10_000 }, () => {
  it("lists active tokens first, without a secret, for an Admin session", async () => {
    await renderAdmin("credentials", "admin")
    await waitFor(() => expect(names()).toEqual(["ci-deploy", "fnm-pop1"]))
    expect(row("fnm-pop1")).toHaveTextContent("Reports as fastnetmon, only at pop1")
    // Revoked tokens can do nothing, so they wait until somebody asks for them.
    fireEvent.click(screen.getByRole("button", { name: "Show 1 revoked token" }))
    expect(names()).toEqual(["ci-deploy", "fnm-pop1", "old-fnm"])
    expect(row("old-fnm")).toHaveTextContent("Revoked by alice")
    expect((await openToken("old-fnm")).queryByRole("button", { name: /Revoke|Rotate/ })).not.toBeInTheDocument()
  })

  it.each([
    ["credentials", "operator"],
    ["credentials", "viewer"],
    ["none", null],
    ["mtls", "admin"],
  ] as const)("is absent in %s mode for %s, and the list is never requested", async (mode, role) => {
    await renderAdmin(mode, role)
    expect(screen.queryByRole("region", { name: "API tokens" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Create token" })).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/tokens")).toHaveLength(0)
  })

  it("shows the secret once with snippets, then forgets it when the dialog closes", async () => {
    const log = vi.spyOn(console, "log")
    const error = vi.spyOn(console, "error")
    controller.route("POST", "/v1/tokens", () => json({ ...token("fnm-pop2", { pop: "pop2" }), token: SECRET }, 201))
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: vi.fn(async () => {}) } })
    vi.stubGlobal("isSecureContext", true)
    await renderAdmin("credentials", "admin")
    await screen.findByText("fnm-pop1")
    const listReads = controller.calls("GET", "/v1/tokens").length

    fireEvent.click(screen.getByRole("button", { name: "Create token" }))
    let dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "fnm-pop2" } })
    fireEvent.change(dialog.getByLabelText("Source"), { target: { value: "fastnetmon" } })
    fireEvent.change(dialog.getByLabelText("POP (optional)"), { target: { value: "pop2" } })
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))

    dialog = within(await screen.findByRole("dialog", { name: "Token fnm-pop2 created" }))
    expect(JSON.parse(controller.calls("POST", "/v1/tokens")[0].body ?? "")).toEqual({ name: "fnm-pop2", scope: "ingest", source: "fastnetmon", pop: "pop2" })
    expect(dialog.getByLabelText("Token")).toHaveValue(SECRET)
    // Focus moves into the new view, so the secret and its copy action are announced.
    await waitFor(() => expect(dialog.getByRole("button", { name: "Copy token" })).toHaveFocus())
    // The snippets read the token from a file and keep it off curl's command line.
    const snippets = dialog.getAllByText((_, element) => element?.tagName === "PRE").map((pre) => pre.textContent ?? "")
    expect(snippets.join("\n")).toContain('PREFIXD_TOKEN_FILE="/etc/prefixd/fnm-pop2.token"')
    expect(snippets.join("\n")).toContain("curl -K -")
    expect(snippets.join("\n")).not.toContain(SECRET)
    // The list is refetched; the create response is not written into it.
    await waitFor(() => expect(controller.calls("GET", "/v1/tokens").length).toBeGreaterThan(listReads))

    fireEvent.click(dialog.getByRole("button", { name: "Copy token" }))
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith(SECRET))
    fireEvent.click(dialog.getByRole("button", { name: "Done" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(secretVisible()).toBe(false)

    // Reopening starts from an empty form: the secret was not kept in state.
    fireEvent.click(screen.getByRole("button", { name: "Create token" }))
    dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    expect(dialog.getByLabelText("Name")).toHaveValue("")
    expect(secretVisible()).toBe(false)

    const stored = [...Object.values(localStorage), ...Object.values(sessionStorage)].join("\n")
    expect(stored).not.toContain(SECRET)
    expect(window.location.href).not.toContain(SECRET)

    for (const call of [...log.mock.calls, ...error.mock.calls]) expect(JSON.stringify(call)).not.toContain(SECRET)
  })

  it("builds every snippet from the controller API URL, which is remembered without the secret", async () => {
    controller.route("POST", "/v1/tokens", () => json({ ...token("am-2", { source: "alertmanager" }), token: SECRET }, 201))
    await renderAdmin("credentials", "admin")
    fireEvent.click(await screen.findByRole("button", { name: "Create token" }))
    let dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "am-2" } })
    fireEvent.change(dialog.getByLabelText("Source"), { target: { value: "alertmanager" } })
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))
    dialog = within(await screen.findByRole("dialog", { name: "Token am-2 created" }))
    const api = dialog.getByLabelText("Controller API URL")
    expect(api).toHaveValue(window.location.origin)
    expect(api).toHaveAccessibleDescription(/controller API .*not the dashboard alone/)

    fireEvent.change(api, { target: { value: "https://prefixd-api.example.net:8443/" } })
    const snippets = dialog.getAllByText((_, element) => element?.tagName === "PRE").map((pre) => pre.textContent ?? "")
    const urls = snippets.flatMap((text) => text.match(/https?:\/\/[^\s"']+/g) ?? [])
    expect(urls.length).toBeGreaterThanOrEqual(2)

    for (const url of urls) expect(url.startsWith("https://prefixd-api.example.net:8443/v1/")).toBe(true)
    expect(snippets.join("\n")).not.toContain(window.location.origin)
    expect(localStorage.getItem("prefixd-token-snippet-api")).toBe("https://prefixd-api.example.net:8443/")
    expect(Object.values(localStorage).join("\n")).not.toContain(SECRET)
  })

  it("asks before closing with an uncopied secret", async () => {
    controller.route("POST", "/v1/tokens", () => json({ ...token("am-1", { source: "alertmanager" }), token: SECRET }, 201))
    await renderAdmin("credentials", "admin")
    fireEvent.click(await screen.findByRole("button", { name: "Create token" }))
    let dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "am-1" } })
    fireEvent.change(dialog.getByLabelText("Source"), { target: { value: "alertmanager" } })
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))
    dialog = within(await screen.findByRole("dialog", { name: "Token am-1 created" }))
    expect(dialog.getByText("Alertmanager receiver")).toBeInTheDocument()

    fireEvent.click(dialog.getByRole("button", { name: "Done" }))
    expect(dialog.getByRole("alert")).toHaveTextContent("has not been copied")
    expect(dialog.getByLabelText("Token")).toHaveValue(SECRET)
    fireEvent.keyDown(dialog.getByLabelText("Token"), { key: "Escape" })
    expect(dialog.getByLabelText("Token")).toHaveValue(SECRET)
    fireEvent.click(dialog.getByRole("button", { name: "Close without copying" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(secretVisible()).toBe(false)
  })

  it("shows the controller's refusal and keeps the form", async () => {
    controller.route("POST", "/v1/tokens", () => json({ code: "conflict_resource_exists", error: "name already used; names are never reused" }, 409))
    await renderAdmin("credentials", "admin")
    fireEvent.click(await screen.findByRole("button", { name: "Create token" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "old-fnm" } })
    await choose(dialog.getByRole("combobox", { name: "Scope" }), "operator")
    expect(dialog.queryByLabelText("Source")).not.toBeInTheDocument()
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))
    const alert = await dialog.findByRole("alert")
    expect(alert).toHaveTextContent("name already used; names are never reused")
    expect(alert).not.toHaveTextContent("API error")
    expect(JSON.parse(controller.calls("POST", "/v1/tokens")[0].body ?? "")).toEqual({ name: "old-fnm", scope: "operator" })
    expect(dialog.getByLabelText("Name")).toHaveValue("old-fnm")
  })

  it.each(["503", "gateway", "lost reply", "missing secret"] as const)("names the token to revoke after %s, and takes another name", async (fault) => {
    controller.route("POST", "/v1/tokens", ({ body }) => {
      const { name } = JSON.parse(body ?? "")

      if (name === "ci-two") return json({ ...token(name, { scope: "operator", source: null }), token: SECRET }, 201)
      tokens = [...tokens, token(name, { scope: "operator", source: null })]

      if (fault === "lost reply") throw new TypeError(SECRET)

      return fault === "missing secret" ? json(token(name), 201) : failure(fault === "gateway" ? 502 : 503, SECRET)
    })
    await renderAdmin("credentials", "admin")
    fireEvent.click(await screen.findByRole("button", { name: "Create token" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "ci-one" } })
    await choose(dialog.getByRole("combobox", { name: "Scope" }), "operator")
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))
    const alert = await dialog.findByRole("alert")
    expect(alert).toHaveTextContent("The outcome for ci-one is unknown: the token may exist and work, but its secret is lost.")
    expect(alert).toHaveTextContent("Look for ci-one in the token list, and revoke it")
    await waitFor(() => expect(names()).toContain("ci-one"))
    expect(dialog.queryByRole("button", { name: "Retry same request" })).not.toBeInTheDocument()
    expect(dialog.getByRole("button", { name: "Create token" })).toBeDisabled()

    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "ci-two" } })
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))
    await screen.findByLabelText("Token")
    expect(screen.getByRole("alert")).toHaveTextContent("The outcome for ci-one is unknown")
    expect(controller.calls("POST", "/v1/tokens")).toHaveLength(2)
  })

  it("refuses an ingest token without a source before asking the controller", async () => {
    await renderAdmin("credentials", "admin")
    fireEvent.click(await screen.findByRole("button", { name: "Create token" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Create API token" }))
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "fnm-pop3" } })
    fireEvent.click(dialog.getByRole("button", { name: "Create token" }))
    expect(dialog.getByLabelText("Source")).toHaveAccessibleDescription(/needs a source/)
    expect(controller.calls("POST", "/v1/tokens")).toHaveLength(0)
  })

  it("revokes only after a confirmation that names the token, its source and last use", async () => {
    controller.route("POST", "/v1/tokens/fnm-pop1/revoke", () => {
      tokens = tokens.map((entry) => entry.name === "fnm-pop1" ? { ...entry, revoked_at: created, revoked_by: "alice" } : entry)

      return json(tokens[1])
    })
    await renderAdmin("credentials", "admin")
    fireEvent.click((await openToken("fnm-pop1")).getByRole("button", { name: "Revoke fnm-pop1" }))
    let confirm = within(await screen.findByRole("alertdialog", { name: "Revoke fnm-pop1?" }))
    expect(confirm.getByText("fastnetmon")).toBeInTheDocument()
    expect(confirm.getByText(/Last used/).querySelector("time")).toHaveAttribute("dateTime", created)
    fireEvent.click(confirm.getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(controller.calls("POST", "/v1/tokens/fnm-pop1/revoke")).toHaveLength(0)

    fireEvent.click(screen.getByRole("button", { name: "Revoke fnm-pop1" }))
    confirm = within(await screen.findByRole("alertdialog", { name: "Revoke fnm-pop1?" }))
    fireEvent.click(confirm.getByRole("button", { name: "Revoke" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/tokens/fnm-pop1/revoke")).toHaveLength(1))
    await waitFor(() => expect(screen.queryByRole("button", { name: "Revoke fnm-pop1" })).not.toBeInTheDocument())
    // The button is gone with the right, so the focus stays in the details, which say what is true now.
    await waitFor(() => expect(details().getByRole("button", { name: "Close details" })).toHaveFocus())
    expect(details().getAllByText(/Revoked by alice/)[0]).toBeInTheDocument()
  })

  it("finds the tokens that somebody made, and those of a source", async () => {
    tokens = [token("by-carol", { created_by: "carol" }), token("by-bob", { created_by: "bob", source: "kentik" }), token("gone", { created_by: "carol", revoked_at: created })]
    await renderAdmin("credentials", "admin")
    await waitFor(() => expect(names()).toEqual(["by-bob", "by-carol"]))
    typeAndEnter("Search people and tokens", "carol")
    // Whoever looks for one also finds the revoked ones: their names are never free again.
    await waitFor(() => expect(names()).toEqual(["by-carol", "gone"]))
    typeAndEnter("Search people and tokens", "kentik")
    await waitFor(() => expect(names()).toEqual(["by-bob"]))
    expect(screen.getByText("No person matches")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await waitFor(() => expect(names()).toEqual(["by-bob", "by-carol"]))
  })

  it.each([
    ["standby", STANDBY_MESSAGE],
    ["fence_lost", FENCE_LOST_MESSAGE],
  ] as const)("keeps the confirmation open with the coded %s message when a revoke fails", async (code, text) => {
    controller.route("POST", "/v1/tokens/fnm-pop1/revoke", () => json({ code, error: "server wording" }, 503))
    await renderAdmin("credentials", "admin")
    fireEvent.click((await openToken("fnm-pop1")).getByRole("button", { name: "Revoke fnm-pop1" }))
    const confirm = within(await screen.findByRole("alertdialog", { name: "Revoke fnm-pop1?" }))
    fireEvent.click(confirm.getByRole("button", { name: "Revoke" }))
    const alert = await confirm.findByRole("alert")
    expect(alert).toHaveTextContent(text)
    expect(alert).not.toHaveTextContent("API error")
  })

  it("does not treat a 503 without a standby code as a standby banner", async () => {
    controller.route("POST", "/v1/tokens/fnm-pop1/revoke", () => json({
      error: "controller is in standby", details: { reason: "submitted value 203.0.113.10" },
    }, 503))
    await renderAdmin("credentials", "admin")
    fireEvent.click((await openToken("fnm-pop1")).getByRole("button", { name: "Revoke fnm-pop1" }))
    const confirm = within(await screen.findByRole("alertdialog", { name: "Revoke fnm-pop1?" }))
    fireEvent.click(confirm.getByRole("button", { name: "Revoke" }))
    const alert = await confirm.findByRole("alert")
    expect(alert).toHaveTextContent("controller is in standby")
    expect(alert).not.toHaveTextContent(STANDBY_MESSAGE)
    expect(alert).not.toHaveTextContent("submitted value")
    expect(alert).not.toHaveTextContent('"error"')
  })
})

describe("token rotation", { timeout: 10_000 }, () => {
  const path = "/v1/tokens/fnm-pop1/rotate"
  const receipt = () => json({ ...token("fnm-pop1-r1", { pop: "pop1" }), token: SECRET }, 201)
  const issue = () => screen.getByRole("button", { name: "Issue replacement" })

  async function openRotation(name = "fnm-pop1") {
    const opener = (await openToken(name)).getByRole("button", { name: `Rotate ${name}` })

    opener.focus()
    fireEvent.click(opener)
    await screen.findByRole("dialog", { name: `Rotate ${name}` })

    return opener
  }

  it("uses all creators and revoked names when incrementing a 58-character name", async () => {
    const stem = "a".repeat(55)
    const original = `${stem}-r9`

    tokens = [token(original), token(`${stem.slice(0, 54)}-r10`, { created_by: "bob", revoked_at: created })]
    await renderAdmin("credentials", "admin")
    typeAndEnter("Search people and tokens", "alice")
    await waitFor(() => expect(names()).toEqual([original]))
    await openRotation(original)
    expect(screen.getByLabelText("Replacement name")).toHaveValue(`${stem.slice(0, 54)}-r11`)
    expect(screen.getByText("any POP")).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText("Replacement name"), { target: { value: "Bad Name" } })
    fireEvent.click(issue())
    expect(screen.getByLabelText("Replacement name")).toBeInvalid()
    expect(controller.requests.filter((call) => call.method === "POST")).toHaveLength(0)
  })

  it("requires a lifetime and an explicit switch to never for expired recovery", async () => {
    tokens = [token("fnm-pop1", { expires_at: "2000-01-01T00:00:00Z", pop: "pop1" })]
    controller.route("POST", path, receipt)
    await renderAdmin("credentials", "admin")
    await openRotation()
    const dialog = within(screen.getByRole("dialog"))

    expect(dialog.getByText(/no overlap/)).toBeInTheDocument()

    for (const text of ["ingest", "fastnetmon", "pop1", "not recorded"]) expect(dialog.getByText(text)).toBeInTheDocument()
    expect(dialog.getAllByRole("textbox")).toHaveLength(1)
    expect(issue()).toBeDisabled()
    await choose(dialog.getByRole("combobox"), "Never")
    expect(issue()).toBeDisabled()
    fireEvent.click(dialog.getByRole("checkbox"))
    fireEvent.click(issue())
    await screen.findByLabelText("Token")
    expect(JSON.parse(controller.calls("POST", path)[0].body ?? "")).toEqual({ name: "fnm-pop1-r1", expires_at: null })
  })

  it("submits once, keeps the receipt across failed refresh and forgets it on close", async () => {
    const reply = deferred<Response>()
    const writeText = vi.fn(async () => {})

    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } })
    vi.stubGlobal("isSecureContext", true)
    controller.route("POST", path, () => reply.promise)
    await renderAdmin("credentials", "admin")
    const opener = await openRotation()

    controller.route("GET", "/v1/tokens", () => failure(503))
    const form = screen.getByLabelText<HTMLInputElement>("Replacement name").form

    if (!form) throw new Error("Missing form")
    act(() => {
      fireEvent.submit(form)
      fireEvent.submit(form)
    })
    expect(issue()).toBeDisabled()
    expect(controller.calls("POST", path)).toHaveLength(1)
    reply.resolve(receipt())
    const copy = await screen.findByRole("button", { name: "Copy token" })

    await settle()
    expect(screen.getByLabelText("Token")).toHaveValue(SECRET)
    expect(screen.getByText(/confirm delivery/)).toHaveTextContent(/Then revoke fnm-pop1 separately/)
    expect(writeText).not.toHaveBeenCalled()
    expect(controller.requests.filter((call) => call.method === "POST")).toHaveLength(1)
    fireEvent.click(copy)
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(SECRET))
    await settle()
    fireEvent.keyDown(copy, { key: "Escape" })
    expect(screen.getByLabelText("Token")).toHaveValue(SECRET)
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    await waitFor(() => expect(opener).toHaveFocus())
    expect(screen.getByText(/token list is stale/)).toBeInTheDocument()
    await openRotation()
    expect(screen.getByLabelText("Replacement name")).toHaveValue("fnm-pop1-r1")
    expect(secretVisible()).toBe(false)
    expect([...Object.values(localStorage), ...Object.values(sessionStorage), window.location.href].join(" ")).not.toContain(SECRET)
  })

  it("keeps the one-time token open across repeated outside presses and Escape", async () => {
    controller.route("POST", path, receipt)
    await renderAdmin("credentials", "admin")
    await openRotation()
    fireEvent.click(issue())
    const secret = await screen.findByLabelText("Token")

    for (let i = 0; i < 2; i++) {
      fireEvent.keyDown(secret, { key: "Escape" })
      fireEvent.pointerDown(document.body, { button: 0, pointerType: "mouse" })
      fireEvent.mouseDown(document.body)
      fireEvent.click(document.body)
      await settle()
      expect(screen.getByLabelText("Token")).toHaveValue(SECRET)
    }

    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: "Close without copying" }))
    await waitFor(() => expect(secretVisible()).toBe(false))
  })

  it("asks before discarding an uncopied replacement and restores focus", async () => {
    controller.route("POST", path, receipt)
    await renderAdmin("credentials", "admin")
    const opener = await openRotation()

    fireEvent.click(issue())
    await screen.findByLabelText("Token")
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(screen.getByRole("alert")).toHaveTextContent(/not been copied/)
    fireEvent.click(screen.getByRole("button", { name: "Close without copying" }))
    await waitFor(() => expect(opener).toHaveFocus())
    expect(secretVisible()).toBe(false)
  })

  it.each(["503", "storage unavailable", "gateway", "lost reply", "timeout", "unreadable", "missing secret", "bad token"] as const)("never retries automatically after %s; explicit retry preserves the absolute deadline", async (fault) => {
    controller.route("POST", path, () => {
      if (fault === "lost reply") throw new TypeError(SECRET)

      if (fault === "timeout") throw new DOMException("The operation timed out.", "TimeoutError")

      if (fault === "unreadable") return new Response("{", { status: 201 })

      if (fault === "missing secret") return json(token("fnm-pop1-r1"), 201)

      if (fault === "bad token") return json({ ...token("fnm-pop1-r1"), token: "bad" }, 201)

      if (fault === "storage unavailable") return json({ code: "storage_unavailable", error: "storage unavailable" }, 503)

      if (fault === "gateway") return failure(502, SECRET)

      return failure(503, SECRET)
    })
    await renderAdmin("credentials", "admin")
    await openRotation()
    await choose(screen.getByRole("combobox", { name: "Replacement expiry" }), "30 days")
    fireEvent.click(issue())
    const unknown = await screen.findByRole("alert")
    expect(unknown).toHaveTextContent(/Outcome unknown for fnm-pop1-r1/)
    expect(unknown).not.toHaveTextContent(/standby|fence|shutting/i)
    await settle()
    expect(controller.calls("POST", path)).toHaveLength(1)
    expect(controller.calls("POST", "/v1/tokens")).toHaveLength(0)
    expect(secretVisible()).toBe(false)
    expect(screen.getByLabelText("Replacement name")).toBeDisabled()
    const first = controller.calls("POST", path)[0].body

    expect(JSON.parse(first ?? "")).toEqual({ name: "fnm-pop1-r1", expires_at: expect.stringMatching(/Z$/) })
    controller.route("POST", path, () => failure(409, SECRET))
    fireEvent.click(screen.getByRole("button", { name: "Retry same request" }))
    await screen.findByText(/probably succeeded/)
    const conflict = screen.getByRole("alert")
    expect(conflict).toHaveTextContent(/probably succeeded/)
    expect(conflict).toHaveTextContent(/fnm-pop1-r1/)
    expect(conflict).toHaveTextContent(/creator and rotation audit/)
    expect(conflict).toHaveTextContent(/revoke it if it is yours/)
    expect(controller.calls("POST", path).map((call) => call.body)).toEqual([first, first])
    expect(secretVisible()).toBe(false)
    expect(screen.getByLabelText("Replacement name")).not.toBeDisabled()
    expect(screen.getByRole("combobox", { name: "Replacement expiry" })).not.toBeDisabled()
    expect(issue()).toBeDisabled()
    expect(screen.queryByRole("button", { name: "Retry same request" })).not.toBeInTheDocument()
  })

  it("lets a retry conflict edit and issue a new name while keeping the lost-request note", async () => {
    let attempts = 0

    controller.route("POST", path, () => {
      attempts += 1

      if (attempts === 1) return failure(503)

      if (attempts === 2) return failure(409, SECRET)

      return json({ ...token("fnm-pop1-r2", { pop: "pop1" }), token: SECRET }, 201)
    })
    await renderAdmin("credentials", "admin")
    await openRotation()
    await choose(screen.getByRole("combobox", { name: "Replacement expiry" }), "30 days")
    fireEvent.click(issue())
    await screen.findByText(/Outcome unknown/)
    fireEvent.click(screen.getByRole("button", { name: "Retry same request" }))
    await screen.findByText(/probably succeeded/)
    expect(screen.getByRole("alert")).toHaveTextContent(/probably succeeded/)
    const name = screen.getByLabelText("Replacement name")
    fireEvent.change(name, { target: { value: "fnm-pop1-r2" } })
    expect(issue()).toBeEnabled()
    fireEvent.click(issue())
    await screen.findByLabelText("Token")
    expect(screen.getByRole("alert")).toHaveTextContent(/probably succeeded/)
    expect(screen.getByRole("alert")).toHaveTextContent(/fnm-pop1-r1/)
    const bodies = controller.calls("POST", path).map((call) => JSON.parse(call.body ?? ""))
    expect(bodies.slice(0, 2)).toEqual([bodies[0], bodies[0]])
    expect(bodies[2]).toMatchObject({ name: "fnm-pop1-r2", expires_at: expect.stringMatching(/Z$/) })
  })

  it.each([
    ["standby", 503, "standby", "controller is in standby", STANDBY_MESSAGE],
    ["fence lost", 503, "fence_lost", "controller lost the fence", FENCE_LOST_MESSAGE],
    ["shutting down", 503, "shutting_down", "controller is shutting down", /controller is shutting down/],
    ["rate limited", 429, "rate_limited", "slow down", /Too many requests\. Retry after 5 seconds\./],
    ["controller refusal", 400, "validation_failed", "cannot rotate a revoked token", /cannot rotate a revoked token/],
    ["forbidden", 403, "session_required", "identity management requires a signed-in session", /signed-in session/],
    ["not found", 404, "not_found", "token not found", /token not found/],
    ["bad body", 422, "invalid_body", "expected an object with only name and expires_at", /expected an object/],
  ] as const)("shows a definite %s refusal and leaves the form editable", async (_label, status, code, message, expected) => {
    controller.route("POST", path, () => {
      const body = { code, error: message }

      return json(status === 429 ? { ...body, retry_after_seconds: 5 } : body, status)
    })
    await renderAdmin("credentials", "admin")
    await openRotation()
    await choose(screen.getByRole("combobox", { name: "Replacement expiry" }), "30 days")
    fireEvent.click(issue())
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent(expected)
    expect(alert).not.toHaveTextContent(/Outcome unknown/)
    expect(screen.getByLabelText("Replacement name")).not.toBeDisabled()
    expect(screen.getByRole("combobox", { name: "Replacement expiry" })).not.toBeDisabled()
    expect(issue()).toBeEnabled()
    expect(screen.queryByRole("button", { name: "Retry same request" })).not.toBeInTheDocument()
    expect(controller.calls("POST", path)).toHaveLength(1)
  })

  it("unlocks a refused retry, shows its reason, and keeps the first attempt's note through a new issue", async () => {
    let attempts = 0

    controller.route("POST", path, () => {
      attempts += 1

      if (attempts === 1) return failure(503)

      if (attempts === 2) return json({ code: "validation_failed", error: "cannot rotate a revoked token" }, 400)

      return json({ ...token("fnm-pop1-r2", { pop: "pop1" }), token: SECRET }, 201)
    })
    await renderAdmin("credentials", "admin")
    await openRotation()
    await choose(screen.getByRole("combobox", { name: "Replacement expiry" }), "30 days")
    fireEvent.click(issue())
    await screen.findByText(/Outcome unknown/)
    fireEvent.click(screen.getByRole("button", { name: "Retry same request" }))
    await screen.findByText("cannot rotate a revoked token")
    const alerts = screen.getAllByRole("alert").map((node) => node.textContent ?? "")
    expect(alerts.join(" ")).toMatch(/still unknown until it is checked/)
    expect(alerts.join(" ")).toMatch(/fnm-pop1-r1/)
    expect(screen.getByLabelText("Replacement name")).not.toBeDisabled()
    expect(screen.getByRole("combobox", { name: "Replacement expiry" })).not.toBeDisabled()
    expect(issue()).toBeEnabled()
    expect(screen.queryByRole("button", { name: "Retry same request" })).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText("Replacement name"), { target: { value: "fnm-pop1-r2" } })
    expect(screen.getAllByRole("alert").map((node) => node.textContent ?? "").join(" ")).toMatch(/still unknown until it is checked/)
    fireEvent.click(issue())
    await screen.findByLabelText("Token")
    expect(screen.getAllByRole("alert").map((node) => node.textContent ?? "").join(" ")).toMatch(/still unknown until it is checked/)
    expect(screen.getAllByRole("alert").map((node) => node.textContent ?? "").join(" ")).toMatch(/fnm-pop1-r1/)
  })

  it("keeps an edited name after a collision and offers no fallback creation", async () => {
    controller.route("POST", path, () => failure(409, SECRET))
    await renderAdmin("credentials", "admin")
    await openRotation()
    const name = screen.getByLabelText("Replacement name")

    fireEvent.change(name, { target: { value: "custom" } })
    fireEvent.click(issue())
    expect(await screen.findByRole("alert")).toHaveTextContent(/already used/)
    expect(name).toHaveValue("custom")
    expect(issue()).toBeDisabled()
    expect(secretVisible()).toBe(false)
    expect(controller.calls("POST", "/v1/tokens")).toHaveLength(0)
    fireEvent.change(name, { target: { value: "different" } })
    expect(issue()).toBeEnabled()
  })

  it("blocks rotation when the original is revoked during the dialog", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    const app = renderApp(<AdminPage />, { url: "/admin?tab=tokens" })

    await openRotation()
    tokens = [token("fnm-pop1", { revoked_at: created })]
    await act(async () => { await app.mutate()("api-tokens") })
    expect(screen.getByRole("alert")).toHaveTextContent(/revoked/)
    expect(issue()).toBeDisabled()
  })

  it.each(["viewer", "admin"] as const)("drops a late receipt after changing to another %s", async (role) => {
    const pending = deferred<Response>()

    interface AuthProbe { current?: ReturnType<typeof useAuth> }

    const auth: AuthProbe = {}

    function Probe() {
      auth.current = useAuth()

      return null
    }

    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("POST", path, () => pending.promise)
    renderApp(<><Probe /><AdminPage /></>, { url: "/admin?tab=tokens" })
    await openRotation()
    fireEvent.click(issue())
    signIn(controller, "credentials", operatorResponse(role, "bob"))
    await act(async () => { await auth.current?.refresh() })
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    pending.resolve(receipt())
    await settle()
    expect(secretVisible()).toBe(false)

    if (role === "viewer") expect(screen.queryByRole("region", { name: "API tokens" })).not.toBeInTheDocument()
    else await openRotation()
    expect(secretVisible()).toBe(false)
  })
})

describe("token expiry", () => {
  const now = Date.parse("2026-12-21T12:00:00.000Z")
  const window = 14 * 24 * 60 * 60 * 1000
  const at = (offset: number) => new Date(now + offset).toISOString()

  const state = (expires: number | null, used: number | null = null, revoked: number | null = null) => tokenExpiry({
    expires_at: expires === null ? null : at(expires),
    last_used_at: used === null ? null : at(used),
    revoked_at: revoked === null ? null : at(revoked),
  }, now)

  it.each([
    ["never expires", null, null, "active", false],
    ["14 d + 1 ms ahead", window + 1, null, "active", false],
    ["exactly 14 d ahead", window, null, "soon", true],
    ["14 d - 1 ms ahead", window - 1, null, "soon", true],
    ["1 ms ahead", 1, null, "soon", true],
    ["exactly now", 0, null, "expired", true],
    ["1 ms ago", -1, null, "expired", true],
    ["used 14 d - 1 ms ago", -1, 1 - window, "expired-recently-used", true],
    ["used exactly 14 d ago", -1, -window, "expired-recently-used", true],
    ["used 14 d + 1 ms ago", -1, -window - 1, "expired", true],
    ["expired exactly 14 d ago", -window, null, "expired", true],
    ["expired 14 d + 1 ms ago", -window - 1, null, "expired", false],
    ["expired 14 d + 1 ms ago but just used", -window - 1, -1, "expired-recently-used", false],
  ] as const)("%s", (_, expires, used, expected, warns) => {
    expect(state(expires, used)).toEqual({ state: expected, warns })
  })

  it("lets a revocation win over every expiry", () => {
    for (const expires of [null, window, 1, 0, -1]) expect(state(expires, -1, -1)).toEqual({ state: "revoked", warns: false })
  })
})

describe("token expiry warnings", { timeout: 10_000 }, () => {
  const now = Date.parse("2026-12-21T12:00:00.000Z")
  const minute = 60_000
  const day = 24 * 60 * minute
  const at = (offset: number) => new Date(now + offset).toISOString()

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] })
    vi.setSystemTime(now)
  })

  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  async function renderTokens() {
    signIn(controller, "credentials", operatorResponse("admin"))
    await act(async () => { renderApp(<TimeZoneProvider><AdminPage /></TimeZoneProvider>, { url: "/admin?tab=tokens" }) })

    // Checked on every DOM change: only setInterval and Date are faked.
    await waitFor(() => expect(notice()).toBeInTheDocument())
  }

  async function advance(ms: number) {
    await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
    await settle()
  }

  /** Refocuses the window at `time`, and returns once the refresh that starts is left pending. */
  async function refocusAt(time: number) {
    const asked = deferred<void>()

    controller.route("GET", "/v1/tokens", () => {
      asked.resolve()

      return deferred<Response>().promise
    })
    vi.setSystemTime(time)
    await act(async () => {
      window.dispatchEvent(new Event("focus"))
      await asked.promise
    })
  }

  /** What the page says about the tokens as a whole; empty when nothing needs somebody. */
  const notice = () => screen.getByRole("status", { name: "Tokens that need attention" })

  it("puts expired ingest tokens in use first, then soon by expiry, then the usual order", async () => {
    tokens = [
      token("a-revoked", { revoked_at: at(-day), revoked_by: "alice", expires_at: at(day) }),
      token("b-expired", { expires_at: at(-30 * day) }),
      token("c-operator", { scope: "operator", source: null, expires_at: at(-day), last_used_at: at(-day) }),
      token("d-active"),
      token("e-soon-later", { expires_at: at(9 * day) }),
      token("f-soon-first", { expires_at: at(2 * day) }),
      token("g-detector", { expires_at: at(-day), last_used_at: at(-day - minute) }),
    ]
    await renderTokens()
    expect(names()).toEqual(["g-detector", "f-soon-first", "e-soon-later", "d-active", "b-expired", "c-operator"])
    fireEvent.click(screen.getByRole("button", { name: "Show 1 revoked token" }))
    expect(names().at(-1)).toBe("a-revoked")
    expect(row("g-detector")).toHaveTextContent("State: Expired 1d ago")
    expect(row("f-soon-first")).toHaveTextContent("State: Expires in 2d")
    expect(row("d-active")).toHaveTextContent("State: Active")
    expect(row("d-active")).toHaveTextContent("Last use: None recorded")
    expect(row("b-expired")).toHaveTextContent("State: Expired 30d ago")
    expect(row("a-revoked")).toHaveTextContent("State: Revoked by alice")

    // b-expired is long past, so it keeps its row without a standing warning.
    expect(notice()).toHaveTextContent("4 tokens need attention")
    expect(notice()).toHaveTextContent("g-detector expired, but was used in the last 14 days. This is a possible detector outage, not proof of lost events")
    expect(notice()).toHaveTextContent("f-soon-first, e-soon-later expire within 14 days.")
    expect(notice()).toHaveTextContent("c-operator has expired recently.")

    // Each name leads to its details, also from there.
    fireEvent.click(within(notice()).getByRole("button", { name: "g-detector" }))
    expect(details().getByText(/a detector may be locked out/)).toBeInTheDocument()
  })

  it("shows the exact expiry and last use in the selected timezone", async () => {
    localStorage.setItem(TIME_ZONE_STORAGE_KEY, "Asia/Tokyo")
    tokens = [token("fnm-pop1", { expires_at: at(day), last_used_at: at(-day) })]
    await renderTokens()
    const panel = await openToken("fnm-pop1")
    expect(panel.getByText("22 Dec 21:00:00 UTC+09:00")).toHaveAttribute("dateTime", at(day))
    expect(panel.getByText("20 Dec 21:00:00 UTC+09:00")).toHaveAttribute("dateTime", at(-day))
  })

  it("crosses each boundary on the minute tick while the refresh is still pending", async () => {
    tokens = [token("fnm-pop1", { expires_at: at(14 * day + minute), last_used_at: at(0) })]
    await renderTokens()
    expect(row("fnm-pop1")).toHaveTextContent(/State: Active(?! when)|State: Expires in 14d/)
    expect(notice()).toBeEmptyDOMElement()

    controller.route("GET", "/v1/tokens", () => deferred<Response>().promise)
    await advance(minute)
    expect(row("fnm-pop1")).toHaveTextContent("State: Expires in")
    expect(notice()).toHaveTextContent("1 token needs attention")
  })

  it("crosses into expired when the window regains focus", async () => {
    tokens = [token("fnm-pop1", { expires_at: at(minute / 2), last_used_at: at(0) })]
    await renderTokens()
    expect(row("fnm-pop1")).toHaveTextContent("State: Expires in")

    await refocusAt(now + minute / 2)
    expect(row("fnm-pop1")).toHaveTextContent("State: Expired")
  })

  it("keeps the last list and calls it stale after a failed refresh, then recovers on its own", async () => {
    // Polling and the app's shared retry run on setTimeout, so this test fakes every timer.
    vi.useRealTimers()
    vi.useFakeTimers()
    vi.setSystemTime(now)
    vi.spyOn(console, "error").mockImplementation(() => {})
    tokens = [token("fnm-pop1")]
    signIn(controller, "credentials", operatorResponse("admin"))
    renderApp(<SWRProvider><TimeZoneProvider><AdminPage /></TimeZoneProvider></SWRProvider>, { url: "/admin?tab=tokens" })
    await advance(100)
    expect(row("fnm-pop1")).toHaveTextContent(/State: Active(?! when)|State: Expires in 14d/)

    controller.route("GET", "/v1/tokens", () => failure(500))
    await advance(minute)
    expect(notice()).toHaveTextContent("stale")
    expect(notice()).toHaveTextContent("This token list is stale. It could not be refreshed.Last received 21 Dec 12:00:00 UTC.")
    expect(notice()).toHaveTextContent("a missing warning does not mean all is well")
    expect(row("fnm-pop1")).toHaveTextContent("State: Active when last read")

    // The shared retry outlives the failure, without focus or a manual retry.
    await advance(10 * minute)
    tokens = [token("fnm-pop1", { expires_at: at(day) })]
    controller.route("GET", "/v1/tokens", () => json({ tokens, count: 1 }))
    await advance(minute / 2)
    expect(notice()).not.toHaveTextContent("stale")
    expect(row("fnm-pop1")).toHaveTextContent("State: Expires in")
  })

  it("calls an old list stale while its refresh is still pending", async () => {
    tokens = [token("fnm-pop1")]
    await renderTokens()
    // Waking from sleep: hours pass without a tick.
    await refocusAt(now + 3 * 60 * minute)
    expect(notice()).toHaveTextContent("This token list is stale")
    expect(row("fnm-pop1")).toHaveTextContent("State: Active when last read")
  })

  it("offers a retry instead of an empty list when the first load fails", async () => {
    controller.route("GET", "/v1/tokens", () => failure(500))
    await renderTokens()
    expect(screen.getByText("Unable to load API tokens")).toBeInTheDocument()
    expect(screen.queryByText("No API tokens")).not.toBeInTheDocument()
  })

  it("counts warnings that a filter hides, and still leads to them", async () => {
    tokens = [
      token("alice-ok"),
      token("bob-detector", { created_by: "bob", expires_at: at(-day), last_used_at: at(-day) }),
    ]
    await renderTokens()
    expect(notice()).toHaveTextContent("1 token needs attention")
    expect(notice()).not.toHaveTextContent("because of the filters")

    typeAndEnter("Search people and tokens", "alice")
    await waitFor(() => expect(names()).toEqual(["alice-ok"]))
    expect(notice()).toHaveTextContent("1 token needs attention")
    expect(notice()).toHaveTextContent("It is not in the list below, because of the filters.")
    fireEvent.click(within(notice()).getByRole("button", { name: "bob-detector" }))
    expect(details().getByRole("button", { name: "Rotate bob-detector" })).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await waitFor(() => expect(names()).toEqual(["bob-detector", "alice-ok"]))
    expect(notice()).not.toHaveTextContent("because of the filters")
  })
})

describe("operator accounts without a session", () => {
  it("lists accounts in none mode but offers no identity changes", async () => {
    await renderAdmin("none", null, "/admin?tab=users")
    expect(await screen.findByRole("button", { name: "alice" })).toBeInTheDocument()
    fireEvent.click(itemButton("alice-id"))
    expect(details().getByText("Can change everything")).toBeInTheDocument()
    expect(screen.getByText(/need a signed-in Admin session/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Add person" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Change password/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /^Delete/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "API tokens" })).not.toBeInTheDocument()
  })

  it("does not fetch accounts in mtls mode even with a retained Admin session", async () => {
    await renderAdmin("mtls", "admin", "/admin?tab=users")
    expect(controller.calls("GET", "/v1/operators")).toHaveLength(0)
    expect(screen.queryByRole("region", { name: "People" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Add person" })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Change password/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "API tokens" })).not.toBeInTheDocument()
  })

  it("offers identity changes to an Admin session", async () => {
    await renderAdmin("credentials", "admin", "/admin?tab=users")
    expect(await screen.findByRole("button", { name: "Add person" })).toBeInTheDocument()
    fireEvent.click(itemButton("alice-id"))
    expect(details().getByRole("button", { name: "Change password for alice" })).toBeInTheDocument()
  })
})

describe("token snippets", () => {
  const origin = "https://prefixd.example.net"

  function fileSetup(snippets: { title: string; text: string }[]) {
    return snippets[0].text.split("\n")
  }

  it("covers each client from a token file, never the secret", () => {
    const fastnetmon = tokenSnippets({ name: "fnm-pop1", scope: "ingest", source: "fastnetmon" }, origin)
    expect(fastnetmon.map((snippet) => snippet.title)).toEqual(["Token file", "FastNetMon notify script (/etc/default/prefixd)", "Test with curl"])
    expect(fastnetmon[1].text).toBe(`PREFIXD_API="${origin}"\nPREFIXD_TOKEN_FILE="/etc/prefixd/fnm-pop1.token"`)

    const hostgroup = tokenSnippets({ name: "fnm-hg", scope: "ingest", source: "fastnetmon-hostgroup" }, origin)
    expect(hostgroup[1].title).toBe("Hostgroup shim, one event per attacked network")
    expect(hostgroup[1].text).toContain('"source": "fastnetmon-hostgroup"')
    expect(hostgroup[1].text).toContain(`$(cat /etc/prefixd/fnm-hg.token)`)
    expect(hostgroup[1].text).toContain(`curl -K - -X POST "${origin}/v1/events"`)

    const alertmanager = tokenSnippets({ name: "am", scope: "ingest", source: "alertmanager" }, origin)
    expect(alertmanager[1].text).toContain(`url: "${origin}/v1/signals/alertmanager"`)
    expect(alertmanager[1].text).toContain("credentials_file: /etc/prefixd/am.token")

    const webhook = tokenSnippets({ name: "kentik-1", scope: "ingest", source: "kentik" }, origin, ["kentik"])
    expect(webhook[1].text).toContain(`${origin}/v1/signals/webhook/kentik`)
    expect(tokenSnippets({ name: "k", scope: "ingest", source: "kentik" }, origin, [])).toHaveLength(2)

    const operator = tokenSnippets({ name: "ci", scope: "operator", source: null }, origin)
    expect(operator.map((snippet) => snippet.title)).toEqual(["Token file", "prefixdctl", "Test with curl"])
    // The CLI reads the file itself, so the token never enters the environment.
    expect(operator[1].text).toContain("export PREFIXD_TOKEN_FILE=/etc/prefixd/ci.token")
    expect(operator[2].text).toContain(`curl -K - --fail-with-body ${origin}/v1/health/detail`)

    for (const snippet of [...fastnetmon, ...hostgroup, ...alertmanager, ...webhook, ...operator]) {
      expect(snippet.text).not.toMatch(/prefixd_[A-Za-z0-9_-]{43}/)
      expect(snippet.text).not.toMatch(/PREFIXD_TOKEN=/)
      expect(snippet.text).not.toMatch(/curl[^|\n]* -H ['"]?Authorization/)
    }
  })

  it.each([
    [{ name: "fnm-pop1", scope: "ingest", source: "fastnetmon" }, "fastnetmon"],
    [{ name: "fnm-hg", scope: "ingest", source: "fastnetmon-hostgroup" }, "fastnetmon"],
    [{ name: "am", scope: "ingest", source: "alertmanager" }, "alertmanager"],
    [{ name: "kentik-1", scope: "ingest", source: "kentik" }, "<the client's account>"],
    [{ name: "ci", scope: "operator", source: null }, "<the client's account>"],
  ] as const)("makes the token file %j private to %s", (token, user) => {
    const file = `/etc/prefixd/${token.name}.token`
    const lines = fileSetup(tokenSnippets(token, origin))
    const commands = lines.filter((line) => !line.startsWith("#"))

    // The directory exists, the file is created private, then handed to the client and made read-only.
    expect(commands).toEqual([
      `CLIENT_USER="${user}"`,
      "sudo install -d -m 0755 /etc/prefixd",
      `sudo sh -c 'set -C; umask 077; cat > ${file}'`,
      `sudo chown "$CLIENT_USER" ${file}`,
      `sudo chmod 0400 ${file}`,
    ])
    expect(lines.join("\n")).not.toMatch(/chmod (0?[0-7][0-7][1-7]|[ao]\+r)/)

    // The test reads the client's file through sudo, as a login user cannot.
    const test = tokenSnippets(token, origin).at(-1)?.text ?? ""
    expect(test).toContain(`"$(sudo cat ${file})"`)
  })

  it("says where Alertmanager runs and how to mount the file into a container", () => {
    const text = fileSetup(tokenSnippets({ name: "am", scope: "ingest", source: "alertmanager" }, origin)).join("\n")
    expect(text).toContain("prometheus on Debian and Ubuntu packages")
    expect(text).toMatch(/In a container, mount the file read-only/)
    expect(text).toContain("never make it world-readable")
  })
})
