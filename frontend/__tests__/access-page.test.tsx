import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import type { ApiToken, OperatorInfo, SsoAccount } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, itemIds, typeAndEnter, windowWidth } from "./support/list-page"

const controller = useFakeController()
const DAY = 24 * 60 * 60 * 1000
const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString()

let people: OperatorInfo[]
let tokens: ApiToken[]
let accounts: SsoAccount[]

const person = (username: string, role: OperatorInfo["role"], overrides: Partial<OperatorInfo> = {}): OperatorInfo =>
  ({ ...operatorResponse(role, username), created_at: ago(90), created_by: "alice", last_login_at: ago(1), ...overrides })

const token = (name: string, overrides: Partial<ApiToken> = {}): ApiToken => ({
  token_id: `${name}-token`, name, scope: "ingest", source: "fastnetmon", pop: null, created_by: "alice", created_at: ago(90),
  expires_at: null, last_used_at: ago(0), revoked_at: null, revoked_by: null, ...overrides,
})

beforeEach(() => {
  windowWidth(1440)
  people = [person("vera", "viewer"), person("omar", "operator", { last_login_at: ago(61) }), person("alice", "admin", { created_by: null }), person("newbie", "operator", { created_at: ago(2), last_login_at: null })]
  tokens = [
    token("fnm"),
    token("scripts", { scope: "operator", source: null, created_by: "omar", last_used_at: ago(45) }),
    token("terraform", { scope: "admin", source: null, created_by: "omar" }),
    token("gone", { created_by: "omar", revoked_at: ago(3), revoked_by: "alice" }),
  ]
  accounts = []
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/operators", () => json({ operators: people, count: people.length }))
  controller.route("GET", "/v1/tokens", () => json({ tokens, count: tokens.length }))
  controller.route("GET", "/v1/sso-accounts", () => json({ accounts, count: accounts.length }))
})

const details = () => within(screen.getByRole("complementary", { name: "Details" }))

async function renderAccess(url = "/admin?tab=users") {
  const app = renderApp(<AdminPage />, { url })
  await screen.findByRole("list", { name: "People" })
  await waitFor(() => expect(screen.queryByRole("status", { name: "Loading API tokens" })).not.toBeInTheDocument())

  return app
}

async function openPerson(name: string) {
  fireEvent.click(itemButton(`${name}-id`))

  return details()
}

async function deletePerson(name: string) {
  fireEvent.click((await openPerson(name)).getByRole("button", { name: `Delete ${name}` }))
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }))
  await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
}

describe("who has access", () => {
  it("lists people by what they may do, and says who is signed in", async () => {
    await renderAccess()
    expect(itemIds().slice(0, 4)).toEqual(["alice-id", "newbie-id", "omar-id", "vera-id"])
    expect(screen.getByRole("region", { name: "People" })).toHaveTextContent("1 admin, 2 operators, and 1 viewer")
    expect(itemButton("alice-id").closest("li")).toHaveTextContent("This is you")
    expect(itemButton("newbie-id").closest("li")).toHaveTextContent("Last sign-in: None recorded")
    // A revoked token is no access any more.
    expect(itemButton("omar-id").closest("li")).toHaveTextContent("Working tokens: 2")
  })

  it("answers who can change rules, and keeps the question in the address", async () => {
    await renderAccess("/admin?tab=users&show=change")
    await waitFor(() => expect(itemIds()).toEqual(["alice-id", "newbie-id", "omar-id", "scripts-token", "terraform-token"]))
    expect(screen.getByRole("combobox", { name: "Show" })).toHaveValue("change")
  })

  it("says that the roles of directory accounts are not known, instead of listing them as an answer", async () => {
    accounts = [{ account_id: "dir", actor: "oidc:dir", issuer: "https://sso.example.org", subject: "sub", display_name: "dora", first_login_at: ago(9), last_login_at: ago(1), deleted_at: null }]
    await renderAccess("/admin?tab=users&show=change")
    const directory = await screen.findByRole("region", { name: "Directory accounts" })
    expect(directory).toHaveTextContent("Whether these people can change rules is not known here")
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await waitFor(() => expect(directory).not.toHaveTextContent("is not known here"))
    expect(directory).toHaveTextContent("dora")
  })

  it("answers what nobody used for 30 days, without those that are newer", async () => {
    await renderAccess("/admin?tab=users&show=idle")
    await waitFor(() => expect(itemIds()).toEqual(["omar-id", "scripts-token"]))
  })

  it("never calls something unused, only without a recorded use", async () => {
    tokens = [token("quiet", { last_used_at: null })]
    await renderAccess("/admin?tab=users&show=idle&id=quiet-token")
    expect(screen.getByRole("combobox", { name: "Show" })).toHaveDisplayValue("No use recorded for 30 days")
    expect(details().getByText("Active, but no use recorded for 30 days")).toBeInTheDocument()
    expect(details().getByText("The record can miss a use, so ask before you revoke it.")).toBeInTheDocument()
  })

  it("says what an empty answer about unused access proves", async () => {
    people = [person("alice", "admin")]
    tokens = [token("fnm")]
    renderApp(<AdminPage />, { url: "/admin?tab=users&show=idle" })
    expect(await screen.findByText("Each account has a sign-in recorded in the last 30 days, or is newer than that.")).toBeInTheDocument()
    expect(await screen.findByText("Each working token has a use recorded in the last 30 days, or is newer than that.")).toBeInTheDocument()
  })

  it("does not call the number of tokens zero when their list could not be read", async () => {
    controller.route("GET", "/v1/tokens", () => failure(503))
    renderApp(<AdminPage />, { url: "/admin?tab=users" })
    await waitFor(() => itemButton("omar-id"))
    await waitFor(() => expect(itemButton("omar-id").closest("li")).toHaveTextContent("Working tokens: Not known"))
    expect((await openPerson("omar")).getByText(/They could not be read/)).toBeInTheDocument()
    controller.route("DELETE", "/v1/operators/omar-id", () => new Response(null, { status: 204 }))
    await deletePerson("omar")
    expect(await screen.findByText(/Whether tokens that omar made still work is not known/)).toBeInTheDocument()
  })

  it("does not call tokens unreadable while they are loading", async () => {
    const pending = deferred<Response>()
    controller.route("GET", "/v1/tokens", () => pending.promise)
    renderApp(<AdminPage />, { url: "/admin?tab=users&id=omar-id" })
    expect(await screen.findByRole("status", { name: "Loading the tokens" })).toBeInTheDocument()
    expect(details().queryByText(/could not be read/)).not.toBeInTheDocument()
    await act(async () => pending.resolve(json({ tokens, count: tokens.length })))
    expect(await details().findByRole("button", { name: "terraform" })).toBeInTheDocument()
  })

  it("does not look as if there never was a token when all of them have ended", async () => {
    tokens = [token("gone", { created_by: "omar", revoked_at: ago(3), revoked_by: "alice" }), token("late", { created_by: "omar", expires_at: ago(40) })]
    await renderAccess()
    expect(itemButton("omar-id").closest("li")).toHaveTextContent("Working tokens: None, 2 ended")
    expect(itemButton("vera-id").closest("li")).toHaveTextContent(/Working tokens: None(?!,)/)
    const own = (await openPerson("omar")).getByRole("region", { name: "Working tokens made with this account" })
    expect(own).toHaveTextContent("None2 made with it are revoked or expired. A search for omar finds them.")
    expect((await openPerson("vera")).queryByRole("region", { name: "Working tokens made with this account" })).not.toBeInTheDocument()
  })

  it("shows the first 25 people, and more on request with the focus on the first new one", async () => {
    people = [...people, ...Array.from({ length: 60 }, (_, index) => person(`viewer-${String(index).padStart(2, "0")}`, "viewer"))]
    await renderAccess()
    const list = within(screen.getByRole("list", { name: "People" }))
    expect(list.getAllByRole("listitem")).toHaveLength(25)
    expect(screen.getByText("The first 25 of 64 people.")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Show more people" }))
    expect(list.getAllByRole("listitem")).toHaveLength(64)
    await waitFor(() => expect(itemButton("viewer-21-id")).toHaveFocus())
  })

  it("opens the person that the address names", async () => {
    await renderAccess("/admin?tab=users&id=omar-id")
    expect(details().getByRole("heading", { name: "omar" })).toBeInTheDocument()
  })

  it.each(["/v1/operators", "/v1/tokens", "/v1/sso-accounts"])("does not say that an account is gone when %s could not be read", async (path) => {
    controller.route("GET", path, () => failure(503))
    renderApp(<AdminPage />, { url: "/admin?tab=users&id=nobody-id" })
    expect(await screen.findByText("This account could not be loaded")).toBeInTheDocument()
    await settle()
    expect(screen.queryByText(/It can have been deleted/)).not.toBeInTheDocument()
  })

  it("says that there is no such account once every list is read", async () => {
    await renderAccess("/admin?tab=users&id=nobody-id")
    expect(details().getByText("There is no account with this ID.")).toBeInTheDocument()
  })

  it("finds the accounts that somebody added", async () => {
    people = [...people, person("helper", "viewer", { created_by: "omar" })]
    await renderAccess("/admin?tab=users&q=omar")
    await waitFor(() => expect(itemIds().slice(0, 2)).toEqual(["omar-id", "helper-id"]))
  })
})

describe("taking the access away", () => {
  it("names the tokens that still work after the person is gone", async () => {
    controller.route("DELETE", "/v1/operators/omar-id", () => {
      people = people.filter(({ username }) => username !== "omar")

      return new Response(null, { status: 204 })
    })
    await renderAccess()
    const panel = await openPerson("omar")
    const own = within(panel.getByRole("region", { name: "Working tokens made with this account" }))
    expect(own.getAllByRole("button").map((button) => button.textContent)).toEqual(["scripts", "terraform"])
    expect(own.getByText(/^1 more made with it is revoked or expired/)).toBeInTheDocument()

    await deletePerson("omar")
    const said = await screen.findByText("omar is deleted and signed out everywhere.")
    const notice = said.closest<HTMLElement>("[role=status]")!
    expect(notice).toHaveTextContent("2 tokens that omar made still work: scripts, terraform")
    expect(itemIds()).not.toContain("omar-id")
    await waitFor(() => expect(notice).toHaveFocus())
    fireEvent.click(within(notice).getByRole("button", { name: "terraform" }))
    expect(details().getByText(/who has no account now/)).toBeInTheDocument()
    expect(details().getByRole("button", { name: "Revoke terraform" })).toBeInTheDocument()
  })

  it("does not call a lost answer a failure", async () => {
    controller.route("DELETE", "/v1/operators/omar-id", () => failure(504))
    await renderAccess()
    await deletePerson("omar")
    expect(await details().findByRole("alert")).toHaveTextContent("Whether omar was deleted is not known.")
    expect(screen.queryByText(/is deleted and signed out/)).not.toBeInTheDocument()
  })

  describe("a directory account", () => {
    const dora = (deleted_at: string | null): SsoAccount => ({ account_id: "dir", actor: "oidc:dir", issuer: "https://sso.example.org", subject: "sub", display_name: "dora", first_login_at: ago(9), last_login_at: ago(1), deleted_at })

    async function deleteDora(answer: () => Response) {
      accounts = [dora(null)]
      controller.route("DELETE", "/v1/sso-accounts/dir", answer)
      await renderAccess("/admin?tab=users&id=dir")
      fireEvent.click(await details().findByRole("button", { name: "Delete directory account oidc:dir" }))
      fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }))
      await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    }

    it("is deleted when the list says so, also after a lost answer", async () => {
      await deleteDora(() => {
        accounts = [dora(ago(0))]

        return failure(504)
      })
      expect(await details().findByText(/^Deleted/)).toBeInTheDocument()
      expect(details().queryByRole("alert")).not.toBeInTheDocument()
    })

    it.each([
      [504, "Whether the account was deleted is not known"],
      [500, "The account could not be deleted."],
    ])("that is still there after a %i: %s", async (status, words) => {
      await deleteDora(() => failure(status))
      expect(await details().findByRole("alert")).toHaveTextContent(words)
    })

    it("warns that people may choose the name", async () => {
      accounts = [dora(null)]
      await renderAccess("/admin?tab=users&id=dir")
      expect(await details().findByText(/it comes from the identity provider, and people may be able to choose it/)).toBeInTheDocument()
    })
  })

  it("does not say that a creator has no account while the accounts are not read", async () => {
    tokens = [token("fnm", { created_by: "left" })]
    controller.route("GET", "/v1/sso-accounts", () => failure(503))
    await renderAccess()
    fireEvent.click(itemButton("fnm-token"))
    expect(details().getByText("left")).toBeInTheDocument()
    expect(details().queryByText(/who has no account now/)).not.toBeInTheDocument()
  })

  it("asks for the current password only for the own account", async () => {
    controller.route("PUT", "/v1/operators/omar-id/password", () => new Response(null, { status: 204 }))
    await renderAccess()
    fireEvent.click((await openPerson("omar")).getByRole("button", { name: "Change password for omar" }))
    let dialog = within(await screen.findByRole("dialog", { name: "Change password" }))
    expect(dialog.queryByLabelText("Current password")).not.toBeInTheDocument()
    fireEvent.change(dialog.getByLabelText("New password"), { target: { value: "short" } })
    expect(dialog.getByRole("button", { name: "Change password" })).toBeDisabled()
    fireEvent.change(dialog.getByLabelText("New password"), { target: { value: "long-enough" } })
    fireEvent.click(dialog.getByRole("button", { name: "Change password" }))
    expect(await screen.findByText(/every session of the account has ended/)).toBeInTheDocument()
    expect(JSON.parse(controller.calls("PUT", "/v1/operators/omar-id/password")[0].body ?? "")).toEqual({ new_password: "long-enough" })
    expect(document.body.textContent).not.toContain("long-enough")

    expect((await openPerson("alice")).queryByRole("button", { name: "Delete alice" })).not.toBeInTheDocument()
    fireEvent.click(details().getByRole("button", { name: "Change password for alice" }))
    dialog = within(await screen.findByRole("dialog", { name: "Change password" }))
    expect(dialog.getByLabelText("Current password")).toBeInTheDocument()
  })
})

describe("adding a person", () => {
  async function fill() {
    fireEvent.click(screen.getByRole("button", { name: "Add person" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Add a person" }))
    fireEvent.change(dialog.getByLabelText("Username"), { target: { value: " nora " } })
    fireEvent.change(dialog.getByLabelText("Password"), { target: { value: "long-enough" } })
    fireEvent.click(dialog.getByRole("radio", { name: "Viewer" }))

    return dialog
  }

  it("sends the name, the password and the role, and says that the person can sign in", async () => {
    controller.route("POST", "/v1/operators", () => {
      people = [...people, person("nora", "viewer", { last_login_at: null })]

      return json(people.at(-1), 201)
    })
    await renderAccess()
    const dialog = await fill()
    await act(async () => { fireEvent.click(dialog.getByRole("button", { name: "Add" })) })
    expect(await screen.findByText("can sign in now.", { exact: false })).toHaveTextContent("nora can sign in now.")
    expect(JSON.parse(controller.calls("POST", "/v1/operators")[0].body ?? "")).toEqual({ username: "nora", password: "long-enough", role: "viewer" })
    await waitFor(() => expect(itemIds()).toContain("nora-id"))
  })

  it("keeps what was typed when the controller refuses the name", async () => {
    controller.route("POST", "/v1/operators", () => json({ code: "conflict_resource_exists", error: "username already exists" }, 409))
    await renderAccess()
    const dialog = await fill()
    fireEvent.click(dialog.getByRole("button", { name: "Add" }))
    await waitFor(() => expect(dialog.getByLabelText("Username")).toHaveAccessibleDescription(/already exists/))
    expect(dialog.getByLabelText("Username")).toHaveValue(" nora ")
    expect(screen.queryByText(/can sign in now/)).not.toBeInTheDocument()
  })
})

it.each([
  ["Add person", "POST", "/v1/operators", "Add", "the account may be there already"],
  ["Change password for omar", "PUT", "/v1/operators/omar-id/password", "Change password", "it may have worked already"],
] as const)("%s: does not call a lost answer a refusal", async (opener, method, path, action, words) => {
  controller.route(method, path, () => failure(504))
  await renderAccess("/admin?tab=users&id=omar-id")
  fireEvent.click(screen.getByRole("button", { name: opener }))
  const dialog = within(await screen.findByRole("dialog"))

  if (method === "POST") fireEvent.change(dialog.getByLabelText("Username"), { target: { value: "nora" } })
  fireEvent.change(dialog.getByLabelText(method === "POST" ? "Password" : "New password"), { target: { value: "long-enough" } })
  fireEvent.click(dialog.getByRole("button", { name: action }))
  expect(await dialog.findByRole("alert")).toHaveTextContent(words)
})

it("reads the people again when the answer to a new one got lost", async () => {
  controller.route("POST", "/v1/operators", () => {
    people = [...people, person("nora", "operator", { last_login_at: null })]

    return failure(504)
  })
  await renderAccess()
  fireEvent.click(screen.getByRole("button", { name: "Add person" }))
  const dialog = within(await screen.findByRole("dialog"))
  fireEvent.change(dialog.getByLabelText("Username"), { target: { value: "nora" } })
  fireEvent.change(dialog.getByLabelText("Password"), { target: { value: "long-enough" } })
  fireEvent.click(dialog.getByRole("button", { name: "Add" }))
  expect(await dialog.findByRole("alert")).toHaveTextContent("the account may be there already")
  await waitFor(() => expect(itemIds()).toContain("nora-id"))
})

describe("without an admin session", () => {
  it.each(["viewer", "operator"] as const)("asks for nothing as %s, and says who can see it", async (role) => {
    signIn(controller, "credentials", operatorResponse(role))
    renderApp(<AdminPage />, { url: "/admin?tab=users" })
    expect(await screen.findByText("Only an admin can see who has access")).toBeInTheDocument()

    for (const path of ["/v1/operators", "/v1/tokens", "/v1/sso-accounts"]) expect(controller.calls("GET", path)).toHaveLength(0)
  })

  it("says that certificates give the access in mtls mode", async () => {
    signIn(controller, "mtls", null)
    renderApp(<AdminPage />, { url: "/admin?tab=tokens" })
    expect(await screen.findByText("Client certificates give the access")).toBeInTheDocument()
    expect(controller.calls("GET", "/v1/operators")).toHaveLength(0)
  })
})

it("finds a person and the tokens of that person with one search", async () => {
  await renderAccess()
  typeAndEnter("Search people and tokens", "omar")
  await waitFor(() => expect(itemIds()).toEqual(["omar-id", "scripts-token", "terraform-token", "gone-token"]))
})
