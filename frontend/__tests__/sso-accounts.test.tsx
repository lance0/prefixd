import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { ActorBadge } from "@/components/dashboard/actor-badge"
import { TimeZoneProvider } from "@/components/time-zone-provider"
import { UserMenu } from "@/components/user-menu"
import type { SsoAccount } from "@/lib/api"
import type { OperatorRole } from "@/lib/auth"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const ACCOUNTS = "/v1/sso-accounts"
const ANN = "11111111-1111-4111-8111-111111111111"
const BOB = "22222222-2222-4222-8222-222222222222"
const time = "2026-11-30T08:00:00Z"

function account(id: string, overrides: Partial<SsoAccount> = {}): SsoAccount {
  return {
    account_id: id, actor: `oidc:${id}`, issuer: "https://sso.example.org/realms/network", subject: `subject-${id[0]}`,
    display_name: "ann", first_login_at: time, last_login_at: time, deleted_at: null, ...overrides,
  }
}

let accounts: SsoAccount[]

beforeEach(() => {
  accounts = [account(ANN), account(BOB, { display_name: null, deleted_at: time })]
  controller.route("GET", ACCOUNTS, () => json({ accounts, count: accounts.length }))
  controller.route("GET", "/v1/operators", () => json({
    operators: [{ ...operatorResponse("admin", "root"), created_at: time, created_by: null, last_login_at: null }], count: 1,
  }))
})

/** `sso` adds `oidc_enabled` to /v1/health, as a controller with an `oidc` block reports. */
async function renderUsers(mode = "credentials", role: OperatorRole | null = "admin", id = "alice-id", sso = true) {
  signIn(controller, mode, role ? { ...operatorResponse(role), operator_id: id } : null)

  if (sso) controller.route("GET", "/v1/health", () => json({ status: "ok", version: "test", auth_mode: mode, oidc_enabled: true }))

  await act(async () => { renderApp(<AdminPage />, { url: "/admin?tab=users" }) })
  await waitFor(() => expect(controller.calls("GET", "/v1/auth/me").length).toBeGreaterThan(0))
  await settle()
  await settle()
}

async function row(actor: string) {
  const table = await screen.findByRole("table", { name: "Directory accounts" })
  const cell = await within(table).findByText(actor)

  return within(cell.closest("tr")!)
}

describe("local operator creators", () => {
  it("keeps the recorded directory ID even when the directory supplies a name", async () => {
    controller.route("GET", "/v1/operators", () => json({
      operators: [{ ...operatorResponse("viewer", "ops"), created_at: time, created_by: `oidc:${ANN}`, last_login_at: null }], count: 1,
    }))
    await renderUsers()
    const table = within(await screen.findByRole("table", { name: "Operator accounts" }))
    expect(table.getByRole("columnheader", { name: "Created by" })).toHaveAttribute("scope", "col")
    const row = table.getByRole("rowheader", { name: "ops" }).closest("tr")!
    expect(within(row).getByRole("cell", { name: `oidc:${ANN}` })).toBeInTheDocument()
    expect(within(row).queryByText("ann")).not.toBeInTheDocument()
  })

  it("distinguishes missing and local creators without SSO and keeps row actions accessible", async () => {
    accounts = []

    const operators = [
      { ...operatorResponse("admin"), created_at: time, created_by: null, last_login_at: null },
      { ...operatorResponse("operator", "ops"), created_at: time, created_by: "alice", last_login_at: null },
    ]

    controller.route("GET", "/v1/operators", () => json({ operators, count: operators.length }))
    await renderUsers("credentials", "admin", "alice-id", false)
    const table = within(await screen.findByRole("table", { name: "Operator accounts" }))
    const own = within(table.getByRole("rowheader", { name: /alice/ }).closest("tr")!)
    expect(own.getByRole("cell", { name: "Not recorded" })).toBeInTheDocument()
    expect(own.queryByRole("button", { name: "Delete alice" })).not.toBeInTheDocument()
    const ops = within(table.getByRole("rowheader", { name: "ops" }).closest("tr")!)
    expect(ops.getByRole("cell", { name: "alice" })).toBeInTheDocument()
    const button = ops.getByRole("button", { name: "Delete ops" })
    button.focus()
    expect(button).toHaveFocus()
    fireEvent.click(button)
    const dialog = await screen.findByRole("alertdialog", { name: "Delete operator?" })
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus())
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(button).toHaveFocus())
    expect(controller.calls("DELETE", "/v1/operators/ops-id")).toHaveLength(0)
  })
})

describe("directory accounts", () => {
  it("lists every audit ID with its issuer, subject, name and state, deleted accounts included", async () => {
    await renderUsers()
    const ann = await row(`oidc:${ANN}`)
    expect(ann.getByText("ann")).toBeInTheDocument()
    expect(ann.getByText("https://sso.example.org/realms/network")).toBeInTheDocument()
    expect(ann.getByText("subject-1")).toBeInTheDocument()
    expect(ann.getByText("Active")).toBeInTheDocument()

    const bob = await row(`oidc:${BOB}`)
    expect(bob.getByText("subject-2")).toBeInTheDocument()
    expect(bob.getByText("Deleted")).toBeInTheDocument()
    expect(bob.queryByRole("button")).not.toBeInTheDocument()
  })

  it.each([
    ["credentials", "viewer"],
    ["credentials", "operator"],
    ["mtls", null],
    ["none", null],
  ] as const)("is neither requested nor shown in %s mode as %s", async (mode, role) => {
    await renderUsers(mode, role)
    expect(controller.calls("GET", ACCOUNTS)).toHaveLength(0)
    expect(screen.queryByText("Directory accounts")).not.toBeInTheDocument()
  })

  it("deletes only after a confirmation that explains what it does, by keyboard", async () => {
    controller.route("DELETE", `${ACCOUNTS}/${ANN}`, () => {
      accounts = [account(ANN, { deleted_at: time }), accounts[1]]

      return new Response(null, { status: 204 })
    })
    await renderUsers()
    const button = (await row(`oidc:${ANN}`)).getByRole("button", { name: `Delete directory account oidc:${ANN}` })
    button.focus()
    expect(button).toHaveFocus()
    fireEvent.click(button)
    let dialog = await screen.findByRole("alertdialog")
    expect(dialog).toHaveTextContent("ann")
    expect(dialog).toHaveTextContent(`oidc:${ANN}`)
    expect(dialog).toHaveTextContent(/not a ban/)
    expect(dialog).toHaveTextContent(/Remove their access at the identity provider first/)
    expect(dialog).toHaveTextContent(/event feed that is already open stays open/)
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus())
    fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    expect(controller.calls("DELETE", `${ACCOUNTS}/${ANN}`)).toHaveLength(0)

    fireEvent.click(button)
    dialog = await screen.findByRole("alertdialog")
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }))
    await waitFor(() => expect(controller.calls("DELETE", `${ACCOUNTS}/${ANN}`)).toHaveLength(1))
    expect(await (await row(`oidc:${ANN}`)).findByText("Deleted")).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole("heading", { name: "Administration" })).toHaveFocus())
  })

  it("reports a failed delete and never offers to delete your own account", async () => {
    accounts = [account(ANN), account(BOB)]
    controller.route("DELETE", `${ACCOUNTS}/${BOB}`, () => failure(503, "seed-server-text"))
    await renderUsers("credentials", "admin", ANN)
    const ann = await row(`oidc:${ANN}`)
    expect(ann.getByText("(you)")).toBeInTheDocument()
    expect(ann.queryByRole("button")).not.toBeInTheDocument()

    fireEvent.click((await row(`oidc:${BOB}`)).getByRole("button"))
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("The account could not be deleted")
    expect(document.body.textContent).not.toContain("seed-server-text")
  })

  it("separates an empty list from a failed one", async () => {
    accounts = []
    await renderUsers()
    expect(await screen.findByText("No directory accounts")).toBeInTheDocument()
  })

  it("shows a failed list as a failure", async () => {
    controller.route("GET", ACCOUNTS, () => failure(500))
    await renderUsers()
    expect(await screen.findByText("Unable to load directory accounts")).toBeInTheDocument()
    expect(screen.queryByText("No directory accounts")).not.toBeInTheDocument()
  })
})

describe("directory accounts without SSO", () => {
  async function renderLocalAdmin() {
    await renderUsers("credentials", "admin", "alice-id", false)
    await screen.findByRole("button", { name: "Delete root" })
    await waitFor(() => expect(controller.calls("GET", ACCOUNTS)).toHaveLength(1))
    await settle()
  }

  it("shows no card, empty state or error for an empty list", async () => {
    accounts = []
    await renderLocalAdmin()
    expect(screen.queryByText("Directory accounts")).not.toBeInTheDocument()
    expect(screen.queryByText("No directory accounts")).not.toBeInTheDocument()
  })

  it("shows no failure when the list cannot be loaded", async () => {
    controller.route("GET", ACCOUNTS, () => failure(500))
    await renderLocalAdmin()
    expect(screen.queryByText("Directory accounts")).not.toBeInTheDocument()
    expect(screen.queryByText("Unable to load directory accounts")).not.toBeInTheDocument()
  })

  it.each([
    [true, 1],
    [false, 0],
  ])("shows a loading state only with SSO on (SSO %s)", async (sso, count) => {
    const pending = deferred<Response>()
    controller.route("GET", ACCOUNTS, () => pending.promise)
    await renderUsers("credentials", "admin", "alice-id", sso)
    await screen.findByRole("button", { name: "Delete root" })
    await waitFor(() => expect(controller.calls("GET", ACCOUNTS)).toHaveLength(1))
    expect(screen.queryAllByRole("status", { name: "Loading directory accounts" })).toHaveLength(count)
  })

  // Identity management waits for the auth mode, so leftover accounts are
  // reachable once health answers, and never before.
  it.each(["fails", "is pending"])("requests and shows nothing while health %s", async (health) => {
    const pending = deferred<Response>()
    signIn(controller, "credentials", { ...operatorResponse("admin"), operator_id: "alice-id" })
    controller.route("GET", "/v1/health", () => health === "fails" ? failure(500) : pending.promise)
    await act(async () => { renderApp(<AdminPage />, { url: "/admin?tab=users" }) })
    await waitFor(() => expect(controller.calls("GET", "/v1/health").length).toBeGreaterThan(0))
    await settle()
    await settle()
    expect(controller.calls("GET", ACCOUNTS)).toHaveLength(0)
    expect(screen.queryByText("Directory accounts")).not.toBeInTheDocument()
  })

  it("keeps accounts left from an earlier SSO setup reachable", async () => {
    await renderLocalAdmin()
    expect((await row(`oidc:${ANN}`)).getByRole("button", { name: `Delete directory account oidc:${ANN}` })).toBeInTheDocument()
    expect((await row(`oidc:${BOB}`)).getByText("Deleted")).toBeInTheDocument()
  })
})

describe("the last local Admin", () => {
  it.each([
    [409, "conflict_last_admin", "root is the last local Admin and cannot be deleted. SSO accounts do not count."],
    [409, undefined, "root could not be deleted. Try again."],
    [409, "conflict_resource_exists", "root could not be deleted. Try again."],
    [500, "internal_error", "root could not be deleted. Try again."],
  ] as const)("explains a %i %s refusal in the Users tab", async (status, code, text) => {
    controller.route("DELETE", "/v1/operators/root-id", () => json(code ? { code, error: "delete refused" } : { error: "delete refused" }, status))
    await renderUsers()
    fireEvent.click(await screen.findByRole("button", { name: "Delete root" }))
    fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete" }))
    expect((await screen.findByRole("alert")).textContent).toBe(text)
  })
})

describe("directory actors", () => {
  async function renderActor(mode: string, role: OperatorRole | null, name = `oidc:${ANN}`) {
    signIn(controller, mode, role ? operatorResponse(role) : null)
    renderApp(<ActorBadge type="operator" name={name} />)
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me").length).toBeGreaterThan(0))
    await settle()
    await settle()
  }

  it("shows an Admin the name beside the audit ID, isolated from the surrounding text", async () => {
    await renderActor("credentials", "admin")
    expect((await screen.findByText("(ann)")).tagName).toBe("BDI")
    expect(screen.getByText(`oidc:${ANN}`)).toBeInTheDocument()
  })

  it.each([
    ["credentials", "viewer"],
    ["credentials", "operator"],
    ["mtls", null],
    ["none", null],
  ] as const)("shows only the audit ID in %s mode as %s", async (mode, role) => {
    await renderActor(mode, role)
    expect(screen.getByText(`oidc:${ANN}`)).toBeInTheDocument()
    expect(controller.calls("GET", ACCOUNTS)).toHaveLength(0)
    expect(screen.queryByText("(ann)")).not.toBeInTheDocument()
  })

  it("requests nothing for other actors or without a session", () => {
    renderApp(<ActorBadge type="operator" name="alice" />, { withoutAuth: true })
    expect(screen.getByText("alice")).toBeInTheDocument()
    expect(controller.requests).toHaveLength(0)
  })
})

it("shows users their own name with the audit ID in the account menu", async () => {
  const me = { operator_id: ANN, username: `oidc:${ANN}`, role: "viewer" as const, display_name: "ann" }
  signIn(controller, "credentials", me)
  controller.route("GET", "/v1/preferences", () => json({ muted_events: [], quiet_hours_start: null, quiet_hours_end: null }))
  renderApp(<TimeZoneProvider><UserMenu onShortcuts={() => {}} /></TimeZoneProvider>)
  const trigger = await screen.findByRole("button", { name: "Operator menu for ann" })

  // jsdom does not synthesize a native button click from Enter.
  if (fireEvent.keyDown(trigger, { key: "Enter" })) fireEvent.click(trigger)
  const menu = await screen.findByRole("menu")
  expect(within(menu).getByText("ann")).toBeInTheDocument()
  expect(within(menu).getByText(`oidc:${ANN}`)).toBeInTheDocument()
  expect(controller.calls("GET", ACCOUNTS)).toHaveLength(0)
})
