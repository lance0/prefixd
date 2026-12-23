import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import AdminPage from "@/app/(dashboard)/admin/page"
import { getSafelist } from "@/lib/api"
import { failure, json, operatorResponse, settle, signIn, useFakeController } from "./support/fake-controller"
import { entry, renderLive, rule, serveInventory } from "./support/inventory"
import { typeAndEnter } from "./support/list-page"

const controller = useFakeController()
const safelist = [entry("10.0.0.0/8", { added_by: "config", reason: "from prefixd.yaml" }), entry("10.1.0.0/16"), entry("192.0.2.1/32", { reason: "Clinic router" })]
const rules = [rule("r-1", "203.0.113.20"), rule("r-2", "203.0.113.21", { action_type: "blackhole" }), rule("r-3", "203.0.113.22", { action_type: "blackhole", pop: "fra1" })]

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  serveInventory(controller, { safelist, rules })
})

async function open(query = "") {
  const app = renderLive(<AdminPage />, `/admin?tab=safelist${query}`)
  await screen.findByRole("heading", { level: 1, name: "Protected addresses" })
  await settle()
  await settle()

  return app
}

const answer = () => screen.getAllByRole("status").find((element) => element.className.includes("empty:hidden"))!
const lines = () => within(screen.getByRole("list", { name: "Protected addresses" })).getAllByRole("listitem")

async function startAdding(prefix: string) {
  fireEvent.click(screen.getByRole("button", { name: "Protect an address" }))
  const dialog = await screen.findByRole("dialog", { name: "Protect an address" })
  fireEvent.change(within(dialog).getByLabelText("Address or prefix"), { target: { value: prefix } })

  return dialog
}

describe("the protected addresses", () => {
  it("shows one line for each, with the reason, who and when", async () => {
    await open()
    expect(lines()).toHaveLength(3)
    expect(lines()[2]).toHaveTextContent(/192\.0\.2\.1\/32Clinic router(9|10)m ago by alice/)
  })

  it("answers whether an address is protected, and by what", async () => {
    await open("&q=10.1.2.3")
    expect(answer()).toHaveTextContent("10.1.2.3 is a protected address")
    expect(answer()).toHaveTextContent("By 10.0.0.0/8, from prefixd.yaml, and 1 more.")
    expect(lines()).toHaveLength(2)
  })

  it("does not call a network protected when only a part of it is", async () => {
    await open("&q=192.0.2.0/24")
    expect(answer()).toHaveTextContent("Only a part of 192.0.2.0/24 is protected")
  })

  it("offers to protect an address that is not, with the address filled in", async () => {
    await open("&q=203.0.113.20")
    expect(answer()).toHaveTextContent("203.0.113.20 is not a protected address")
    expect(screen.queryByRole("list", { name: "Protected addresses" })).not.toBeInTheDocument()
    fireEvent.click(within(answer()).getByRole("button", { name: "Protect it" }))
    expect(within(await screen.findByRole("dialog")).getByLabelText("Address or prefix")).toHaveValue("203.0.113.20")
  })

  it("shows a viewer no way to change them", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    await open()
    expect(lines()).toHaveLength(3)
    expect(screen.queryByRole("button", { name: /Protect|Remove/ })).not.toBeInTheDocument()
    typeAndEnter("Search protected addresses", "203.0.113.20")
    expect(answer()).toHaveTextContent("203.0.113.20 is not a protected address")
    expect(screen.queryByRole("button", { name: /Protect|Remove/ })).not.toBeInTheDocument()
  })

  it("does not answer from a list that it does not have", async () => {
    controller.route("GET", "/v1/safelist", () => failure(503))
    await open("&q=203.0.113.20")
    expect(await screen.findByText("The protected addresses could not be loaded")).toBeVisible()
    expect(screen.queryByText(/is not a protected address/)).not.toBeInTheDocument()
  })
})

describe("a list that could not be read again", () => {
  it("answers only for the past, and removes nothing from it", async () => {
    const app = await open("&q=203.0.113.20")
    expect(answer()).not.toHaveTextContent("This is from an earlier read")
    controller.route("GET", "/v1/safelist", () => failure(503))
    await act(async () => { await app.mutate()(() => true).catch(() => {}) })
    await waitFor(() => expect(answer()).toHaveTextContent("This is from an earlier read, so it can have changed."))
    typeAndEnter("Search protected addresses", "")
    expect(lines()).toHaveLength(3)
    expect(screen.queryByRole("button", { name: /^Remove/ })).not.toBeInTheDocument()
  })
})

describe("protecting an address", () => {
  it("says first which live rules end and which stay", async () => {
    await open()
    const dialog = await startAdding("203.0.113.0/24")
    await waitFor(() => expect(dialog).toHaveTextContent("1 live rule here is withdrawn:203.0.113.21"))
    expect(dialog).toHaveTextContent(/1 live rule stays until it ends.*203\.0\.113\.20/)
    expect(dialog).toHaveTextContent("1 live rule for it is at other locations.")
    expect(dialog).toHaveTextContent("This also ends the open attacks on it at every location, which Reports lists. Their traffic can go on. Removing the entry later does not open them again.")
    expect(controller.calls("POST", "/v1/safelist")).toHaveLength(0)
    fireEvent.change(within(dialog).getByLabelText("Address or prefix"), { target: { value: "198.51.100.1" } })
    expect(dialog).toHaveTextContent("No live rule here is withdrawn.")
    fireEvent.change(within(dialog).getByLabelText("Address or prefix"), { target: { value: "192.0.2.1/32" } })
    expect(dialog).toHaveTextContent("It is protected already. Who, when and the reason are replaced.")
  })

  it("does not guess when the rules could not be read", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(503))
    await open()
    const dialog = await startAdding("203.0.113.0/24")
    await waitFor(() => expect(dialog).toHaveTextContent("How many live rules are withdrawn is not known"))
    expect(dialog).not.toHaveTextContent("No live rule here is withdrawn.")
  })

  it("takes no text that is not an address", async () => {
    await open()
    const dialog = await startAdding("router-1")
    expect(within(dialog).getByRole("button", { name: "Protect it" })).toBeDisabled()
    expect(within(dialog).getByLabelText("Address or prefix")).toHaveAccessibleDescription(/Enter an address or a prefix/)
  })

  it("keeps the form and says why when the controller refuses", async () => {
    controller.route("POST", "/v1/safelist", () => json({ code: "standby", error: "controller is in standby" }, 503))
    await open()
    const dialog = await startAdding("203.0.113.0/24")
    fireEvent.click(within(dialog).getByRole("button", { name: "Protect it" }))
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(/standby/i)
    expect(within(dialog).getByLabelText("Address or prefix")).toHaveValue("203.0.113.0/24")
    fireEvent.change(within(dialog).getByLabelText("Reason (optional)"), { target: { value: "x" } })
    await waitFor(() => expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument())
  })
})

describe("removing an entry", () => {
  const removal = async (prefix: string) => {
    fireEvent.click(screen.getByRole("button", { name: `Remove ${prefix}` }))

    return screen.findByRole("alertdialog", { name: `Stop protecting ${prefix}?` })
  }

  it("says what is possible after it, and asks first", async () => {
    await open()
    controller.route("DELETE", "/v1/safelist/192.0.2.1%2F32", () => new Response(null, { status: 204 }))
    const dialog = await removal("192.0.2.1/32")
    expect(dialog).toHaveTextContent("The next report about it can make a rule again, and people can add one. Nothing else changes now.")
    expect(controller.requests.every(({ method }) => method === "GET")).toBe(true)
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Stop protecting" })) })
    expect(await screen.findByText(/is no longer an entry/)).toHaveTextContent("192.0.2.1/32 is no longer an entry.")
  })

  it("says that another entry still protects it", async () => {
    await open()
    expect(await removal("10.1.0.0/16")).toHaveTextContent("It stays protected, because 10.0.0.0/8 has it too.")
  })

  it("says that several others together still protect it", async () => {
    serveInventory(controller, { safelist: [entry("192.0.2.0/24"), entry("192.0.2.0/25"), entry("192.0.2.128/25")] })
    await open("&q=192.0.2.0/24")
    expect(answer()).toHaveTextContent("By 192.0.2.0/24, Router. It gets no new rule.")
    expect(await removal("192.0.2.0/24")).toHaveTextContent("It stays protected, because 192.0.2.0/25 and 1 more together have it too.")
  })

  it("says what stays protected in it, and that the file brings it back", async () => {
    await open()
    const dialog = await removal("10.0.0.0/8")
    expect(dialog).toHaveTextContent("Only 10.1.0.0/16 in it stays protected.")
    expect(dialog).toHaveTextContent("Remove it there too, or the next start of the controller can add it again.")
  })

  it("says that it is still there when the controller refuses", async () => {
    await open()
    controller.route("DELETE", "/v1/safelist/192.0.2.1%2F32", () => failure(500))
    const dialog = await removal("192.0.2.1/32")
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Stop protecting" })) })
    expect(await screen.findByRole("alert")).toHaveTextContent("192.0.2.1/32 could not be removed.")
    expect(screen.queryByText(/is no longer an entry/)).not.toBeInTheDocument()
  })

  it("treats a gateway timeout as a lost answer and reports the refreshed list", async () => {
    await open()
    controller.route("DELETE", "/v1/safelist/192.0.2.1%2F32", () => new Response("gateway timeout", { status: 504 }))
    const dialog = await removal("192.0.2.1/32")
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Stop protecting" })) })
    const alert = await screen.findByRole("alert")
    await waitFor(() => expect(alert).toHaveTextContent("192.0.2.1/32 is in the list. The controller's answer to the change got lost."))
    expect(alert).not.toHaveTextContent("could not be removed")
  })

  it("reads the list again and starts with the entry is gone", async () => {
    await open()
    controller.route("GET", "/v1/safelist", () => json(safelist.filter((item) => item.prefix !== "192.0.2.1/32")))
    controller.route("DELETE", "/v1/safelist/192.0.2.1%2F32", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    const dialog = await removal("192.0.2.1/32")
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Stop protecting" })) })
    const alert = await screen.findByRole("alert")
    await waitFor(() => {
      expect(alert).toHaveTextContent("192.0.2.1/32 is not in the list. The controller's answer to the change got lost.")
      expect(screen.queryByRole("button", { name: "Remove 192.0.2.1/32" })).not.toBeInTheDocument()
    })
    expect(controller.calls("GET", "/v1/safelist").length).toBeGreaterThanOrEqual(2)
  })

  it("does not reuse a list request that started before the change", async () => {
    await open()
    let answer = (_: Response) => {}
    controller.route("GET", "/v1/safelist", () => new Promise<Response>((resolve) => { answer = resolve }))
    const before = getSafelist()
    controller.route("GET", "/v1/safelist", () => json(safelist.filter((item) => item.prefix !== "192.0.2.1/32")))
    controller.route("DELETE", "/v1/safelist/192.0.2.1%2F32", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    const dialog = await removal("192.0.2.1/32")
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Stop protecting" })) })
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("192.0.2.1/32 is not in the list."))
    answer(json(safelist))
    await before
  })

  it("does not claim the entry is gone when the list cannot be read again", async () => {
    await open()
    controller.route("GET", "/v1/safelist", () => failure(503))
    controller.route("DELETE", "/v1/safelist/192.0.2.1%2F32", () => json({ code: "mutation_outcome_unknown", error: "lost" }, 500))
    const dialog = await removal("192.0.2.1/32")
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Stop protecting" })) })
    const alert = await screen.findByRole("alert")
    await waitFor(() => expect(alert).toHaveTextContent("The controller's answer to the change got lost. The list could not be read again, so whether 192.0.2.1/32 is there is not known."))
    expect(alert).not.toHaveTextContent("is not in the list")
  })
})
