import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it } from "vitest"
import InventoryPage from "@/app/(dashboard)/inventory/page"
import { failure, json, operatorResponse, settle, signIn, useFakeController } from "./support/fake-controller"
import { at, customer, entry, renderLive, report, rule, serveInventory, service } from "./support/inventory"
import { itemButton, itemIds, typeAndEnter } from "./support/list-page"
import { choose } from "./support/native-select"

const controller = useFakeController()

const customers = [
  customer("borealis", ["198.51.100.0/24"]),
  customer("acme", ["203.0.113.0/24", "2001:db8:10::/48"], [service("web", ["203.0.113.20"], { tcp: [443] }), service("open", [])]),
  customer("empty", []),
]

const rules = [rule("r-1", "203.0.113.20"), rule("r-2", "198.51.100.40", { customer_id: null })]
const reports = [report("e-3", "192.0.2.77", { outcome: "not_owned" }), report("e-2", "203.0.113.20"), report("e-1", "203.0.113.20", { ingested_at: at(-7200) })]

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("viewer"))
  serveInventory(controller, { customers, rules, reports, safelist: [entry("203.0.113.1/32")] })
})

async function open(url = "/inventory") {
  const app = renderLive(<InventoryPage />, url)
  await screen.findByRole("heading", { level: 1, name: "Customers" })
  await settle()
  await settle()

  return app
}

const row = (id: string) => itemButton(id).closest("li")!
const answer = () => screen.getAllByRole("status").find((element) => element.className.includes("empty:hidden"))!
const details = () => screen.getByRole("complementary", { name: "Details" })
const ask = async (text: string) => { typeAndEnter("Search customers", text); await settle() }

describe("the list of the customers", () => {
  it("says for each one its prefixes, its live rules and its last report", async () => {
    await open()
    expect(itemIds()).toEqual(["acme", "borealis", "empty"])
    await waitFor(() => expect(row("acme")).toHaveTextContent("Active rules: 1 rule"))
    expect(row("acme")).toHaveTextContent("Prefixes: 203.0.113.0/24 and 1 more")
    expect(row("acme")).toHaveTextContent(/Last report: (59s|1m) ago/)
    // The rule has no customer of its own, but the address has.
    expect(row("borealis")).toHaveTextContent("Active rules: 1 rule")
    expect(row("borealis")).toHaveTextContent("Last report: None in 24 hours")
    expect(row("empty")).toHaveTextContent("Prefixes: No prefix")
    expect(screen.getByText(/^3 customers/)).toHaveTextContent("3 customers, 2 with active rules, 1 without prefixes")
    expect(screen.getByText(/about addresses that no customer has/)).toHaveTextContent("1 report in the last 24 hours was about")
    expect(screen.getByRole("link", { name: "See it" })).toHaveAttribute("href", "/events?outcome=not_owned&since=24h")
  })

  it("does not take what could not be read for nothing", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(503))
    controller.route("GET", "/v1/events", () => failure(503))
    await open()
    await waitFor(() => expect(row("acme")).toHaveTextContent("Active rules: Not known"))
    expect(row("acme")).toHaveTextContent("Last report: Not known")
    expect(row("acme")).not.toHaveTextContent(/None|No rules/)
    expect(screen.getByText("The reports could not be read.")).toBeVisible()
    await choose(screen.getByRole("combobox", { name: "Show" }), "With active rules")
    expect(await screen.findByText("Not known which customers have active rules")).toBeVisible()
  })

  it("says only for the time that the reports cover that there was none", async () => {
    serveInventory(controller, { customers, rules, reports, hasMoreReports: true })
    await open()
    await waitFor(() => expect(row("borealis")).toHaveTextContent("Last report: None in 2h 0m"))
    expect(screen.getByText(/about addresses that no customer has/)).toHaveTextContent("At least 1 report")
    fireEvent.click(itemButton("borealis"))
    expect(details()).toHaveTextContent("None in the last 2h 0m. Only the newest 1,000 reports are read here.")
  })

  it("shows a hundred of many, and the rest on demand", async () => {
    serveInventory(controller, { customers: Array.from({ length: 150 }, (_, index) => customer(`c-${String(index).padStart(3, "0")}`, [`10.0.${index}.0/24`])) })
    await open()
    expect(itemIds()).toHaveLength(100)
    expect(screen.getByText("The first 100 of 150, by name.")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Show more" }))
    expect(itemIds()).toHaveLength(150)
    await waitFor(() => expect(itemButton("c-100")).toHaveFocus())
  })

  it("offers the reload only to those who may, and says where the list comes from", async () => {
    await open()
    expect(screen.queryByRole("button", { name: "Reload" })).not.toBeInTheDocument()
    expect(screen.getByText(/The list is the file/)).toHaveTextContent(/inventory\.yaml, loaded .*08:00:00 UTC\. Change it there, then an admin reloads it here\. How to change it with Docker Compose \(opens in a new tab\)\./)
    expect(screen.getByRole("link", { name: /How to change it with Docker Compose/ })).toHaveAttribute("href", expect.stringMatching(/quickstart\.md#configuration-and-persistence$/))
    expect(controller.requests.every(({ method }) => method === "GET")).toBe(true)
  })
})

describe("whose an address is", () => {
  it("names the customer and the service", async () => {
    await open()
    await ask("203.0.113.20")
    expect(answer()).toHaveTextContent("203.0.113.20 belongs to Name acme")
    expect(answer()).toHaveTextContent("Service Service web, listed as web. It is in 203.0.113.0/24.")
    expect(answer()).not.toHaveTextContent(/protected/)
    expect(itemIds()).toEqual(["acme"])
    fireEvent.click(within(answer()).getByRole("button", { name: "Name acme" }))
    expect(details()).toHaveTextContent("Name acme")
  })

  it("follows the longest prefix and says when another customer also covers it", async () => {
    serveInventory(controller, {
      customers: [customer("broad", ["203.0.113.0/24"]), customer("narrow", ["203.0.113.128/25"])],
      rules: [],
      reports: [],
    })
    await open("/inventory?q=203.0.113.200")
    expect(answer()).toHaveTextContent("203.0.113.200 belongs to Name narrow")
    expect(answer()).toHaveTextContent("Name broad has a prefix with it too, but the longest prefix counts.")
  })

  it("says that a protected address gets no rule although it has an owner", async () => {
    await open("/inventory?q=203.0.113.1")
    await waitFor(() => expect(answer()).toHaveTextContent("It is a protected address (203.0.113.1/32), so it gets no new rule at all."))
  })

  it("does not call an address free of protection when that could not be read", async () => {
    controller.route("GET", "/v1/safelist", () => failure(503))
    await open("/inventory?q=203.0.113.1")
    await waitFor(() => expect(answer()).toHaveTextContent("Whether it is a protected address is not known."))
  })

  it("answers only for the past when the customers could not be read again", async () => {
    const app = await open("/inventory?q=192.0.2.77")
    expect(answer()).not.toHaveTextContent("This is from an earlier read")
    controller.route("GET", "/v1/config/inventory", () => failure(503))
    await act(async () => { await app.mutate()(() => true).catch(() => {}) })
    await waitFor(() => expect(answer()).toHaveTextContent("This is from an earlier read, so it can have changed."))
  })

  it("says what it means that nobody owns it", async () => {
    await open("/inventory?q=192.0.2.77")
    expect(answer()).toHaveTextContent("Nobody owns 192.0.2.77")
    expect(answer()).toHaveTextContent("A report about it makes no rule; only a person can add one.")
    expect(itemIds()).toEqual([])
    await ask("192.0.2.0/24")
    expect(answer()).toHaveTextContent("A report about it is refused, and a rule for it can't be added either.")
    await ask("203.0.0.0/16")
    expect(answer()).toHaveTextContent("203.0.0.0/16 has no single owner")
    expect(answer()).toHaveTextContent("Name acme has only a part of it. A report about the whole network is refused and makes no rule.")
    await ask("borealis")
    expect(answer()).toBeEmptyDOMElement()
    expect(itemIds()).toEqual(["borealis"])
  })
})

describe("the details of a customer", () => {
  it("shows its live rules, its last reports, its prefixes and its services", async () => {
    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [{ name: "acme-only", match: { customer_id: "acme" }, steps: [] }, { name: "all", match: {}, steps: [] }], total_playbooks: 2, loaded_at: at(0), revision: "p" }))
    await open("/inventory?id=acme")
    const part = (name: string) => within(screen.getByRole("region", { name }))
    expect(await part("Active rules").findByRole("link", { name: "203.0.113.20" })).toHaveAttribute("href", "/mitigations/r-1")
    expect(part("Last reports").getByRole("link", { name: "203.0.113.20" })).toHaveAttribute("href", "/events?id=e-2")
    expect(part("Last reports").getByRole("link", { name: "2 reports" })).toHaveAttribute("href", expect.stringContaining("/ip-history?ip=203.0.113.20"))
    expect(part("Prefixes").getByText("2001:db8:10::/48")).toBeVisible()
    expect(part("Services").getByText("Rules may name TCP 443 and any UDP port")).toBeVisible()
    expect(part("Services").getByText("Rules may name any port")).toBeVisible()
    expect(part("Playbooks only for this customer").getAllByRole("link").map(({ textContent }) => textContent)).toEqual(["acme-only"])
  })

  it("says what a missing prefix means", async () => {
    await open("/inventory?id=empty")
    expect(details()).toHaveTextContent("It has no prefixNo address counts as its own, so no report makes a rule for it.")
    fireEvent.click(itemButton("acme"))
    expect(details()).not.toHaveTextContent("It has no prefix")
  })

  it("does not take an ID that is not in the file for a customer without anything", async () => {
    await open("/inventory?id=gone")
    expect(details()).toHaveTextContent("There is no customer with this ID.")
    expect(details()).not.toHaveTextContent(/None/)
  })

  it("does not call unread rules none", async () => {
    controller.route("GET", "/v1/mitigations", () => failure(503))
    await open("/inventory?id=acme")
    await waitFor(() => expect(details()).toHaveTextContent("Not known now, because the rules could not be read."))
    expect(details()).not.toHaveTextContent("None right now")
  })

  it("links to a diversion of the customer", async () => {
    controller.route("GET", "/v1/diversions", () => json([{ id: "d-1", pop: "iad1", customer_id: "acme", profile: { id: "east", revision: "v1" }, rule: { nlri: { dst_prefix: "203.0.113.20/32", protocol: 6, dst_ports: [443] }, target: "192.0.2.99", owner: "o", revision: 1 }, expires_at: at(600), status: "active", dry_run: false, withdrawal_reason: null, last_error: null }]))
    await open("/inventory?id=acme")
    expect(await within(details()).findByRole("link", { name: "203.0.113.20/32" })).toHaveAttribute("href", "/scrubbers#diversion-d-1")
  })
})
