import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import OutgoingAttacksPage from "@/app/(dashboard)/outgoing-attacks/page"
import { TimeZoneProvider, TIME_ZONE_STORAGE_KEY } from "@/components/time-zone-provider"
import type { OutgoingReportResponse } from "@/lib/api"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { customer } from "./support/inventory"
import { itemButton, itemIds, windowWidth } from "./support/list-page"
import { choose } from "./support/native-select"
import { FIVE, outgoing, sender, sentAttack } from "./support/outgoing"

const controller = useFakeController()
const PATH = "/v1/reports/outgoing"
const DAY = 86_400_000

const later = sentAttack("2026-12-19T10:00:00Z", { max_bps: 40_000_000, sources: ["other-detector"], pops: ["fra1"] })

const senders = [
  sender("203.0.113.10", FIVE),
  sender("203.0.113.77", [later], { customer_id: "cust_second", customer_name: "Second Customer" }),
  sender("203.0.113.201", [later], { customer_id: null, customer_name: null }),
  sender("203.0.113.10", [later], { customer_id: "cust_gone", customer_name: null }),
  sender("203.0.113.64/26", [later]),
]

const serve = (answer: OutgoingReportResponse) => controller.route("GET", PATH, () => json(answer))
const inventory = (...customers: ReturnType<typeof customer>[]) => controller.route("GET", "/v1/config/inventory", () => json({ customers, total_customers: customers.length, total_services: 0, total_assets: 0, loaded_at: "2026-12-23T08:00:00Z" }))

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("viewer"))
  windowWidth(1440)
  window.localStorage.clear()
  inventory({ ...customer("cust_example", ["203.0.113.0/24"]), name: "Example Customer" })
  serve(outgoing(senders))
})

const open = (url = "/outgoing-attacks") => renderApp(<TimeZoneProvider><main id="main-content" tabIndex={-1}><OutgoingAttacksPage /></main></TimeZoneProvider>, { url })
const row = (id: string) => itemButton(id).closest("li")!
const details = () => screen.getByRole("complementary", { name: "Details" })

async function openEntry(id: string) {
  await waitFor(() => itemButton(id))
  fireEvent.click(itemButton(id))

  return within(details())
}

describe("the list of outgoing attacks", () => {
  it("keeps the order of the controller, and shows a viewer who, how often, how much and when", async () => {
    open()
    await waitFor(() => expect(itemIds()).toEqual(["203.0.113.10 cust_example", "203.0.113.77 cust_second", "203.0.113.201", "203.0.113.10 cust_gone", "203.0.113.64/26 cust_example"]))
    expect(row("203.0.113.10 cust_example")).toHaveTextContent(/Attacks: 5 attacks on 3 days/)
    expect(row("203.0.113.10 cust_example")).toHaveTextContent("Highest rate: 100 Mbps")
    expect(row("203.0.113.10 cust_example")).toHaveTextContent("Last: 24 Dec 21:46")
    expect(row("203.0.113.77 cust_second")).toHaveTextContent(/Attacks: 1 attackHighest/)
    expect(row("203.0.113.201")).toHaveTextContent("Customer: No customer recorded")
    expect(row("203.0.113.10 cust_gone")).toHaveTextContent("Customer: cust_gone")
    expect(screen.getByText("25 Nov to 25 Dec 2026 (UTC). Counted from the reports that are still stored.")).toBeVisible()
  })

  it("follows the time zone of the dashboard, and the details stay in UTC", async () => {
    window.localStorage.setItem(TIME_ZONE_STORAGE_KEY, "America/New_York")
    open()
    await waitFor(() => expect(row("203.0.113.10 cust_example")).toHaveTextContent("Last: 24 Dec 16:46"))
    expect(screen.getByText("Last (local)")).toBeInTheDocument()
    const panel = await openEntry("203.0.113.10 cust_example")
    expect(panel.getByText("Times in UTC")).toBeVisible()
    expect(panel.getByText("24 Dec 21:14")).toBeVisible()
  })

  it.each([["", 30], ["?since=7d", 7], ["?since=90d", 90]])("asks for exactly the period of %j", async (query, days) => {
    open(`/outgoing-attacks${query}`)
    await waitFor(() => expect(controller.calls("GET", PATH)).toHaveLength(1))
    const [{ query: asked }] = controller.calls("GET", PATH)
    expect(Date.parse(asked.get("end") ?? "") - Date.parse(asked.get("start") ?? "")).toBe(days * DAY)
  })

  it("asks for nothing when the address has another period", async () => {
    open("/outgoing-attacks?since=365d")
    expect(await screen.findByText("Nothing is shown for these filters")).toBeVisible()
    expect(controller.calls("GET", PATH)).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }))
    await waitFor(() => expect(itemIds()).toHaveLength(5))
  })

  it("does not leave an old answer under a new period", async () => {
    open("/outgoing-attacks?id=203.0.113.77+cust_second")
    await waitFor(() => expect(itemIds()).toHaveLength(5))
    const pending = deferred<Response>()
    controller.route("GET", PATH, () => pending.promise)
    await choose(screen.getByRole("combobox", { name: "Time" }), "Last 7 days")
    expect(await screen.findByRole("status", { name: "Loading the outgoing attacks" })).toBeInTheDocument()
    expect(itemIds()).toEqual([])
    expect(screen.queryByText(/Counted from the reports/)).not.toBeInTheDocument()
    expect(screen.queryByRole("complementary", { name: "Details" })).not.toBeInTheDocument()
    pending.resolve(json(outgoing([senders[1]])))
    await waitFor(() => expect(itemIds()).toEqual(["203.0.113.77 cust_second"]))
  })

  it("names an entry with its customer and attacks, as one address can have two", async () => {
    open()
    expect(await screen.findByRole("button", { name: "203.0.113.10, Example Customer, 5 attacks on 3 days" })).toBe(itemButton("203.0.113.10 cust_example"))
    expect(screen.getByRole("button", { name: "203.0.113.10, cust_gone, 1 attack" })).toBe(itemButton("203.0.113.10 cust_gone"))
    expect(screen.getByRole("button", { name: "203.0.113.201, No customer recorded, 1 attack" })).toBe(itemButton("203.0.113.201"))
  })

  it("names both years of a period that crosses the new year", async () => {
    serve(outgoing(senders, { start: "2026-12-05T08:00:00Z", end: "2027-01-04T08:00:00Z" }))
    open()
    expect(await screen.findByText(/^05 Dec 2026 to 04 Jan 2027 \(UTC\)\./)).toBeVisible()
  })

  it("shows a long list in parts", async () => {
    serve(outgoing(Array.from({ length: 101 }, (_, index) => sender(`198.51.100.${index}`, [later]))))
    open()
    await waitFor(() => expect(itemIds()).toHaveLength(100))
    expect(screen.getByText("The first 100 of 101.")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Show more" }))
    await waitFor(() => expect(itemButton("198.51.100.100 cust_example")).toHaveFocus())
  })

  it("says that nothing was sent, and which detectors can tell", async () => {
    serve(outgoing([]))
    open()
    expect(await screen.findByText("No address in your network sent an attack in this period")).toBeVisible()
    expect(screen.getByText("Only detectors that report the direction can show one.")).toBeVisible()
    expect(screen.getByRole("link", { name: /What this list shows/ })).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/how-to/outgoing-attacks.md")
  })
})

describe("a list that could not be read", () => {
  it.each([
    ["is busy", () => json({ code: "storage_unavailable", error: "storage unavailable" }, 503), "The controller is busy, or this period takes too long to read. Try again, or choose a shorter period."],
    ["is older", () => json({ code: "route_not_found", error: "route not found" }, 404), "This controller is older than the dashboard and does not have this list. Upgrade the controller to see it."],
    ["fails", () => failure(500), "API error 500"],
  ])("says why when the controller %s, and not that nothing is there", async (_name, answer, words) => {
    controller.route("GET", PATH, answer)
    open("/outgoing-attacks")
    expect(await screen.findByRole("alert")).toHaveTextContent(words)
    expect(screen.queryByText(/No address in your network/)).not.toBeInTheDocument()
    serve(outgoing(senders))
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await waitFor(() => expect(itemIds()).toHaveLength(5))
  })

  it("does not advise a shorter period when there is none", async () => {
    controller.route("GET", PATH, () => json({ code: "storage_unavailable", error: "storage unavailable" }, 503))
    open("/outgoing-attacks?since=7d")
    expect(await screen.findByRole("alert")).toHaveTextContent("The controller is busy, or this period takes too long to read. Try again.")
    expect(screen.queryByText(/shorter/)).not.toBeInTheDocument()
  })

  it("keeps what was read, and says from when it is", async () => {
    const { mutate } = open()
    await waitFor(() => expect(itemIds()).toHaveLength(5))
    controller.route("GET", PATH, () => failure(503))
    await mutate()((key) => Array.isArray(key) && key[0] === "outgoing-attacks").catch(() => {})
    expect(await screen.findByText("The list could not be read again.")).toBeVisible()
    expect(itemIds()).toHaveLength(5)
  })
})

describe("one entry", () => {
  it("shows every attack with its detector and location", async () => {
    open()
    const panel = await openEntry("203.0.113.10 cust_example")
    expect(details()).toHaveTextContent("Example Customer · 5 attacks on 3 days")
    expect(panel.getByText(/^This names an address, not a person or a device\./)).toBeVisible()
    const attacks = within(panel.getByRole("region", { name: "Attacks" })).getAllByRole("listitem")
    expect(attacks).toHaveLength(5)
    expect(attacks[0]).toHaveTextContent("24 Dec 21:14100 MbpsUDP flood · edge-detector, iad1200K pps2 reports, the last at 24 Dec 21:46")
    expect(attacks[1]).not.toHaveTextContent("report")
    expect(panel.getByRole("link", { name: "History of this address" })).toHaveAttribute("href", "/ip-history?ip=203.0.113.10")
  })

  it.each([
    ["203.0.113.10 cust_example", null],
    ["203.0.113.77 cust_second", "Recorded for Second Customer. Today this address belongs to Example Customer."],
    ["203.0.113.201", "No customer was recorded. Today this address belongs to Example Customer."],
    ["203.0.113.10 cust_gone", "Recorded for cust_gone. Today this address belongs to Example Customer."],
    ["203.0.113.64/26 cust_example", null],
  ])("says for %s whose it is today only when that changed", async (id, words) => {
    open()
    const panel = await openEntry(id)
    await waitFor(() => expect(controller.calls("GET", "/v1/config/inventory").length).toBeGreaterThan(0))

    if (words === null) expect(panel.queryByText(/Today this/)).not.toBeInTheDocument()
    else expect(await panel.findByText(words)).toBeVisible()
  })

  it("does not take an inventory that could not be read for no owner", async () => {
    controller.route("GET", "/v1/config/inventory", () => failure(500))
    open()
    const panel = await openEntry("203.0.113.77 cust_second")
    expect(await panel.findByText("Whose address this is today could not be read.")).toBeVisible()
    expect(panel.queryByText(/belongs to/)).not.toBeInTheDocument()
  })

  it("has no text for a whole network, but a CSV", async () => {
    open()
    const panel = await openEntry("203.0.113.64/26 cust_example")
    expect(panel.queryByRole("button", { name: "Text for the customer" })).not.toBeInTheDocument()
    expect(panel.getByRole("button", { name: "CSV" })).toBeEnabled()
    expect(panel.getByText("This names a whole network, not one address, so there is no text for a customer.")).toBeVisible()
  })

  it("says that a linked entry is not in this period", async () => {
    open("/outgoing-attacks?id=198.51.100.9")
    expect(await screen.findByText("No attack of it is stored for this period.")).toBeVisible()
  })
})

describe("what is passed on", () => {
  const FOREIGN = /edge-detector|other-detector|iad1|fra1|Example Customer|cust_|Second|203\.0\.113\.(?!10\b)/

  it("gives a text about this address only", async () => {
    open()
    const panel = await openEntry("203.0.113.10 cust_example")
    fireEvent.click(panel.getByRole("button", { name: "Text for the customer" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Text for the customer" }))
    const text = dialog.getByLabelText("Text for the customer", { selector: "pre" }).textContent
    expect(text).toContain("Between November 25 and December 25, 2026, the address 203.0.113.10 sent")
    expect(text).toContain("If several people share your connection, please ask them too.")
    expect(text).not.toMatch(FOREIGN)
    expect(dialog.getByRole("button", { name: "Copy" })).toBeVisible()
    expect(dialog.getByRole("button", { name: "Download .txt" })).toBeVisible()
  })

  it.each([
    ["drops the entry", () => outgoing([senders[1]]), "Close details"],
    ["turns partial", () => outgoing(senders, { complete: false }), "Close details"],
    ["still has the entry", () => outgoing(senders, { end: "2026-12-25T08:01:00Z" }), "Text for the customer"],
  ])("keeps the text open when the list that is read again %s, and gives the focus to what is there", async (_name, next, target) => {
    const { mutate } = open()
    const button = (await openEntry("203.0.113.10 cust_example")).getByRole("button", { name: "Text for the customer" })
    button.focus()
    fireEvent.click(button)
    const pre = () => screen.getByLabelText("Text for the customer", { selector: "pre" })
    await screen.findByRole("dialog", { name: "Text for the customer" })
    const before = pre().textContent
    serve(next())
    await act(() => mutate()((key) => Array.isArray(key) && key[0] === "outgoing-attacks"))
    if (target === "Close details") await waitFor(() => expect(button.isConnected && !(button as HTMLButtonElement).disabled).toBe(false))
    expect(pre().textContent).toBe(before)
    fireEvent.keyDown(pre(), { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await waitFor(() => expect(within(details()).getByRole("button", { name: target })).toHaveFocus())
  })

  it.each(["/outgoing-attacks?since=7d&id=203.0.113.10+cust_example", "/outgoing-attacks?id=203.0.113.77+cust_second"])("does not keep the text at %s", async (url) => {
    open()
    fireEvent.click((await openEntry("203.0.113.10 cust_example")).getByRole("button", { name: "Text for the customer" }))
    await screen.findByRole("dialog")
    act(() => window.history.pushState(null, "", url))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    act(() => window.history.pushState(null, "", "/outgoing-attacks?id=203.0.113.10+cust_example"))
    await waitFor(() => expect(details()).toHaveTextContent("5 attacks on 3 days"))
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
  })

  it("gives a CSV about this address only", async () => {
    const blobs: Blob[] = []
    const files: string[] = []
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: (blob: Blob) => { blobs.push(blob); return "blob:test" }, revokeObjectURL: vi.fn() }))
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function click(this: HTMLAnchorElement) { files.push(this.download) })
    open()
    const panel = await openEntry("203.0.113.10 cust_example")
    fireEvent.click(panel.getByRole("button", { name: "CSV" }))
    const text = await blobs[0].text()
    expect(files).toEqual(["outgoing-203.0.113.10.csv"])
    expect(text.split("\n")).toHaveLength(6)
    expect(text).not.toMatch(FOREIGN)
  })

  it("gives neither from a partial list, and says why", async () => {
    serve(outgoing(senders, { complete: false }))
    open()
    expect(await screen.findByText("This period has too many attacks, so the list is partial.")).toBeVisible()
    expect(screen.getByText("Addresses can be missing, and the numbers can be too low. Choose a shorter period.")).toBeVisible()
    const panel = await openEntry("203.0.113.10 cust_example")
    expect(panel.getByRole("button", { name: "Text for the customer" })).toBeDisabled()
    expect(panel.getByRole("button", { name: "CSV" })).toBeDisabled()
    expect(panel.getByText("The list is partial, so there is nothing to pass on.")).toBeVisible()
  })
})
