import { choose } from "./support/native-select"
import { act, fireEvent, renderHook, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { MitigationsContentLive } from "@/components/dashboard/mitigations-content-live"
import { playbookPrefill } from "@/components/dashboard/flowspec-rule-dialog"
import { useKeyboardShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { useState, type ReactNode } from "react"
import { usePermissions } from "@/hooks/use-permissions"
import { AddRuleForms } from "@/components/dashboard/add-rule"
import { Search } from "@/components/dashboard/search"
import { openAddRule } from "@/lib/add-rule"
import type { ConfigPlaybook, Mitigation } from "@/lib/api"
import { appWrapper, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const now = new Date().toISOString()

const playbooks: ConfigPlaybook[] = [
  { name: "udp_prefix", match: { vector: "udp_flood", scope: "prefix" }, steps: [{ action: "discard", ttl_seconds: 30 }] },
  { name: "udp_ported", match: { vector: "udp_flood", require_top_ports: true }, steps: [{ action: "discard", ttl_seconds: 45 }] },
  { name: "udp_flood_police_first", match: { vector: "udp_flood" }, steps: [{ action: "police", rate_bps: 5_000_000, ttl_seconds: 120 }] },
  { name: "icmp_flood_discard", match: { vector: "icmp_flood" }, steps: [{ action: "discard", ttl_seconds: 300 }] },
  { name: "syn_blackhole", match: { vector: "syn_flood" }, steps: [{ action: "blackhole", ttl_seconds: 600 }] },
]

const created: Mitigation = {
  mitigation_id: "00000000-0000-4000-8000-000000000077",
  scope_hash: "scope-now", status: "active", customer_id: null, service_id: null, pop: "test-pop",
  victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "police", rate_bps: 5_000_000,
  dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53], created_at: now, updated_at: now,
  expires_at: now, withdrawn_at: null, withdrawal_pending: null, triggering_event_id: "manual", last_event_id: "manual", reason: "x",
  acknowledged_at: null, acknowledged_by: null, origin_mode: "enforced",
}

const scrollIntoView = Object.getOwnPropertyDescriptor(Element.prototype, "scrollIntoView")

beforeEach(() => {
  // Search scrolls the marked line into view.
  Object.defineProperty(Element.prototype, "scrollIntoView", { configurable: true, value: vi.fn() })
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: now }))
  controller.route("GET", "/v1/mitigations", () => json({ mitigations: [], count: 0, next_cursor: null, has_more: false }))
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks, total_playbooks: playbooks.length, loaded_at: now }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: now }))
  controller.route("POST", "/v1/mitigations", () => json(created, 201))
  controller.route("POST", "/v1/events", () => json({ event_id: "event", mitigation_id: "from-event", status: "accepted" }))
})

afterEach(() => {
  if (scrollIntoView) Object.defineProperty(Element.prototype, "scrollIntoView", scrollIntoView)
  else Reflect.deleteProperty(Element.prototype, "scrollIntoView")
  vi.unstubAllGlobals()
})

/** The shell shows this button on every page. */
function AddRule() {
  return <button type="button" data-add-rule onClick={() => openAddRule()}>Add rule</button>
}

async function openAs(role: "admin" | "operator" | "viewer", url = "/mitigations") {
  signIn(controller, "credentials", operatorResponse(role))
  const initialSearch = new URL(url, "http://dashboard.test").searchParams.get("ip")
  let handles!: ReturnType<typeof renderApp>
  await act(async () => {
    handles = renderApp(<><AddRule /><MitigationsContentLive initialSearch={initialSearch} /><AddRuleForms /></>, { url })
  })
  await waitFor(() => expect(controller.calls("GET", "/v1/auth/me").length).toBeGreaterThan(0))
  await settle()

  return handles
}

describe("mitigate now", { timeout: 10_000 }, () => {
  it("opens the manual FlowSpec dialog prefilled from the vector's playbook and posts /v1/mitigations", async () => {
    const { router } = await openAs("operator")
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    expect(dialog.getByText(/audited under your account/)).toBeInTheDocument()

    fireEvent.change(dialog.getByLabelText(/^Destination IP or CIDR/), { target: { value: "203.0.113.10" } })
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")

    // With no ports entered, the first host playbook without require_top_ports applies.
    expect(dialog.getByText(/from playbook udp_flood_police_first/)).toBeInTheDocument()
    expect(within(dialog.getByRole("combobox", { name: "Protocol" })).getByRole("option", { selected: true })).toHaveTextContent("udp")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("police")
    expect(dialog.getByLabelText(/^Rate/)).toHaveValue("5000000")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("120")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood (playbook udp_flood_police_first)")

    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    fireEvent.click(await dialog.findByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/mitigations/${created.mitigation_id}`))
    expect(controller.calls("POST", "/v1/events")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
    const body = JSON.parse(controller.calls("POST", "/v1/mitigations")[0].body ?? "")
    expect(body).toEqual({
      victim_ip: "203.0.113.10", protocol: "udp", action: "police", rate_bps: 5_000_000,
      ttl_seconds: 120, reason: "Mitigate now: udp_flood (playbook udp_flood_police_first)",
    })
    // No detector claim: the controller attributes the rule to the signed-in operator.
    expect(body).not.toHaveProperty("source")
    expect(body).not.toHaveProperty("operator_id")
  })

  it("requires confirmation for a mitigate-now submit with an ownership warning", async () => {
    const warning = "Address 203.0.113.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      outcome: "admissible", checked_at: now, mode: "enforced", speaker_state: "unobserved",
      candidate: {
        victim_ip: "203.0.113.10", customer_id: null, service_id: null, pop: "test-pop",
        scope: { dst_prefix: "203.0.113.10/32", protocol: 17, dst_ports: [53] },
        action: { action_type: "police", rate_bps: 5_000_000 }, ttl_seconds: 120, expires_at_cap: null,
      },
      failed_check: null, reason: null, warning,
    }))
    const { router } = await openAs("operator")
    fireEvent.click(screen.getByRole("button", { name: "Add rule" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    fireEvent.change(dialog.getByLabelText(/^Destination IP or CIDR/), { target: { value: "203.0.113.10" } })
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")
    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/mitigations/${created.mitigation_id}`))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
    expect(controller.calls("POST", "/v1/mitigations/preview")).toHaveLength(1)
  })

  it("follows the destination and ports entered below the picker, keeping the operator's own edits", async () => {
    const { router } = await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())

    const pick = async (name: string) => {
      await choose(vector, name)
    }

    const fill = (label: RegExp, value: string) => fireEvent.change(dialog.getByLabelText(label), { target: { value } })

    // Top down: the vector first, then an IPv6 destination moves ICMP to ICMPv6.
    await pick("ICMP flood")
    expect(within(dialog.getByRole("combobox", { name: "Protocol" })).getByRole("option", { selected: true })).toHaveTextContent("icmp")
    fill(/^Destination IP or CIDR/, "2001:db8::10")
    expect(within(dialog.getByRole("combobox", { name: "Protocol" })).getByRole("option", { selected: true })).toHaveTextContent("icmpv6")

    // Ports entered after the vector select the playbook that requires them.
    await pick("UDP flood")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("police")
    fill(/^Destination ports/, "53")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("discard")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("45")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood (playbook udp_ported)")

    // The operator's TTL survives a later recompute; the fields the picker wrote follow it.
    fill(/^TTL/, "90")
    fill(/^Destination ports/, "")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("police")
    expect(dialog.getByLabelText(/^Rate/)).toHaveValue("5000000")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("90")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood (playbook udp_flood_police_first)")

    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    fireEvent.click(await dialog.findByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/mitigations/${created.mitigation_id}`))
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations")[0].body ?? "")).toMatchObject({ victim_ip: "2001:db8::10", protocol: "udp", action: "police", rate_bps: 5_000_000, ttl_seconds: 90 })
  })

  it("keeps an operator's own reason when the vector changes", async () => {
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    fireEvent.change(dialog.getByLabelText(/^Reason/), { target: { value: "NOC ticket 4411" } })
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "ICMP flood")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("NOC ticket 4411")
  })

  it("keeps an edited reason that still starts like the picker's across vector changes", async () => {
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")
    const reason = "Mitigate now: udp_flood (playbook udp_flood_police_first) INC-4411"
    fireEvent.change(dialog.getByLabelText(/^Reason/), { target: { value: reason } })

    await choose(vector, "ICMP flood")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("discard")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue(reason)
  })

  it("is not offered to a viewer, even from the mitigate link", async () => {
    await openAs("viewer", "/mitigations?mitigate=true")
    expect(screen.queryByRole("button", { name: "Add a custom rule" })).not.toBeInTheDocument()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    expect(controller.calls("GET", "/v1/config/playbooks")).toHaveLength(0)
  })

  it("consumes a mitigate link without dropping filters or leaving it in history", async () => {
    const { router } = await openAs("operator", "/mitigations?ip=203.0.113.10&mitigate=true")
    expect(await screen.findByRole("dialog", { name: "Add rule" })).toBeInTheDocument()
    expect(screen.getByLabelText("Search mitigations")).toHaveValue("203.0.113.10")
    expect(router.replace).toHaveBeenCalledWith("/mitigations?ip=203.0.113.10", { scroll: false })
    expect(router.push).not.toHaveBeenCalled()
  })

  it("skips an observing discard above an enforced police playbook", async () => {
    const observing: ConfigPlaybook = {
      name: "udp_observe_discard", mode: "observe",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 600 }],
    }

    const list = [observing, ...playbooks]
    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: list, total_playbooks: list.length, loaded_at: now }))
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")

    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("police")
    expect(dialog.getByLabelText(/^Rate/)).toHaveValue("5000000")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("120")
    expect(dialog.getByText(/from playbook udp_flood_police_first/)).toBeInTheDocument()
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood (playbook udp_flood_police_first)")
  })

  it("prefills nothing and says so when only an observing playbook matches", async () => {
    const observing: ConfigPlaybook = {
      name: "udp_observe_discard", mode: "observe",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 600 }],
    }

    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [observing], total_playbooks: 1, loaded_at: now }))
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")

    expect(dialog.getByText("Only observing playbooks match this vector; they install no rules. Choose the action.")).toBeVisible()
    expect(dialog.queryByText(/from playbook/)).not.toBeInTheDocument()
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("Choose action…")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("300")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood")
    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    expect(await dialog.findByText("Choose an action.")).toBeVisible()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("clears playbook defaults after a refresh makes the match observer-only and blocks stale checks", async () => {
    const discard: ConfigPlaybook = {
      name: "udp_discard", mode: "enforce",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 600 }],
    }

    let list = [discard]
    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: list, total_playbooks: list.length, loaded_at: now }))
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("discard")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("600")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood (playbook udp_discard)")

    const reads = controller.calls("GET", "/v1/config/playbooks").length
    list = [{ ...discard, mode: "observe" }]
    await act(async () => {
      window.dispatchEvent(new Event("focus"))
    })
    await waitFor(() => expect(controller.calls("GET", "/v1/config/playbooks").length).toBeGreaterThan(reads))
    expect(await dialog.findByText(/The playbook match changed after fields were filled/)).toBeVisible()
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("discard")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("600")
    expect(dialog.getByRole("button", { name: "Check admission" })).toBeDisabled()
    expect(dialog.getByRole("button", { name: "Create rule" })).toBeDisabled()

    fireEvent.change(dialog.getByLabelText(/^Destination IP or CIDR/), { target: { value: "203.0.113.10" } })
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("Choose action…")
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).not.toHaveTextContent("discard")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("300")
    expect(dialog.getByLabelText(/^TTL/)).not.toHaveValue("600")
    expect(dialog.getByLabelText(/^Reason/)).toHaveValue("Mitigate now: udp_flood")
    const previews = controller.calls("POST", "/v1/mitigations/preview").length
    fireEvent.click(dialog.getByRole("button", { name: "Check admission" }))
    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    expect(await dialog.findByText("Choose an action.")).toBeVisible()
    expect(controller.calls("POST", "/v1/mitigations/preview")).toHaveLength(previews)
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("keeps a manually edited TTL after a refresh makes the match observer-only", async () => {
    const discard: ConfigPlaybook = {
      name: "udp_discard", mode: "enforce",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 600 }],
    }

    let list = [discard]
    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: list, total_playbooks: list.length, loaded_at: now }))
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")
    fireEvent.change(dialog.getByLabelText(/^TTL/), { target: { value: "650" } })

    const reads = controller.calls("GET", "/v1/config/playbooks").length
    list = [{ ...discard, mode: "observe" }]
    await act(async () => {
      window.dispatchEvent(new Event("focus"))
    })
    await waitFor(() => expect(controller.calls("GET", "/v1/config/playbooks").length).toBeGreaterThan(reads))
    expect(await dialog.findByText(/The playbook match changed after fields were filled/)).toBeVisible()
    fireEvent.change(dialog.getByLabelText(/^Destination IP or CIDR/), { target: { value: "203.0.113.10" } })
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("Choose action…")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("650")
    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    expect(await dialog.findByText("Choose an action.")).toBeVisible()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("does not label earlier fields as coming from a new match after a refresh", async () => {
    let list = playbooks
    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: list, total_playbooks: list.length, loaded_at: now }))
    await openAs("operator", "/mitigations?mitigate=true")
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))
    const vector = dialog.getByRole("combobox", { name: "Attack vector" })
    await waitFor(() => expect(vector).toBeEnabled())
    await choose(vector, "UDP flood")
    expect(dialog.getByText(/from playbook udp_flood_police_first/)).toBeInTheDocument()
    const reads = controller.calls("GET", "/v1/config/playbooks").length

    const replacement: ConfigPlaybook = {
      name: "new_discard", mode: "enforce",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 45 }],
    }

    list = [replacement, ...playbooks]
    await act(async () => {
      window.dispatchEvent(new Event("focus"))
    })
    await waitFor(() => expect(controller.calls("GET", "/v1/config/playbooks").length).toBeGreaterThan(reads))
    expect(await dialog.findByText(/The playbook match changed after fields were filled/)).toBeVisible()
    expect(dialog.queryByText(/from playbook new_discard/)).not.toBeInTheDocument()
    expect(within(dialog.getByRole("combobox", { name: "Action" })).getByRole("option", { selected: true })).toHaveTextContent("police")
    expect(dialog.getByLabelText(/^TTL/)).toHaveValue("120")
  })
})

function Shortcuts({ children }: { children?: ReactNode }) {
  const [searchOpen, setSearchOpen] = useState(false)
  const { canWithdraw } = usePermissions()
  useKeyboardShortcuts({ canAddRule: canWithdraw, onSearch: () => setSearchOpen(true) })

  return <>
    <Search open={searchOpen} onOpenChange={setSearchOpen} />
    {children}
    <AddRuleForms />
  </>
}

describe("mitigate now shortcut", () => {
  it.each(["n", "search"])("reopens from %s without resetting the search or adding history", async (trigger) => {
    signIn(controller, "credentials", operatorResponse("operator"))
    const { router } = renderApp(<Shortcuts><AddRule /><MitigationsContentLive /></Shortcuts>, { url: "/mitigations" })
    await screen.findByRole("button", { name: "Add rule" })
    const search = screen.getByLabelText("Search mitigations")
    fireEvent.change(search, { target: { value: "203.0.113.10" } })

    for (let attempt = 0; attempt < 2; attempt++) {
      if (trigger === "n") {
        fireEvent.keyDown(window, { key: "n" })
      } else {
        fireEvent.keyDown(window, { key: "k", ctrlKey: true })
        fireEvent.click(await screen.findByRole("option", { name: /Add rule/ }))
      }

      const dialog = await screen.findByRole("dialog", { name: "Add rule" })
      fireEvent.keyDown(dialog, { key: "Escape" })
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
      expect(screen.getByLabelText("Search mitigations")).toHaveValue("203.0.113.10")
    }

    expect(router.push).not.toHaveBeenCalled()
    expect(router.replace).not.toHaveBeenCalled()
  })

  it("opens on another page without leaving it", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    const { router } = renderApp(<Shortcuts><main><h1 tabIndex={-1}>Reports</h1></main></Shortcuts>, { url: "/events" })
    await settle()
    fireEvent.keyDown(window, { key: "n" })
    const dialog = await screen.findByRole("dialog", { name: "Add rule" })
    expect(router.push).not.toHaveBeenCalled()
    fireEvent.keyDown(dialog, { key: "Escape" })
    // Nothing opened it and this page has no Add rule button.
    await waitFor(() => expect(screen.getByRole("heading", { name: "Reports" })).toHaveFocus())
  })

  it("does nothing for a viewer", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    const { router } = renderApp(<Shortcuts />, { url: "/events" })
    await settle()
    fireEvent.keyDown(window, { key: "n" })
    await settle()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    expect(router.push).not.toHaveBeenCalled()
  })
})

async function renderShortcutPage() {
  signIn(controller, "credentials", operatorResponse("operator"))
  const handles = renderApp(<Shortcuts><AddRule /><MitigationsContentLive /></Shortcuts>, { url: "/mitigations" })
  await screen.findByRole("button", { name: "Add rule" })
  await settle()

  return handles
}

describe("mitigate now dialog stacking and focus", () => {
  it.each([{ key: "n" }, { key: "k", ctrlKey: true }, { key: "k", metaKey: true }])("keeps the rule dialog in control for %o", async (shortcut) => {
    await renderShortcutPage()

    fireEvent.click(screen.getByRole("button", { name: "Add a custom rule" }))
    const dialog = await screen.findByRole("dialog", { name: "Add a custom rule" })
    const cancel = within(dialog).getByRole("button", { name: "Cancel" })

    act(() => cancel.focus())
    fireEvent.keyDown(cancel, shortcut)
    await act(async () => {})

    expect(screen.queryByRole("option", { name: /Add rule/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("dialog", { name: "Add rule" })).not.toBeInTheDocument()
    expect(screen.getByRole("dialog", { name: "Add a custom rule" })).toBeInTheDocument()
  })

  it("ignores n while an alertdialog has focus", async () => {
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [created], count: 1, next_cursor: null, has_more: false }))
    await renderShortcutPage()

    fireEvent.click((await screen.findAllByRole("button", { name: "Withdraw mitigation" }))[0])
    const alert = await screen.findByRole("alertdialog", { name: /^Withdraw the rule for / })
    const cancel = within(alert).getByRole("button", { name: "Keep rule" })

    act(() => cancel.focus())
    fireEvent.keyDown(cancel, { key: "n" })
    await act(async () => {})

    expect(screen.queryByRole("dialog", { name: "Add rule" })).not.toBeInTheDocument()
    expect(screen.getByRole("alertdialog", { name: /^Withdraw the rule for / })).toBeInTheDocument()
  })

  it.each(["n", "search"])("keeps a request from %s that comes before the forms are there", async (trigger) => {
    signIn(controller, "credentials", operatorResponse("operator"))

    if (trigger === "n") {
      const app = appWrapper({ withoutAuth: true, url: "/mitigations" })
      const early = renderHook(() => useKeyboardShortcuts({ canAddRule: true }), { wrapper: app.wrapper })
      fireEvent.keyDown(window, { key: "n" })
      early.unmount()
      expect(app.handles.router.push).not.toHaveBeenCalled()
      expect(app.handles.router.replace).not.toHaveBeenCalled()
    } else {
      const early = renderApp(<Search open onOpenChange={vi.fn()} />, { url: "/mitigations" })
      await settle()
      fireEvent.click(screen.getByRole("option", { name: /Add rule/ }))
      expect(early.router.push).not.toHaveBeenCalled()
      expect(early.router.replace).not.toHaveBeenCalled()
      early.unmount()
    }

    renderApp(<AddRuleForms />, { url: "/mitigations?ip=203.0.113.10" })
    expect(await screen.findByRole("dialog", { name: "Add rule" })).toBeInTheDocument()
  })

  it("does not show a form to the next person", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    const first = renderApp(<AddRuleForms />, { url: "/events" })
    act(() => openAddRule())
    expect(await screen.findByRole("dialog", { name: "Add rule" })).toBeInTheDocument()
    first.unmount()
    renderApp(<AddRuleForms />, { url: "/events" })
    await settle()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
  })

  it("returns focus to the invoking control after n closes", async () => {
    await renderShortcutPage()
    const filter = screen.getByRole("button", { name: "Refresh mitigations" })

    act(() => filter.focus())
    expect(filter).toHaveFocus()

    fireEvent.keyDown(filter, { key: "n" })
    const dialog = await screen.findByRole("dialog", { name: "Add rule" })
    fireEvent.keyDown(dialog, { key: "Escape" })

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Add rule" })).not.toBeInTheDocument())
    await waitFor(() => expect(filter).toHaveFocus())
  })

  it("focuses the page Add rule button after Search opens the dialog", async () => {
    await renderShortcutPage()
    const button = screen.getByRole("button", { name: "Add rule" })

    fireEvent.keyDown(window, { key: "k", ctrlKey: true })
    fireEvent.click(await screen.findByRole("option", { name: /Add rule/ }))
    const dialog = await screen.findByRole("dialog", { name: "Add rule" })
    fireEvent.keyDown(dialog, { key: "Escape" })

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Add rule" })).not.toBeInTheDocument())
    await waitFor(() => expect(button).toHaveFocus())
  })

  it("does not return focus to the page after creating a rule navigates away", async () => {
    const { router } = await openAs("operator")
    const trigger = screen.getByRole("button", { name: "Add rule" })
    act(() => trigger.focus())
    fireEvent.click(trigger)
    const dialog = within(await screen.findByRole("dialog", { name: "Add rule" }))

    fireEvent.change(dialog.getByLabelText(/^Destination IP or CIDR/), { target: { value: "203.0.113.10" } })
    fireEvent.change(dialog.getByLabelText(/^Reason/), { target: { value: "incident 42" } })
    fireEvent.click(dialog.getByRole("button", { name: "Create rule" }))
    fireEvent.click(await dialog.findByRole("button", { name: "Create anyway" }))

    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/mitigations/${created.mitigation_id}`))
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Add rule" })).not.toBeInTheDocument())
    // Let the focus scope's close timer run before asserting it was skipped.
    const closed = Promise.withResolvers<void>()
    setTimeout(closed.resolve, 0)
    await act(() => closed.promise)
    expect(trigger).not.toHaveFocus()
  })
})

describe("playbook prefill", () => {
  const blank = { victimIp: "", dstPorts: "" }

  it("uses the first general host playbook for the vector", () => {
    expect(playbookPrefill("udp_flood", playbooks, blank)).toEqual({
      playbook: "udp_flood_police_first",
      fields: { protocol: "udp", action: "police", rateBps: "5000000", ttl: "120" },
    })
    expect(playbookPrefill("udp_flood", playbooks, { victimIp: "", dstPorts: "53" }).playbook).toBe("udp_ported")
  })

  // The dialog knows none of these values, so a narrow playbook must never fill the form.
  it.each([
    { source: "fastnetmon" }, { customer_id: "cust_a" }, { service_id: "svc_dns" }, { min_pps: 0 }, { min_bps: 0 },
  ])("skips a playbook limited by %o", (matcher) => {
    const narrow: ConfigPlaybook = { name: "narrow", match: { vector: "udp_flood", ...matcher }, steps: [{ action: "discard", ttl_seconds: 600 }] }
    expect(playbookPrefill("udp_flood", [narrow, ...playbooks], blank).playbook).toBe("udp_flood_police_first")
    expect(playbookPrefill("udp_flood", [narrow], blank)).toEqual({
      playbook: null, fields: { protocol: "udp" }, note: "No general playbook matches this vector. Choose the action.",
    })
  })

  it("never proposes one customer's 40 Gbit/s discard for another address", () => {
    const customer: ConfigPlaybook = {
      name: "cust_a_40g", match: { vector: "udp_flood", customer_id: "cust_a", min_bps: 40_000_000_000 },
      steps: [{ action: "discard", ttl_seconds: 3600 }],
    }

    const prefill = playbookPrefill("udp_flood", [customer, ...playbooks], { victimIp: "198.51.100.20", dstPorts: "" })
    expect(prefill).toEqual({
      playbook: "udp_flood_police_first",
      fields: { protocol: "udp", action: "police", rateBps: "5000000", ttl: "120" },
    })
  })

  it("uses ICMPv6 for an IPv6 destination", () => {
    expect(playbookPrefill("icmp_flood", playbooks, { victimIp: "2001:db8::1", dstPorts: "" }).fields.protocol).toBe("icmpv6")
    expect(playbookPrefill("icmp_flood", playbooks, { victimIp: "192.0.2.1", dstPorts: "" }).fields.protocol).toBe("icmp")
  })

  it("leaves the action to the operator when the playbook has none a FlowSpec rule can carry", () => {
    const blackhole = playbookPrefill("syn_flood", playbooks, blank)
    expect(blackhole.fields).toEqual({ protocol: "tcp", ttl: "600" })
    expect(blackhole.note).toMatch(/syn_blackhole has no single police or discard action/)
    const none = playbookPrefill("ack_flood", playbooks, blank)
    expect(none).toEqual({ playbook: null, fields: { protocol: "tcp" }, note: "No general playbook matches this vector. Choose the action." })
    expect(playbookPrefill("unknown", [], blank).fields.protocol).toBe("any")
  })

  it("skips an observing general playbook above an enforced one", () => {
    const observing: ConfigPlaybook = {
      name: "udp_observe_discard", mode: "observe",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 600 }],
    }

    expect(playbookPrefill("udp_flood", [observing, ...playbooks], blank)).toEqual({
      playbook: "udp_flood_police_first",
      fields: { protocol: "udp", action: "police", rateBps: "5000000", ttl: "120" },
    })
  })

  it("prefills no action or TTL and explains when only an observing playbook matches", () => {
    const observing: ConfigPlaybook = {
      name: "udp_observe_discard", mode: "observe",
      match: { vector: "udp_flood" },
      steps: [{ action: "discard", ttl_seconds: 600 }],
    }

    expect(playbookPrefill("udp_flood", [observing], blank)).toEqual({
      playbook: null,
      fields: { protocol: "udp" },
      note: "Only observing playbooks match this vector; they install no rules. Choose the action.",
    })
  })
})
