import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { ExtendLifetimeDialog } from "@/components/dashboard/extend-lifetime-dialog"
import { Dialog } from "@/components/ui/dialog"
import { FENCE_LOST_MESSAGE, STANDBY_MESSAGE, type Mitigation } from "@/lib/api"
import { formatTimestamp } from "@/lib/format"
import { deferred, failure, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const now = Date.now()

const mitigation: Mitigation = {
  mitigation_id: "rule-1", scope_hash: "scope", status: "active", customer_id: "owner", service_id: null,
  pop: "test-pop", victim_ip: "2001:db8:1234::/48", vector: "udp_flood", action_type: "police", rate_bps: 1048576,
  dst_prefix: "2001:db8:1234::/48", protocol: 17, dst_ports: [53], src_ports: [123],
  created_at: new Date(now - 60000).toISOString(), updated_at: new Date(now - 60000).toISOString(),
  expires_at: new Date(now + 120000).toISOString(), withdrawn_at: null,
  triggering_event_id: "event-1", last_event_id: "event-1", reason: "detector reason", acknowledged_at: null,
  acknowledged_by: null, origin_mode: "enforced",
}

function setup(role: "viewer" | "operator" = "operator", fields: Partial<Mitigation> = {}, mode = "enforced", minimum = 30) {
  signIn(controller, "credentials", operatorResponse(role))
  controller.route("GET", "/v1/config/settings", () => json({ settings: {
    pop: "test-pop", mode, timers: { min_ttl_seconds: minimum, max_ttl_seconds: 1800 },
  }, loaded_at: new Date(now).toISOString() }))
  const onUpdated = vi.fn(async () => {})
  const view = renderApp(<Dialog><ExtendLifetimeDialog mitigation={{ ...mitigation, ...fields }} now={now} onUpdated={onUpdated} /></Dialog>)

  return { ...view, onUpdated }
}

async function open() {
  fireEvent.click(await screen.findByRole("button", { name: "Extend lifetime" }))
  await screen.findByRole("dialog")
}

describe("operator lifetime extension", () => {
  it("allows a source-only rule up to its scope ceiling", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {
      pop: "test-pop", mode: "enforced",
      timers: { min_ttl_seconds: 30, max_ttl_seconds: 1800 },
      bgp: { vpn_scopes: { TRANSIT: {
        family: "ipv4", rd: "64500:40", route_targets: ["64500:777"],
        allow_source_only: true, min_source_prefix_length: 24,
        max_source_only_ttl_seconds: 60, max_source_only_active: 10,
      } } },
    }, loaded_at: new Date(now).toISOString() }))
    renderApp(<ExtendLifetimeDialog mitigation={{
      ...mitigation,
      customer_id: null,
      victim_ip: "any",
      dst_prefix: "",
      src_prefix: "198.51.100.0/24",
      vpn_scope: { name: "TRANSIT", identity: { family: "ipv4", rd: "64500:40" }, route_targets: ["64500:777"] },
    }} now={now} onUpdated={vi.fn(async () => {})} />)
    fireEvent.click(await screen.findByRole("button", { name: "Extend lifetime" }))
    expect(await screen.findByLabelText("Remaining lifetime (seconds)")).toHaveAttribute("max", "60")
  })

  it.each([null, 3600])("rejects a source-only rule at the limit of its scope (limit for all rules: %s)", async (limit) => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {
      pop: "test-pop", mode: "enforced",
      timers: { min_ttl_seconds: 30, max_ttl_seconds: 1800 },
      guardrails: { max_lifetime_seconds: limit },
      bgp: { vpn_scopes: { TRANSIT: {
        family: "ipv4", rd: "64500:40", route_targets: ["64500:777"],
        allow_source_only: true, min_source_prefix_length: 24,
        max_source_only_ttl_seconds: 600, max_source_only_active: 10,
      } } },
    }, loaded_at: new Date(now).toISOString() }))
    renderApp(<ExtendLifetimeDialog mitigation={{
      ...mitigation,
      customer_id: null,
      victim_ip: "any",
      dst_prefix: "",
      src_prefix: "198.51.100.0/24",
      vpn_scope: { name: "TRANSIT", identity: { family: "ipv4", rd: "64500:40" }, route_targets: ["64500:777"] },
      created_at: new Date(now - 300_000).toISOString(),
      expires_at: new Date(now + 300_000).toISOString(),
    }} now={now} onUpdated={vi.fn(async () => {})} />)
    expect(await screen.findByText("This rule has reached its lifetime limit.")).toBeVisible()
    expect(screen.getByRole("button", { name: "Extend lifetime" })).toHaveAttribute("aria-disabled", "true")
  })

  it("rejects a source-only rule whose VPN scope has no policy", async () => {
    setup("operator", {
      customer_id: null,
      victim_ip: "any",
      dst_prefix: "",
      src_prefix: "198.51.100.0/24",
      vpn_scope: { name: "TRANSIT", identity: { family: "ipv4", rd: "64500:40" }, route_targets: ["64500:777"] },
    })
    const button = await screen.findByRole("button", { name: "Extend lifetime" })
    expect(button).toHaveAttribute("aria-disabled", "true")
    expect(button).toHaveAccessibleDescription("This rule's VPN scope has no source-only policy.")
    expect(screen.getByText("This rule's VPN scope has no source-only policy.")).toBeVisible()
  })

  it("previews exact target and expiry, requires a reason and confirms the bounded remaining lifetime", async () => {
    const response = deferred<Response>()
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => response.promise)
    const { onUpdated: refresh } = setup()
    await open()
    expect(screen.getByText(/2001:db8:1234::\/48.*source-port 123.*rate-limit/)).toBeVisible()
    expect(screen.getByText("1048576 bps")).toBeVisible()
    expect(screen.getByText("Ends")).toBeVisible()
    expect(screen.getByText("Would end")).toBeVisible()
    const confirm = screen.getByRole("button", { name: "Extend" })
    expect(confirm).toBeDisabled()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "attack continues" } })
    fireEvent.change(screen.getByLabelText("Remaining lifetime (seconds)"), { target: { value: "1801" } })
    expect(confirm).toBeDisabled()
    fireEvent.change(screen.getByLabelText("Remaining lifetime (seconds)"), { target: { value: "600" } })
    fireEvent.click(confirm)
    fireEvent.click(confirm)
    await waitFor(() => expect(controller.calls("POST", "/v1/mitigations/rule-1/extend")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations/rule-1/extend")[0].body!)).toEqual({ ttl_seconds: 600, reason: "attack continues" })
    const extendedUntil = new Date(now + 600000).toISOString()
    response.resolve(json({ extended: true, previous_expires_at: mitigation.expires_at, mitigation: { ...mitigation, expires_at: extendedUntil } }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(refresh).toHaveBeenCalledOnce()
    expect(await screen.findByText(`The rule was extended to ${formatTimestamp(extendedUntil)}`)).toBeVisible()
  })

  it("keeps the extension open on Escape and outside press until the request finishes", async () => {
    const response = deferred<Response>()
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => response.promise)
    setup()
    await open()
    const dialog = screen.getByRole("dialog")
    const backdrop = document.querySelector('[data-slot="dialog-overlay"]')
    expect(backdrop).toBeVisible()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/mitigations/rule-1/extend")).toHaveLength(1))
    fireEvent.pointerDown(backdrop!, { button: 0, pointerType: "mouse" })
    fireEvent.mouseDown(backdrop!)
    fireEvent.click(backdrop!)
    expect(screen.getByRole("dialog")).toBe(dialog)
    fireEvent.keyDown(dialog, { key: "Escape" })
    expect(screen.getByRole("dialog")).toBe(dialog)
    response.resolve(json({ extended: true, previous_expires_at: mitigation.expires_at, mitigation }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })

  it("shows an explicit unchanged horizon and no-op confirmation", async () => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => json({ extended: false, previous_expires_at: mitigation.expires_at, mitigation }))
    setup()
    await open()
    fireEvent.change(screen.getByLabelText("Remaining lifetime (seconds)"), { target: { value: "30" } })
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "check horizon" } })
    expect(screen.getByText("Would end (unchanged)")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Check again" }))
    expect(await screen.findByText("The rule already lasts that long. Nothing was changed.")).toBeVisible()
  })

  it("treats an unavailable result as ambiguous and refreshes before retry", async () => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => failure(503))
    const { onUpdated: refresh } = setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/may be saved|Nobody knows/)
    expect(refresh).toHaveBeenCalledOnce()
    expect(screen.getByRole("dialog")).toBeVisible()
  })

  it("treats a proxy timeout as an unknown outcome", async () => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => failure(504))
    const { onUpdated: refresh } = setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Nobody knows whether the rule was extended")
    expect(refresh).toHaveBeenCalledOnce()
  })

  it.each([["empty", ""], ["empty object", "{}"]])("treats an incomplete %s response as an unknown outcome", async (_label, body) => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => new Response(body, { status: 200 }))
    const { onUpdated: refresh } = setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Nobody knows whether the rule was extended")
    expect(alert).not.toHaveTextContent(/API error|Cannot read/)
    expect(refresh).toHaveBeenCalledOnce()
  })

  it("retains a precise safety refusal without suggesting a committed update", async () => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => json({ code: "src_prefix_not_allowed", error: "source prefix matching is disabled" }, 422))
    setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    expect(await screen.findByRole("alert")).toHaveTextContent("source prefix matching is disabled")
    expect(screen.getByRole("alert")).not.toHaveTextContent(/may be saved|Nobody knows/)
  })

  it("retains an open dialog and refusal when the mitigation expires during a request", async () => {
    const response = deferred<Response>()
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => response.promise)
    const view = setup()

    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/mitigations/rule-1/extend")).toHaveLength(1))
    view.rerender(<Dialog><ExtendLifetimeDialog mitigation={mitigation} now={Date.parse(mitigation.expires_at) + 1} onUpdated={view.onUpdated} /></Dialog>)
    expect(screen.getByRole("dialog")).toBeVisible()
    expect(screen.getByRole("status")).toHaveTextContent("This rule's end time has passed.")
    response.resolve(json({ code: "conflict_lifetime_state", error: "mitigation has expired" }, 409))
    expect(await screen.findByRole("alert")).toHaveTextContent("mitigation has expired")
    expect(screen.getByRole("dialog")).toBeVisible()
    const confirm = screen.getByRole("button", { name: "Extend" })
    expect(confirm).toBeDisabled()
    fireEvent.click(confirm)
    fireEvent.submit(screen.getByLabelText("Reason for extending").closest("form")!)
    expect(controller.calls("POST", "/v1/mitigations/rule-1/extend")).toHaveLength(1)
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.getByRole("button", { name: "Extend lifetime" })).toHaveAccessibleDescription("This rule's end time has passed.")
  })

  it("retains an uncertain update warning when error refresh discovers withdrawal", async () => {
    const response = deferred<Response>()
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => response.promise)
    const view = setup()
    view.onUpdated.mockImplementation(async () => {
      view.rerender(<Dialog><ExtendLifetimeDialog mitigation={{ ...mitigation, status: "withdrawn", withdrawn_at: new Date(now).toISOString() }} now={now} onUpdated={view.onUpdated} /></Dialog>)
    })

    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/mitigations/rule-1/extend")).toHaveLength(1))
    response.resolve(failure(503))
    expect(await screen.findByRole("alert")).toHaveTextContent(/may be saved|Nobody knows/)
    expect(view.onUpdated).toHaveBeenCalledOnce()
    expect(screen.getByRole("dialog")).toBeVisible()
    expect(screen.getByRole("status")).toHaveTextContent("This rule has already ended.")
    expect(screen.queryByRole("button", { name: "Extend lifetime" })).not.toBeInTheDocument()
    const confirm = screen.getByRole("button", { name: "Extend" })
    expect(confirm).toBeDisabled()
    fireEvent.click(confirm)
    fireEvent.submit(screen.getByLabelText("Reason for extending").closest("form")!)
    expect(controller.calls("POST", "/v1/mitigations/rule-1/extend")).toHaveLength(1)
    expect(screen.getByRole("alert")).toHaveTextContent(/may be saved|Nobody knows/)
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.queryByRole("button", { name: "Extend lifetime" })).not.toBeInTheDocument()
  })

  it.each([
    ["standby", 503, STANDBY_MESSAGE],
    ["fence_lost", 503, FENCE_LOST_MESSAGE],
    ["rate_limited", 429, "Too many requests. Retry after 7 seconds."],
    ["quota_exceeded", 422, "quota exceeded: active (8/8)"],
  ] as const)("shows the coded %s failure without suggesting an uncertain save", async (code, status, text) => {
    const body = code === "rate_limited"
      ? { code, error: "rate_limited", retry_after_seconds: 7 }
      : { code, error: text }

    controller.route("POST", "/v1/mitigations/rule-1/extend", () => json(body, status))
    setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent(text)
    expect(alert).not.toHaveTextContent(/may be saved|Nobody knows/)
  })

  it.each([
    ["missing code", { error: "quota exceeded: active (8/8)" }, 422],
    ["wrong refusal code", { code: "internal_error", error: "quota exceeded: active (8/8)" }, 422],
    ["missing standby code", { error: STANDBY_MESSAGE }, 503],
    ["wrong standby code", { code: "storage_unavailable", error: STANDBY_MESSAGE }, 503],
  ] as const)("treats a response with %s as an uncertain update", async (_label, body, status) => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => json(body, status))
    setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    expect(await screen.findByRole("alert")).toHaveTextContent(/may be saved|Nobody knows/)
  })

  it.each([
    ["mutation_outcome_unknown", 500, "Nobody knows whether the rule was extended"],
    ["internal_error", 500, /may be saved|Nobody knows/],
    ["no code", 500, /may be saved|Nobody knows/],
  ] as const)("classifies %s as %s", async (code, status, text) => {
    controller.route("POST", "/v1/mitigations/rule-1/extend", () => json(code === "no code" ? { error: "lost" } : { code, error: "lost" }, status))
    setup()
    await open()
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "ongoing" } })
    fireEvent.click(screen.getByRole("button", { name: "Extend" }))
    expect(await screen.findByRole("alert")).toHaveTextContent(text)
  })

  it("uses timer bounds and ignores guardrail bounds", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {
      pop: "test-pop", mode: "enforced",
      timers: { min_ttl_seconds: 120, max_ttl_seconds: 600 },
      guardrails: { min_ttl_seconds: 30, max_ttl_seconds: 1800 },
    }, loaded_at: new Date(now).toISOString() }))
    renderApp(<ExtendLifetimeDialog mitigation={mitigation} now={now} onUpdated={vi.fn(async () => {})} />)
    await open()
    const ttl = screen.getByLabelText("Remaining lifetime (seconds)")
    expect(ttl).toHaveAttribute("min", "120")
    expect(ttl).toHaveAttribute("max", "600")
    fireEvent.change(ttl, { target: { value: "60" } })
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "check" } })
    expect(screen.getByRole("button", { name: "Check again" })).toBeDisabled()
  })

  it("disables extension when timer bounds are missing", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {
      pop: "test-pop", mode: "enforced",
      guardrails: { min_ttl_seconds: 30, max_ttl_seconds: 1800 },
    }, loaded_at: new Date(now).toISOString() }))
    renderApp(<ExtendLifetimeDialog mitigation={mitigation} now={now} onUpdated={vi.fn(async () => {})} />)
    await waitFor(() => expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(1))
    expect(await screen.findByRole("button", { name: "Extend lifetime" })).toHaveAccessibleDescription("No valid lifetime range is available.")
  })

  it("offers positive remaining lifetime when the general policy minimum is zero", async () => {
    setup("operator", {}, "enforced", 0)
    await open()
    const ttl = screen.getByLabelText("Remaining lifetime (seconds)")
    expect(ttl).toHaveAttribute("min", "1")
    fireEvent.change(ttl, { target: { value: "1" } })
    fireEvent.change(screen.getByLabelText("Reason for extending"), { target: { value: "check" } })
    expect(screen.getByRole("button", { name: "Check again" })).toBeEnabled()
    fireEvent.change(ttl, { target: { value: "0" } })
    expect(screen.getByRole("button", { name: "Check again" })).toBeDisabled()
    fireEvent.change(ttl, { target: { value: "" } })
    expect(ttl).toHaveValue(null)
    expect(screen.getByRole("button", { name: "Check again" })).toBeDisabled()
  })

  it("shows the specific reason when an open rule becomes a mark action", async () => {
    const view = setup()
    await open()
    view.rerender(<Dialog><ExtendLifetimeDialog mitigation={{ ...mitigation, action_type: "mark" }} now={now} onUpdated={view.onUpdated} /></Dialog>)
    const dialog = screen.getByRole("dialog")
    expect(within(dialog).getByRole("status")).toHaveTextContent("A mark action cannot be extended.")
    expect(screen.getByRole("button", { name: "Extend" })).toBeDisabled()
  })

  it("shows the specific reason when an open rule becomes terminal", async () => {
    const view = setup()
    await open()
    view.rerender(<Dialog><ExtendLifetimeDialog mitigation={{ ...mitigation, status: "withdrawn", withdrawn_at: new Date(now).toISOString() }} now={now} onUpdated={view.onUpdated} /></Dialog>)
    expect(within(screen.getByRole("dialog")).getByRole("status")).toHaveTextContent("This rule has already ended.")
    expect(screen.queryByRole("button", { name: "Extend lifetime" })).not.toBeInTheDocument()
  })

  it.each([
    ["dry run", {}, "dry-run", "This controller is in dry run, so rules cannot be extended."],
    ["another POP", { pop: "other-pop" }, "enforced", "This rule belongs to another POP (other-pop)."],
    ["mark action", { action_type: "mark" }, "enforced", "A mark action cannot be extended."],
    ["blackhole", { action_type: "blackhole" }, "enforced", "Only drop and rate limit rules can be extended."],
    ["dry-run origin", { origin_mode: "dry-run" }, "enforced", "This rule was created in dry run."],
    ["elapsed deadline", { expires_at: new Date(now).toISOString() }, "enforced", "This rule's end time has passed."],
    ["invalid deadline", { expires_at: "not-a-date" }, "enforced", "This rule's end time cannot be read."],
    ["no customer", { customer_id: null }, "enforced", "This rule has no customer and cannot be extended."],
    ["pending status", { status: "pending" }, "enforced", "This rule is not active, so it cannot be extended."],
    ["unknown origin", { origin_mode: null }, "enforced", "Enforced mode could not be confirmed."],
  ] as const)("disables extension for %s with the reason", async (_label, fields, mode, reason) => {
    setup("operator", fields, mode)
    const button = await screen.findByRole("button", { name: "Extend lifetime" })
    button.focus()
    expect(button).toHaveFocus()
    expect(button).toHaveAttribute("aria-disabled", "true")
    expect(button).toHaveAccessibleDescription(reason)
    expect(screen.getByText(reason)).toBeVisible()
  })

  it.each([
    ["expired while dry-run", { status: "expired" }, "dry-run"],
    ["withdrawn in another POP", { status: "withdrawn", pop: "other-pop" }, "enforced"],
  ] as const)("shows no button for a terminal rule %s", async (_label, fields, mode) => {
    setup("operator", fields, mode)
    await waitFor(() => expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(1))
    expect(screen.queryByRole("button", { name: "Extend lifetime" })).not.toBeInTheDocument()
  })

  it("hides extension from a viewer", async () => {
    setup("viewer")
    await waitFor(() => expect(controller.calls("GET", "/v1/config/settings")).toHaveLength(1))
    expect(screen.queryByRole("button", { name: "Extend lifetime" })).not.toBeInTheDocument()
  })
})
