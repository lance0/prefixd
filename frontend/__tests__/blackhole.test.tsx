import { Suspense } from "react"
import { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { AddRuleForms } from "@/components/dashboard/add-rule"
import { BlackholeDialog } from "@/components/dashboard/blackhole-dialog"
import { RulesView } from "@/components/dashboard/rules-view"
import { DEFAULT_REQUEST_TIMEOUT_MS, FENCE_LOST_MESSAGE, STANDBY_MESSAGE, type Mitigation } from "@/lib/api"
import { addByHand } from "./support/list-page"
import { deferred, json, operatorResponse, renderApp, settle, signIn, timeoutWithTestClock, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const createdAt = new Date(Date.now() - 60_000).toISOString()

const blackhole: Mitigation = {
  mitigation_id: "00000000-0000-4000-8000-000000000066",
  scope_hash: "scope-blackhole",
  status: "active",
  customer_id: null,
  service_id: null,
  pop: "test-pop",
  victim_ip: "203.0.113.10",
  vector: "unknown",
  action_type: "blackhole",
  rate_bps: null,
  dst_prefix: "203.0.113.10/32",
  protocol: null,
  dst_ports: [],
  created_at: createdAt,
  updated_at: createdAt,
  expires_at: new Date(Date.now() + 600_000).toISOString(),
  withdrawn_at: null,
  withdrawal_pending: null,
  triggering_event_id: "event-1",
  last_event_id: "event-1",
  reason: "manual blackhole",
  acknowledged_at: null,
  acknowledged_by: null,
  origin_mode: "enforced",
  blackhole: { next_hop: "192.0.2.66", communities: ["64512:7", "65535:666"], large_communities: ["64512:1:2"] },
}

beforeEach(() => {
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
  vi.stubGlobal("ResizeObserver", class {
    observe = vi.fn()
    unobserve = vi.fn()
    disconnect = vi.fn()
  })
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [], total_customers: 0, total_services: 0, total_assets: 0, loaded_at: createdAt }))
  controller.route("GET", "/v1/config/settings", () => json({ settings: { pop: "test-pop", mode: "enforced", blackhole: { enabled: true, leased: false, max_ttl_seconds: 3600, upstreams: [] } }, loaded_at: createdAt }))
  controller.route("GET", "/v1/mitigations", () => json({ mitigations: [blackhole], count: 1, next_cursor: null, has_more: false }))
  controller.route("GET", `/v1/mitigations/${blackhole.mitigation_id}`, () => json(blackhole))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe("blackhole detail", () => {
  it("shows the saved route and what it asks for, not a FlowSpec rule", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    await act(async () => {
      renderApp(
        <Suspense fallback={<p>Loading...</p>}>
          <MitigationDetailPage params={Promise.resolve({ id: blackhole.mitigation_id })} />
        </Suspense>,
        { url: `/mitigations/${blackhole.mitigation_id}` },
      )
    })
    const card = await screen.findByRole("region", { name: "Blackhole route" })
    expect(card).toHaveTextContent("It asks routers to drop all traffic to 203.0.113.10, also good traffic.")
    expect(card).toHaveTextContent("nobody checks that here")
    expect(within(card).getByText("192.0.2.66")).toBeInTheDocument()
    expect(within(card).getByText("64512:7 65535:666 64512:1:2")).toBeInTheDocument()
    expect(screen.queryByRole("region", { name: "The rule in full" })).not.toBeInTheDocument()
    // Withdrawal keeps the existing confirmation.
    expect(screen.getByRole("button", { name: "Withdraw" })).toBeInTheDocument()
  })
})

describe("blackhole creation", () => {
  it.each([
    ["admin", true],
    ["operator", false],
    ["viewer", false],
  ] as const)("shows the blackhole control to %s only: %s", async (role, visible) => {
    signIn(controller, "credentials", operatorResponse(role))
    await act(async () => {
      renderApp(<RulesView />, { url: "/mitigations" })
    })
    await settle()
    await screen.findByText("203.0.113.10")
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me").length).toBeGreaterThan(0))
    await settle()
    const menu = screen.queryByRole("button", { name: "Add by hand" })
    expect(menu !== null).toBe(role !== "viewer")

    if (!menu) return
    fireEvent.click(menu)
    // An operator can add a FlowSpec rule, with no blackhole option.
    expect(await screen.findByRole("menuitem", { name: /^Custom rule/ })).toBeInTheDocument()
    expect(screen.queryByRole("menuitem", { name: /^Blackhole an address/ }) !== null).toBe(visible)
  })

  it("shows an Admin a disabled entry that says blackholes are off, links to turning them on, and can be reached with the keyboard", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { pop: "test-pop", mode: "enforced", blackhole: { enabled: false, leased: false, max_ttl_seconds: 3600, upstreams: [] } }, loaded_at: createdAt }))
    signIn(controller, "credentials", operatorResponse("admin"))
    await act(async () => {
      renderApp(<RulesView />, { url: "/mitigations" })
    })
    await settle()
    await screen.findByText("203.0.113.10")
    const menu = await screen.findByRole("button", { name: "Add by hand" })
    fireEvent.click(menu)
    const item = await screen.findByRole("menuitem", { name: /^Blackhole an address/ })
    expect(item).toHaveAttribute("aria-disabled", "true")
    expect(item).toHaveAccessibleDescription("Blackhole creation is off in prefixd.yaml.")
    expect(item).toHaveTextContent("Off in prefixd.yaml")
    const link = within(item).getByRole("link", { name: /How to turn it on/ })
    expect(link).toHaveAttribute("href", "https://github.com/lance0/prefixd/blob/main/docs/reference/configuration.md#blackhole")
    // The disabled item stays in the menu's keyboard order.
    fireEvent.keyDown(menu, { key: "ArrowDown" })
    fireEvent.keyDown(document.activeElement ?? menu, { key: "ArrowDown" })
    expect(item).toHaveFocus()
  })

  it("keeps the blackhole entry active for an Admin when the settings do not say it is off", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { pop: "test-pop", mode: "enforced" }, loaded_at: createdAt }))
    signIn(controller, "credentials", operatorResponse("admin"))
    await act(async () => {
      renderApp(<RulesView />, { url: "/mitigations" })
    })
    await settle()
    await screen.findByText("203.0.113.10")
    fireEvent.click(await screen.findByRole("button", { name: "Add by hand" }))
    const item = await screen.findByRole("menuitem", { name: /^Blackhole an address/ })
    expect(item).not.toHaveAttribute("aria-disabled")
    expect(item).toHaveTextContent("Drops everything that is sent to it")
  })

  function fill(label: RegExp, value: string) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } })
  }

  /** The first step, for 10 minutes. */
  async function describeIt(reason = "attack") {
    fill(/^Address/, "203.0.113.10")
    fireEvent.click(screen.getByRole("radio", { name: "10 minutes" }))
    fill(/^Reason/, reason)
    fireEvent.click(screen.getByRole("button", { name: "Continue" }))
    // The settings are read again first.
    await settle()
  }

  /** Both steps. */
  async function send(reason?: string) {
    await describeIt(reason)
    fill(/to confirm/, "203.0.113.10")
    fireEvent.click(screen.getByRole("button", { name: "Blackhole it" }))
  }

  it("keeps submission disabled until the typed confirmation matches exactly", async () => {
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await describeIt()
    const submit = screen.getByRole("button", { name: "Blackhole it" })
    expect(submit).toBeDisabled()
    fill(/to confirm/, "203.0.113.1")
    expect(screen.getByText("This is not 203.0.113.10.")).toBeInTheDocument()
    expect(screen.getByLabelText(/to confirm/)).toHaveAttribute("aria-invalid", "true")
    expect(submit).toBeDisabled()
    // Submitting the form (Enter) with a mismatch sends nothing.
    fireEvent.submit(submit.closest("form")!)
    fill(/to confirm/, "203.0.113.10 ")
    expect(submit).toBeDisabled()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fill(/to confirm/, "203.0.113.10")
    expect(screen.queryByText("This is not 203.0.113.10.")).not.toBeInTheDocument()
    expect(submit).toBeEnabled()
  })

  it("completes from the keyboard and posts the confirmation to the controller", async () => {
    controller.route("POST", "/v1/mitigations", () => json({ ...blackhole }, 201))
    signIn(controller, "credentials", operatorResponse("admin"))
    let router: ReturnType<typeof renderApp>["router"] | undefined
    await act(async () => {
      router = renderApp(<><RulesView /><AddRuleForms /></>, { url: "/mitigations" }).router
    })
    await addByHand(/^Blackhole an address/)
    const dialog = await screen.findByRole("dialog", { name: "Blackhole an address" })
    // Focus moves into the dialog, and every control is reachable in reading order.
    await waitFor(() => expect(within(dialog).getByLabelText(/^Address/)).toHaveFocus())
    const order = () => Array.from(dialog.querySelectorAll<HTMLElement>("input:not([aria-hidden]), button")).filter((element) => element.tabIndex >= 0).map((element) => element.getAttribute("id")?.replace(/^_r_.*/, "") || element.closest("label")?.textContent || element.textContent?.trim())
    expect(order()).toEqual(["bh-ip", "10 minutes", "30 minutes", "1 hour", "Other", "bh-reason", "Cancel", "Continue", "Close"])
    // Without providers in the settings nothing speaks of them.
    expect(dialog).not.toHaveTextContent(/provider/i)
    fill(/^Address/, "203.0.113.10")
    fill(/^Reason/, "volumetric attack")
    // Nothing chooses the end for the operator, and without it there is no next step.
    expect(within(dialog).queryAllByRole("radio", { checked: true })).toHaveLength(0)
    fireEvent.submit(within(dialog).getByLabelText(/^Address/).closest("form")!)
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Choose when it ends.")
    fireEvent.click(within(dialog).getByRole("radio", { name: "10 minutes" }))
    fireEvent.submit(within(dialog).getByLabelText(/^Address/).closest("form")!)
    // What it does is read first.
    await waitFor(() => expect(document.activeElement).toHaveTextContent(/^Your own routers are asked to drop all traffic to 203\.0\.113\.10, until .+ \(10 minutes\)\.Good traffic is lost too\./))
    expect(order()).toEqual(["bh-confirm", "Back", "Blackhole it", "Close"])
    fill(/to confirm/, "203.0.113.10")
    // Enter in the confirmation field submits the form.
    fireEvent.submit(within(dialog).getByLabelText(/to confirm/).closest("form")!)
    await waitFor(() => expect(router?.push).toHaveBeenCalledWith(`/mitigations/${blackhole.mitigation_id}`))
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations")[0].body ?? "")).toEqual({
      victim_ip: "203.0.113.10",
      confirm_victim_ip: "203.0.113.10",
      reason: "volumetric attack",
      ttl_seconds: 600,
      action: "blackhole",
    })
    await screen.findByText("Blackhole created")
  })

  it("shows the controller's refusal and keeps the dialog open", async () => {
    controller.route("POST", "/v1/mitigations", () => json({ code: "forbidden", error: "forbidden" }, 403))
    const close = vi.fn()
    renderApp(<BlackholeDialog open onOpenChange={close} />, { withoutAuth: true })
    await send()
    expect(await screen.findByRole("alert")).toHaveTextContent("forbidden")
    expect(screen.getByRole("button", { name: "Blackhole it" })).toBeEnabled()
    expect(close).not.toHaveBeenCalled()
  })

  it.each([
    ["quota_exceeded", 422, "quota exceeded: active (8/8)", "quota exceeded: active (8/8)"],
    ["packet_length_match_not_allowed", 422, "packet length matching not allowed (guardrails.allow_packet_length_match=false)", "packet length matching not allowed (guardrails.allow_packet_length_match=false)"],
    ["rate_limited", 429, "rate_limited", "Too many requests. Retry after 7 seconds."],
    ["standby", 503, "controller is in standby", STANDBY_MESSAGE],
    ["fence_lost", 503, "controller lost the fence", FENCE_LOST_MESSAGE],
  ] as const)("shows the coded %s refusal without raw JSON", async (code, status, wording, expected) => {
    const body = code === "rate_limited"
      ? { code, error: wording, retry_after_seconds: 7 }
      : { code, error: wording }

    controller.route("POST", "/v1/mitigations", () => json(body, status))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send()
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent(expected)
    expect(alert).not.toHaveTextContent("API error")
  })

  it("reads the error field without raw JSON and lets the code choose the message", async () => {
    controller.route("POST", "/v1/mitigations", () => json({
      code: "quota_exceeded",
      error: "quota exceeded: active (8/8)",
      details: { reason: "submitted value 203.0.113.10" },
      echo: "submitted value 203.0.113.10",
    }, 422))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send()
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("quota exceeded: active (8/8)")
    expect(alert).not.toHaveTextContent("submitted value")
    expect(alert).not.toHaveTextContent('"error"')

    cleanup()

    controller.route("POST", "/v1/mitigations", () => json({ code: "rate_limited", error: "quota exceeded: active (8/8)" }, 429))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send()
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many requests")
  })

  it.each<[string, () => Response]>([
    ["mutation_outcome_unknown", () => json({ code: "mutation_outcome_unknown", error: "commit reply lost" }, 500)],
    ["internal_error", () => json({ code: "internal_error", error: "commit reply lost" }, 500)],
    ["a 500 without a code", () => json({ error: "commit reply lost" }, 500)],
    ["a refusal code with another status", () => json({ code: "standby", error: "commit reply lost" }, 500)],
    ["an HTML 503", () => new Response("<html><body>Service Unavailable</body></html>", { status: 503, headers: { "content-type": "text/html" } })],
    ["a 422 with an unreadable body", () => new Response("{", { status: 422, headers: { "content-type": "application/json" } })],
  ])("does not offer to send again after %s", async (_, answer) => {
    controller.route("POST", "/v1/mitigations", answer)
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send()
    expect(await screen.findByRole("alert")).toHaveTextContent("Nobody knows whether this was saved.")
    expect(screen.queryByRole("button", { name: "Blackhole it" })).not.toBeInTheDocument()
    fireEvent.submit(screen.getByRole("dialog").querySelector("form")!)
    await settle()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
  })

  it("asks for everything again after Back and Cancel", async () => {
    const { rerender } = renderApp(<BlackholeDialog open onOpenChange={() => {}} />, { withoutAuth: true })
    await describeIt()
    fill(/to confirm/, "203.0.113.10")
    fireEvent.click(screen.getByRole("button", { name: "Back" }))
    // Going back keeps the first step, not the confirmation.
    expect(screen.getByLabelText(/^Address/)).toHaveValue("203.0.113.10")
    fireEvent.click(screen.getByRole("button", { name: "Continue" }))
    await settle()
    expect(screen.getByLabelText(/to confirm/)).toHaveValue("")
    fireEvent.click(screen.getByRole("button", { name: "Back" }))
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    rerender(<BlackholeDialog open onOpenChange={() => {}} />)
    expect(screen.getByLabelText(/^Address/)).toHaveValue("")
    expect(screen.queryAllByRole("radio", { checked: true })).toHaveLength(0)
  })

  it("closes on Escape without sending", async () => {
    const close = vi.fn()
    renderApp(<BlackholeDialog open onOpenChange={close} />, { withoutAuth: true })
    fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" })
    await waitFor(() => expect(close).toHaveBeenCalledWith(false))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("treats the proxy's upstream_unreachable 502 as an unknown outcome", async () => {
    controller.route("POST", "/v1/mitigations", () => json({
      code: "upstream_unreachable", error: "Failed to connect to backend",
    }, 502))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send("volumetric attack")
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Nobody knows whether this was saved.")
    expect(alert).not.toHaveTextContent("Failed to connect")
  })

  it.each([502, 504])("reports HTTP %i on create as unknown", async (status) => {
    controller.route("POST", "/v1/mitigations", () => new Response("gateway error", { status }))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send("volumetric attack")
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Nobody knows whether this was saved.")
    expect(alert).not.toHaveTextContent(/API error/)
  })

  it.each([["empty", ""], ["empty object", "{}"]])("reports an incomplete %s create response as unknown", async (_label, body) => {
    controller.route("POST", "/v1/mitigations", () => new Response(body, { status: 200 }))
    renderApp(<BlackholeDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await send("volumetric attack")
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("Nobody knows whether this was saved.")
    expect(alert).not.toHaveTextContent(/API error|Cannot read/)
  })

  it("reports an unanswered create as an unknown outcome and lets the operator close the dialog", async () => {
    vi.useFakeTimers()
    const timeout = timeoutWithTestClock()
    const pending = deferred<Response>()
    controller.route("POST", "/v1/mitigations", () => pending.promise)
    const close = vi.fn()

    try {
      renderApp(<BlackholeDialog open onOpenChange={close} />, { withoutAuth: true })
      await send("volumetric attack")
      await act(async () => {})
      expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
      expect(screen.getByRole("button", { name: "Back" })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(DEFAULT_REQUEST_TIMEOUT_MS))
      const alert = screen.getByRole("alert")
      expect(alert).toHaveTextContent("Nobody knows whether this was saved.")
      expect(alert).not.toHaveTextContent(/Failed to create|failed/i)
      // Nothing here can send it a second time.
      expect(screen.queryByRole("button", { name: "Blackhole it" })).not.toBeInTheDocument()
      fireEvent.click(screen.getAllByRole("button", { name: "Close" })[0])
      expect(close).toHaveBeenCalledWith(false)
    } finally {
      timeout.mockRestore()
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })
})
