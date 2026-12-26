import { useRef, useState, type ReactNode } from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import { WithdrawConfirmDialog, WithdrawnRule } from "@/components/dashboard/withdraw-confirm-dialog"
import type { Event, Mitigation } from "@/lib/api"
import { deferred, failure, json, renderApp, settle, useFakeController } from "./support/fake-controller"

type TriggerState = "present" | "removed" | "disabled"

interface HarnessProps {
  onConfirm: (reason: string) => Promise<boolean>
  onClose?: () => void
  trigger?: TriggerState
  error?: string
  errorDetail?: string
  submitLabel?: string
  children?: ReactNode
}

function Harness({ onConfirm, onClose, trigger = "present", ...rest }: HarnessProps) {
  const [open, setOpen] = useState(false)
  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const fallback = useRef<HTMLHeadingElement | null>(null)

  return <>
    <h1 ref={fallback} tabIndex={-1}>Fallback</h1>
    {trigger !== "removed" && <button type="button" ref={triggerRef} disabled={trigger === "disabled"} onClick={() => setOpen(true)}>Open</button>}
    <WithdrawConfirmDialog
      open={open}
      onClose={() => { onClose?.(); setOpen(false) }}
      title="Withdraw the rule for 203.0.113.10?"
      description="Request withdrawal for 203.0.113.10/32."
      reasonPlaceholder="e.g., Attack subsided"
      pendingStatus="Waiting for the controller..."
      onConfirm={onConfirm}
      trigger={triggerRef}
      fallback={fallback}
      {...rest}
    />
  </>
}

function setup(props: HarnessProps) {
  const view = render(<Harness {...props} />)

  return { ...view, rerender: (next: Partial<HarnessProps>) => view.rerender(<Harness {...props} {...next} />) }
}

async function open() {
  fireEvent.click(screen.getByRole("button", { name: "Open" }))

  return screen.findByRole("alertdialog", { name: "Withdraw the rule for 203.0.113.10?" })
}

function reason(dialog: HTMLElement) {
  return within(dialog).getByLabelText("Withdrawal reason")
}

function escape() {
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })
}

async function closed() {
  await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
}

describe("WithdrawConfirmDialog", () => {
  it("starts in the reason", async () => {
    setup({ onConfirm: vi.fn() })
    const dialog = await open()
    await waitFor(() => expect(reason(dialog)).toHaveFocus())
  })

  it("sends one confirmation and cannot be dismissed while it is pending", async () => {
    const pending = deferred<boolean>()
    const onConfirm = vi.fn(() => pending.promise)
    const onClose = vi.fn()

    setup({ onConfirm, onClose })
    const dialog = await open()

    fireEvent.change(reason(dialog), { target: { value: "Attack subsided" } })
    const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })

    fireEvent.click(submit)
    fireEvent.click(submit)
    expect(onConfirm).toHaveBeenCalledTimes(1)
    expect(onConfirm).toHaveBeenCalledWith("Attack subsided")
    expect(within(dialog).getByRole("button", { name: "Withdrawing…" })).toHaveAttribute("aria-disabled", "true")
    expect(within(dialog).getByRole("button", { name: "Keep rule" })).toBeDisabled()
    expect(reason(dialog)).toBeDisabled()
    expect(within(dialog).getByRole("status")).toHaveTextContent("Waiting for the controller...")

    escape()
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep rule" }))
    await act(async () => {})
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByRole("alertdialog")).toBeInTheDocument()

    await act(async () => pending.resolve(true))
    await closed()
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it.each([
    ["resolves false", () => Promise.resolve(false)],
    ["rejects", () => Promise.reject(new Error("network down"))],
  ])("stays open, keeps the reason and re-enables when the confirmation %s", async (_, outcome) => {
    const onConfirm = vi.fn(outcome)
    const onClose = vi.fn()

    setup({ onConfirm, onClose })
    const dialog = await open()

    fireEvent.change(reason(dialog), { target: { value: "False positive" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Withdraw rule" })).toBeEnabled())
    expect(screen.getByRole("alertdialog")).toBeInTheDocument()
    expect(onClose).not.toHaveBeenCalled()
    expect(reason(dialog)).toHaveValue("False positive")
    expect(reason(dialog)).toBeEnabled()
    expect(within(dialog).getByRole("button", { name: "Keep rule" })).toBeEnabled()
    expect(within(dialog).getByRole("status")).toHaveTextContent("")
  })

  it("closes once on completion, clears the reason and moves focus to the fallback", async () => {
    const onClose = vi.fn()

    setup({ onConfirm: () => Promise.resolve(true), onClose })
    let dialog = await open()

    fireEvent.change(reason(dialog), { target: { value: "Attack subsided" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw rule" }))
    await closed()
    expect(onClose).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(screen.getByRole("heading", { name: "Fallback" })).toHaveFocus())

    // A completed withdrawal does not carry over: the next open starts empty
    // and Cancel returns focus to the opener again.
    dialog = await open()
    expect(reason(dialog)).toHaveValue("")
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep rule" }))
    await closed()
    await waitFor(() => expect(screen.getByRole("button", { name: "Open" })).toHaveFocus())
  })

  it.each([
    ["Keep rule", (dialog: HTMLElement) => fireEvent.click(within(dialog).getByRole("button", { name: "Keep rule" }))],
    ["Escape", () => escape()],
  ])("returns focus to the opener after %s", async (_, dismiss) => {
    const onClose = vi.fn()

    setup({ onConfirm: vi.fn(), onClose })
    const dialog = await open()

    dismiss(dialog)
    await closed()
    expect(onClose).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(screen.getByRole("button", { name: "Open" })).toHaveFocus())
  })

  it.each(["removed", "disabled"] as const)("moves focus to the fallback when the opener is %s", async (state) => {
    const view = setup({ onConfirm: vi.fn() })
    const dialog = await open()

    view.rerender({ trigger: state })
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep rule" }))
    await closed()
    await waitFor(() => expect(screen.getByRole("heading", { name: "Fallback" })).toHaveFocus())
  })

  it("announces errors as an alert and renders the submit label and extra content", async () => {
    setup({
      onConfirm: vi.fn(),
      error: "Withdrawal failed.",
      errorDetail: "2 of 3 rules were not withdrawn.",
      submitLabel: "Withdraw 3",
      children: <p>Per-rule results</p>,
    })
    const dialog = await open()
    const alert = within(dialog).getByRole("alert")

    expect(alert).toHaveTextContent("Withdrawal failed.")
    expect(alert).toHaveTextContent("2 of 3 rules were not withdrawn.")
    expect(within(dialog).getByRole("status")).toHaveTextContent("")
    expect(within(dialog).getByText("Per-rule results")).toBeInTheDocument()
    expect(reason(dialog)).toHaveAttribute("placeholder", "e.g., Attack subsided")
    fireEvent.change(reason(dialog), { target: { value: "Retry" } })
    expect(within(dialog).getByRole("button", { name: "Withdraw 3" })).toBeEnabled()
  })

  it("requires a reason and sends it trimmed", async () => {
    const onConfirm = vi.fn(() => Promise.resolve(true))

    setup({ onConfirm })
    const dialog = await open()
    const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })

    expect(reason(dialog)).toBeRequired()
    expect(submit).toBeDisabled()

    for (const blank of [" ", "\t\n  "]) {
      fireEvent.change(reason(dialog), { target: { value: blank } })
      expect(submit).toBeDisabled()
      fireEvent.click(submit)
    }

    expect(onConfirm).not.toHaveBeenCalled()

    fireEvent.change(reason(dialog), { target: { value: "  Attack subsided  " } })
    fireEvent.click(submit)
    expect(onConfirm).toHaveBeenCalledWith("Attack subsided")
    await closed()
  })

  it("counts UTF-8 bytes against the API's 1,024-byte limit", async () => {
    const onConfirm = vi.fn(() => Promise.resolve(true))

    setup({ onConfirm })
    const dialog = await open()
    const submit = within(dialog).getByRole("button", { name: "Withdraw rule" })

    // 512 two-byte characters fill the limit exactly; one more passes a
    // 1,024-character check but not the API's byte check.
    // Surrounding whitespace is trimmed before sending, so it does not count.
    fireEvent.change(reason(dialog), { target: { value: `  ${"é".repeat(512)}  ` } })
    expect(within(dialog).getByText("1024 / 1024 bytes")).toBeInTheDocument()
    expect(submit).toBeEnabled()

    fireEvent.change(reason(dialog), { target: { value: "é".repeat(513) } })
    expect(within(dialog).getByText("1026 / 1024 bytes (over limit)")).toBeInTheDocument()
    expect(reason(dialog)).toHaveAttribute("aria-invalid", "true")
    expect(submit).toBeDisabled()
    fireEvent.click(submit)
    expect(onConfirm).not.toHaveBeenCalled()
  })
})

describe("what a withdrawal does", () => {
  const controller = useFakeController()
  const now = Date.now()

  const report: Event = {
    event_id: "event-1", external_event_id: null, pop: "iad1", action: "ban", source: "fastnetmon",
    event_timestamp: new Date(now - 60_500).toISOString(), ingested_at: new Date(now - 60_500).toISOString(),
    victim_ip: "203.0.113.10", vector: "udp_flood", protocol: 17, bps: 2_400_000_000, pps: null, top_dst_ports_json: "[53]", confidence: 0.9,
  }

  const rule: Mitigation = {
    mitigation_id: "rule-1", scope_hash: "scope", status: "active", customer_id: null, service_id: null, pop: "test",
    victim_ip: "203.0.113.10", vector: "udp_flood", action_type: "police", rate_bps: 50_000_000, dst_prefix: "203.0.113.10/32",
    protocol: 17, dst_ports: [53], created_at: report.ingested_at, updated_at: report.ingested_at,
    expires_at: new Date(now + 13.5 * 60_000).toISOString(), withdrawn_at: null, triggering_event_id: "event-1", last_event_id: "event-1",
    reason: "", acknowledged_at: null, acknowledged_by: null,
  }

  async function text(events: Event[], shown: Mitigation = rule) {
    controller.route("GET", "/v1/events", () => json({ events, count: events.length, next_cursor: null, has_more: false }))
    const { container } = renderApp(<WithdrawnRule rule={shown} />, { withoutAuth: true })
    await settle()

    return container.textContent?.replaceAll("\u00a0", " ")
  }

  it("names the rule, the last report and its size, and when the rule ends by itself", async () => {
    const said = await text([report])
    expect(said).toContain("prefixd stops asking routers to do this: Limit UDP port 53 to 50 Mbps.")
    expect(said).toContain("The attack was last reported 1 minute ago at 2.4 Gbps, so expect that traffic again.")
    expect(said).toContain("The rule may still be active on the router until the deletion is confirmed.")
    expect(said).toContain("Left alone, it ends in 13 min.")
  })

  it.each([
    ["its last report is not loaded", [{ ...report, event_id: "other" }]],
    ["its last report is an unban", [{ ...report, action: "unban" as const }]],
  ])("claims no report when %s", async (_, events) => {
    const said = await text(events)
    expect(said).toContain("If the attack goes on, expect that traffic again.")
    expect(said).not.toContain("last reported")
  })

  const AGAIN = "A new report can add a rule for this address again. To prevent that, an admin can first protect the address or pause automation."
  const owned = { ...rule, customer_id: "cust_a" }
  const entry = (prefix: string) => ({ prefix, reason: null, added_by: "alice", added_at: report.ingested_at, expires_at: null })

  /** `null` answers with an error, so that the state is not known. */
  function serve(automation: string | null, protectedPrefixes: string[] | null) {
    controller.route("GET", "/v1/health/detail", () => automation ? json({ status: "healthy", pop: "test", bgp_sessions: {}, gobgp: { status: "connected" }, automation: { state: automation } }) : failure(503))
    controller.route("GET", "/v1/safelist", () => protectedPrefixes ? json(protectedPrefixes.map(entry)) : failure(503))
  }

  it.each<[string, Partial<Mitigation>, string]>([
    ["a rule of a detector", {}, AGAIN],
    ["a rule added by hand", { triggering_event_id: "manual", last_event_id: "manual" }, AGAIN],
    ["a network that is protected in part", { victim_ip: "203.0.113.0/24", dst_prefix: "203.0.113.0/24" }, AGAIN.replace("this address", "this network").replace("the address", "the network")],
  ])("says that a new report can add a rule again after %s", async (_, change, sentence) => {
    serve("active", ["198.51.100.0/24", "203.0.113.200/32"])
    expect(await text([report], { ...owned, ...change })).toContain(sentence)
  })

  it.each<[string, string | null, string[] | null, Partial<Mitigation>]>([
    ["the address is protected", "active", ["203.0.113.0/24"], {}],
    ["automation is paused", "paused", [], {}],
    ["the state of automation is unknown", "unknown", [], {}],
    ["health cannot be read", null, [], {}],
    ["the protected addresses cannot be read", "active", null, {}],
    ["no customer has the address", "active", [], { customer_id: null }],
    ["the rule has no destination", "active", [], { victim_ip: "any", dst_prefix: "", src_prefix: "198.51.100.0/24" }],
    ["the rule is of another location", "active", [], { pop: "other" }],
  ])("claims no new rule when %s", async (_, automation, protectedPrefixes, change) => {
    serve(automation, protectedPrefixes)
    const said = await text([report], { ...owned, ...change })
    expect(controller.calls("GET", "/v1/safelist")).not.toHaveLength(0)
    expect(controller.calls("GET", "/v1/health/detail")).not.toHaveLength(0)
    expect(said).not.toContain("A new report")
  })

  it("says nothing about an end that has passed", async () => {
    expect(await text([], { ...rule, expires_at: new Date(now - 1000).toISOString() })).not.toContain("Left alone")
  })
})
