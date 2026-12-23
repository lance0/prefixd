import { choose } from "./support/native-select"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { ScrubbersContent } from "@/components/dashboard/scrubbers-content"
import { createDiversion, REQUEST_OUTCOME_UNKNOWN_MESSAGE, previewDiversion, type DiversionPreview, type PeerExport, type DiversionRequest, type ScrubberDiversion, type ScrubberProfiles } from "@/lib/api"
import type { OperatorRole } from "@/lib/auth"
import { deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

function result(dryRun = false): DiversionPreview {
  return {
    candidate: {
      id: "operation-1", pop: "iad1", profile: { id: "a", revision: "v1" },
      rule: { nlri: { dst_prefix: "203.0.113.20/32", src_prefix: "198.51.100.0/24", protocol: 6, dst_ports: [443] }, target: "192.0.2.99", owner: "profile-owner", revision: 1 },
      expires_at: "2030-01-01T00:00:00Z", status: dryRun ? "simulated" : "pending", dry_run: dryRun, withdrawal_reason: null, last_error: null,
    },
    confirmation: "exact-full-match-and-target-v1", readiness: { armed: !dryRun, ready: !dryRun, observed_at: null, latch_reason: null },
    evidence: "Preview only; no reservation or speaker mutation. Withdrawal returns traffic to ordinary routing.",
  }
}

const active = { ...result().candidate, status: "active" as const }

function committed(peer_address: string): PeerExport {
  return { peer_address, disposition: "committed", reason: "", explain_code: "", detail: "", advertised_path_id: 0 }
}

function notEstablished(peer_address: string): PeerExport {
  return { peer_address, disposition: "not_established", reason: "not_established", explain_code: "", detail: "", advertised_path_id: 0 }
}

function profiles(armed: boolean, ready: boolean): ScrubberProfiles {
  return { enabled: true, profiles: { a: { armed, ready, readiness: ready ? "ready" : "unknown", observed_at: null, latch_reason: null } }, configuration: [{ id: "a", revision: "v1", ipv4_target: "192.0.2.99", ipv6_target: null }] }
}

interface View { armed?: boolean; ready?: boolean; rows?: ScrubberDiversion[]; role?: OperatorRole; scrubbers?: () => Response }

async function render({ armed = true, ready = true, rows = [active], role = "admin", scrubbers = () => json(profiles(armed, ready)) }: View = {}) {
  signIn(controller, "credentials", operatorResponse(role))
  controller.route("GET", "/v1/scrubbers", scrubbers)
  controller.route("GET", "/v1/diversions", () => json(rows))
  renderApp(<ScrubbersContent />, { url: "/scrubbers" })
  await settle()
}

function mutations() {
  return controller.requests.filter(request => request.method !== "GET")
}

async function openWithdraw() {
  fireEvent.click(await screen.findByRole("button", { name: "Withdraw 203.0.113.20/32" }))

  return screen.findByRole("alertdialog", { name: "Withdraw the diversion of 203.0.113.20/32?" })
}

async function setup(dryRun = false, routingScope?: string) {
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/scrubbers", () => {
    const configured = profiles(!dryRun, !dryRun)

    if (routingScope) configured.configuration[0].scope = routingScope

    return json(configured)
  })
  controller.route("GET", "/v1/diversions", () => json([]))
  controller.route("POST", "/v1/diversions/preview", () => json(result(dryRun)))
  controller.route("POST", "/v1/diversions", () => json({ ...result(dryRun).candidate, status: dryRun ? "simulated" : "active" }, 202))
  renderApp(<ScrubbersContent />, { url: "/scrubbers" })
  fireEvent.click(await screen.findByRole("button", { name: "Divert traffic" }))
  await choose(screen.getByRole("combobox", { name: "Scrubber" }), "a")
  fireEvent.change(screen.getByLabelText("Address"), { target: { value: "203.0.113.20/32" } })
  fireEvent.change(screen.getByLabelText("Only from (optional)"), { target: { value: "198.51.100.0/24" } })
  fireEvent.change(screen.getByLabelText("Destination ports (optional)"), { target: { value: "443" } })
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Investigated attack" } })
}

// Real form interactions on throttled runners; see CONTRIBUTING.md.
describe("manual scrubber workflow", { timeout: 10_000 }, () => {
  it("requires explicit match/target confirmation and preserves the source selector", async () => {
    await setup()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    const confirm = await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })

    expect(screen.getByRole("button", { name: "Start diversion" })).toBeDisabled()
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
    fireEvent.click(confirm)
    fireEvent.click(screen.getByRole("button", { name: "Start diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("POST", "/v1/diversions")[0].body ?? "{}")

    expect(sent).toMatchObject({ profile: "a", scope: { dst_prefix: "203.0.113.20/32", src_prefix: "198.51.100.0/24", protocol: 6, dst_ports: [443] }, confirmation: result().confirmation })
    expect(sent).not.toHaveProperty("target")
    expect(sent).not.toHaveProperty("owner")
  })

  it("discards a preview that completes after the form changes", async () => {
    await setup()
    const pending = deferred<Response>()

    controller.route("POST", "/v1/diversions/preview", () => pending.promise)
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(1))
    fireEvent.change(screen.getByLabelText("Address"), { target: { value: "203.0.113.21/32" } })
    await act(async () => { pending.resolve(json(result())) })
    await settle()
    expect(screen.queryByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })

  it.each([[false, true], [true, false]])("does not start when armed=%s and ready=%s, also after the confirmation", async (armed, ready) => {
    await setup()
    controller.route("GET", "/v1/scrubbers", () => json(profiles(armed, ready)))
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    fireEvent.click(await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." }))
    expect(await screen.findByText("The scrubber is not ready and armed, so it can't start now.")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Start diversion" })).toBeDisabled()
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })

  it("records a dry-run without requiring an armed or ready profile", async () => {
    await setup(true)
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    fireEvent.click(await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." }))
    expect(screen.getByRole("button", { name: "Record simulation" })).toBeEnabled()
    fireEvent.click(screen.getByRole("button", { name: "Record simulation" }))
    await screen.findByText("Simulation recorded. Nothing was sent to the speaker.")
    expect(controller.calls("POST", "/v1/scrubbers/a/arm")).toHaveLength(0)
  })

  it("previews the protocol chosen from the select and treats Any as no protocol", async () => {
    await setup()
    await choose(screen.getByRole("combobox", { name: "Protocol" }), "Any")
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/diversions/preview")[0].body ?? "{}").scope.protocol).toBeNull()
  })

  it("shows the proposed rule as FlowSpec rule text, not raw NLRI JSON", async () => {
    await setup()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })
    expect(screen.getByText("match destination 203.0.113.20/32 source 198.51.100.0/24 protocol tcp destination-port 443 then redirect 192.0.2.99")).toBeInTheDocument()
    expect(screen.queryByText(/"dst_prefix"/)).not.toBeInTheDocument()
  })

  it.each([
    ["Address", "203.0.113.20", "Diversion needs one host. Use 203.0.113.20/32."],
    ["Address", "203.0.113.0/24", "Diversion needs one host. Use 203.0.113.0/32."],
    ["Address", "203.0.113.20/24", "Diversion needs one host. Use 203.0.113.20/32."],
    ["Address", "2001:db8::20/64", "Diversion needs one host. Use 2001:db8::20/128."],
    ["Only from (optional)", "198.51.100.1/24", "Host bits are set. Use 198.51.100.0/24 to match that network."],
    ["Only from (optional)", "2001:db8::/64", "It must be of the same kind as the address, IPv4 or IPv6."],
    ["Destination ports (optional)", "80, http", "Comma-separated ports, 0-65535."],
    ["Ends after, in seconds", "3601", "Enter a whole number from 1 to 3600. The scrubber can allow less."],
    ["Ends after, in seconds", "0", "Enter a whole number from 1 to 3600. The scrubber can allow less."],
    ["Reason", "   ", "Enter a reason. It is kept in the log of changes."],
  ])("refuses %s %j before any preview request", async (label, value, message) => {
    await setup()
    const input = screen.getByLabelText(label)

    fireEvent.change(input, { target: { value } })
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    expect(await screen.findByText(message)).toBeInTheDocument()
    expect(input).toHaveAttribute("aria-invalid", "true")
    expect(input).toHaveAccessibleDescription(message)
    await settle()
    expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(0)
  })

  it("requires a profile before previewing", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", () => json(profiles(true, true)))
    controller.route("GET", "/v1/diversions", () => json([]))
    renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    fireEvent.click(await screen.findByRole("button", { name: "Divert traffic" }))
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    expect(await screen.findByText("Choose a scrubber.")).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: "Scrubber" })).toHaveAttribute("aria-invalid", "true")
    await settle()
    expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(0)
  })

  it("accepts a one-second lifetime, as the controller does", async () => {
    await setup()
    fireEvent.change(screen.getByLabelText("Ends after, in seconds"), { target: { value: "1" } })
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/diversions/preview")[0].body ?? "{}").ttl_seconds).toBe(1)
  })

  it("focuses the first invalid field on an invalid submit", async () => {
    await setup()
    fireEvent.change(screen.getByLabelText("Destination ports (optional)"), { target: { value: "http" } })
    fireEvent.change(screen.getByLabelText("Address"), { target: { value: "203.0.113.20" } })
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await waitFor(() => expect(screen.getByLabelText("Address")).toHaveFocus())
  })

  it("shows a field's error after it loses focus, not while typing", async () => {
    await setup()
    const victim = screen.getByLabelText("Address")

    fireEvent.change(victim, { target: { value: "203.0" } })
    expect(screen.queryByText(/Enter one address with its length/)).not.toBeInTheDocument()
    expect(victim).toHaveAttribute("aria-invalid", "false")
    fireEvent.blur(victim)
    expect(await screen.findByText(/Enter one address with its length/)).toBeInTheDocument()
    expect(victim).toHaveAttribute("aria-invalid", "true")
  })

  it("offers source ports only for UDP and never sends them for TCP", async () => {
    await setup()
    expect(screen.queryByLabelText("Source ports (optional)")).not.toBeInTheDocument()
    await choose(screen.getByRole("combobox", { name: "Protocol" }), "UDP")
    fireEvent.change(screen.getByLabelText("Source ports (optional)"), { target: { value: "53, 123" } })
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/diversions/preview")[0].body ?? "{}").scope).toMatchObject({ protocol: 17, src_ports: [53, 123] })
    await choose(screen.getByRole("combobox", { name: "Protocol" }), "TCP")
    expect(screen.queryByLabelText("Source ports (optional)")).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(2))
    const sent = JSON.parse(controller.calls("POST", "/v1/diversions/preview")[1].body ?? "{}").scope

    expect(sent.protocol).toBe(6)
    expect(sent).not.toHaveProperty("src_ports")
  })

  it("refuses requests a return-leg profile cannot take before preview", async () => {
    const configured = profiles(true, true)

    configured.configuration[0].return_leg = { router_peers: ["192.0.2.3"], policy_binding: "client-side-v1", export_community: "64496:100", tcp_flags: "syn_ack" }
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", () => json(configured))
    controller.route("GET", "/v1/diversions", () => json([]))
    renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    fireEvent.click(await screen.findByRole("button", { name: "Divert traffic" }))
    await choose(screen.getByRole("combobox", { name: "Scrubber" }), "a")
    fireEvent.change(screen.getByLabelText("Address"), { target: { value: "203.0.113.20/32" } })
    fireEvent.change(screen.getByLabelText("Only from (optional)"), { target: { value: "198.51.100.0/24" } })
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Investigated attack" } })
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    expect(await screen.findByText("This scrubber takes no TCP diversion for only one source.")).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText("Only from (optional)"), { target: { value: "" } })
    await choose(screen.getByRole("combobox", { name: "Protocol" }), "Any")
    expect(await screen.findByText("The return leg of this scrubber needs a protocol. Choose TCP or UDP.")).toBeInTheDocument()
    await settle()
    expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(0)
  })

  it("discards a shown preview when the protocol changes", async () => {
    await setup()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })
    await choose(screen.getByRole("combobox", { name: "Protocol" }), "UDP")
    await waitFor(() => expect(screen.queryByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })).not.toBeInTheDocument())
  })
})

const WITHDRAW_UNCONFIRMED = "The controller could not confirm whether the withdrawal was saved; refresh before retrying."

describe("diversion withdrawal", () => {
  it("opens a confirmation that sends nothing until confirmed, and Cancel sends nothing", async () => {
    await render()
    const dialog = await openWithdraw()

    expect(dialog).toHaveTextContent("dst 203.0.113.20/32 · src 198.51.100.0/24 · protocol 6 · dst ports 443")
    expect(dialog).toHaveTextContent("192.0.2.99")
    expect(dialog).toHaveTextContent("a@v1")
    expect(dialog).toHaveTextContent("may expose the victim to the attack again")
    expect(dialog).toHaveTextContent("No automatic discard, blackhole or fallback")
    expect(mutations()).toHaveLength(0)
    fireEvent.click(within(dialog).getByRole("button", { name: "Keep diversion" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await settle()
    expect(mutations()).toHaveLength(0)
  })

  it.each(["Cancel", "Escape"])("returns focus to the row's Withdraw button after %s", async how => {
    await render()
    const opener = await screen.findByRole("button", { name: "Withdraw 203.0.113.20/32" })
    const dialog = await openWithdraw()

    if (how === "Cancel") fireEvent.click(within(dialog).getByRole("button", { name: "Keep diversion" }))
    else fireEvent.keyDown(dialog, { key: "Escape" })
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(opener).toHaveFocus())
  })

  it("moves focus to the diversions list title after an accepted withdrawal", async () => {
    await render()
    controller.route("POST", "/v1/diversions/operation-1/withdraw", () => json({ ...active, status: "withdrawing" }, 202))
    controller.route("GET", "/v1/diversions", () => json([]))
    const dialog = await openWithdraw()

    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "Attack subsided" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw diversion" }))
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    await waitFor(() => expect(screen.getByText("Diverted now")).toHaveFocus())
  })

  it("sends the typed reason once on confirm", async () => {
    await render()
    controller.route("POST", "/v1/diversions/operation-1/withdraw", () => json({ ...active, status: "withdrawing" }, 202))
    const dialog = await openWithdraw()

    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "  Attack subsided  " } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw diversion" }))
    await screen.findByText("The diversion is being withdrawn. Traffic can still be diverted until the speaker confirms that the rule is gone.")
    expect(mutations()).toHaveLength(1)
    expect(controller.calls("POST", "/v1/diversions/operation-1/withdraw")).toHaveLength(1)
    expect(JSON.parse(controller.calls("POST", "/v1/diversions/operation-1/withdraw")[0].body ?? "")).toEqual({ reason: "Attack subsided" })
  })

  it("cannot withdraw without a reason", async () => {
    await render()
    const dialog = await openWithdraw()
    const submit = within(dialog).getByRole("button", { name: "Withdraw diversion" })

    expect(submit).toBeDisabled()
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "   " } })
    expect(submit).toBeDisabled()
    fireEvent.click(submit)
    await settle()
    expect(mutations()).toHaveLength(0)
  })

  it("closes after an accepted withdrawal while the diversions refresh is still pending", async () => {
    await render()
    controller.route("POST", "/v1/diversions/operation-1/withdraw", () => json({ ...active, status: "withdrawing" }, 202))
    const dialog = await openWithdraw()
    const refresh = deferred<Response>()

    controller.route("GET", "/v1/diversions", () => refresh.promise)
    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "Attack subsided" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw diversion" }))
    await screen.findByText("The diversion is being withdrawn. Traffic can still be diverted until the speaker confirms that the rule is gone.")
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument())
    refresh.resolve(json([{ ...active, status: "withdrawing" }]))
    await settle()
  })

  it.each([
    ["a 409 refusal before any write", () => json({ code: "conflict_wrong_pop", error: "withdrawal not accepted", withdrawal: "not_saved" }, 409), "withdrawal not accepted"],
    ["a standby refusal before the turn", () => json({ code: "standby", error: "controller is in standby", withdrawal: "not_saved" }, 503), "Controller standby."],
    ["a fence loss before the intent was saved", () => json({ code: "fence_lost", error: "controller lost ownership", withdrawal: "not_saved" }, 503), "Controller lost the fence"],
    ["a state conflict before any write", () => json({ code: "conflict_scrubber_state", error: "scrubber intent changed", withdrawal: "not_saved" }, 409), "scrubber intent changed"],
    ["a fence loss after the intent was saved", () => json({ code: "fence_lost", error: "scrubber operation could not be confirmed", withdrawal: "pending" }, 503), "The withdrawal is saved and pending"],
    ["a state conflict after deletes were sent", () => json({ code: "conflict_scrubber_state", error: "scrubber intent changed", withdrawal: "pending" }, 409), "The withdrawal is saved and pending"],
    ["a pending marker with a refusal code", () => json({ code: "conflict_wrong_pop", error: "withdrawal not accepted", withdrawal: "pending" }, 409), "The withdrawal is saved and pending"],
    ["a storage failure before the intent was saved", () => json({ code: "storage_unavailable", error: "This request saved no diversion withdrawal and sent no delete. Check the diversion before retrying.", withdrawal: "not_saved" }, 503), "This request saved no diversion withdrawal and sent no delete."],
    ["a 503 lost withdrawal commit", () => json({ code: "withdrawal_unknown", error: "scrubber operation could not be confirmed", withdrawal: "unknown" }, 503), WITHDRAW_UNCONFIRMED],
    ["a fence loss with a lost withdrawal commit", () => json({ code: "fence_lost", error: "scrubber operation could not be confirmed", withdrawal: "unknown" }, 503), WITHDRAW_UNCONFIRMED],
    ["a 500 unknown outcome", () => json({ code: "mutation_outcome_unknown", error: "withdrawal not accepted", withdrawal: "unknown" }, 500), WITHDRAW_UNCONFIRMED],
    ["a 409 unknown marker", () => json({ code: "conflict_scrubber_state", error: "scrubber intent changed", withdrawal: "unknown" }, 409), WITHDRAW_UNCONFIRMED],
    ["a response without a marker", () => json({ code: "conflict_wrong_pop", error: "withdrawal not accepted" }, 409), WITHDRAW_UNCONFIRMED],
    ["a not_saved marker with internal_error at 501", () => json({ code: "internal_error", error: "request rejected", withdrawal: "not_saved" }, 501), WITHDRAW_UNCONFIRMED],
    ["a not_saved marker with withdrawal_unknown at 503", () => json({ code: "withdrawal_unknown", error: "request rejected", withdrawal: "not_saved" }, 503), WITHDRAW_UNCONFIRMED],
    ["a not_saved marker with an unknown code", () => json({ code: "future_refusal", error: "request rejected", withdrawal: "not_saved" }, 409), WITHDRAW_UNCONFIRMED],
    ["a not_saved marker with a mismatched status", () => json({ code: "conflict_scrubber_state", error: "request rejected", withdrawal: "not_saved" }, 503), WITHDRAW_UNCONFIRMED],
    ["a not_saved marker without a code", () => json({ error: "withdrawal not accepted", withdrawal: "not_saved" }, 409), REQUEST_OUTCOME_UNKNOWN_MESSAGE],
    ["an unreachable controller", () => json({ code: "upstream_unreachable", error: "Failed to connect to backend" }, 502), REQUEST_OUTCOME_UNKNOWN_MESSAGE],
    ["a bare 502", () => new Response("bad gateway", { status: 502 }), REQUEST_OUTCOME_UNKNOWN_MESSAGE],
    ["a bare 504", () => new Response("gateway timeout", { status: 504 }), REQUEST_OUTCOME_UNKNOWN_MESSAGE],
  ])("shows a failed withdrawal (%s) and keeps the diversion row", async (_label, answer, shown) => {
    await render()
    controller.route("POST", "/v1/diversions/operation-1/withdraw", answer)
    const dialog = await openWithdraw()

    fireEvent.change(within(dialog).getByLabelText("Withdrawal reason"), { target: { value: "Attack subsided" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Withdraw diversion" }))
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(shown)
    expect(screen.getByText("203.0.113.20/32 → 192.0.2.99 · a@v1")).toBeInTheDocument()
    expect(screen.queryByText("The diversion is being withdrawn. Traffic can still be diverted until the speaker confirms that the rule is gone.")).not.toBeInTheDocument()
  })
})

describe("the page of the scrubbers", () => {
  const off = () => json({ enabled: false, profiles: {}, configuration: [] })

  it("says what a scrubber is when none is set up, without an empty list", async () => {
    await render({ scrubbers: off, rows: [] })
    expect(await screen.findByText("No scrubber is set up")).toBeVisible()
    expect(screen.getByRole("link", { name: /^How to set up a scrubber/ })).toHaveAttribute("href", expect.stringContaining("scrubber-diversion.md"))
    expect(screen.queryByRole("button", { name: "Divert traffic" })).not.toBeInTheDocument()
    expect(screen.queryByText("Diverted now")).not.toBeInTheDocument()
    expect(screen.queryByText("Scrubbers", { selector: "h2" })).not.toBeInTheDocument()
  })

  it("still shows a diversion from before the scrubbers were turned off", async () => {
    await render({ scrubbers: off })
    expect(await screen.findByRole("button", { name: "Withdraw 203.0.113.20/32" })).toBeInTheDocument()
  })

  it("keeps loading the diversions without a scrubber until it is known that there are none", async () => {
    const rows = deferred<Response>()
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", off)
    controller.route("GET", "/v1/diversions", () => rows.promise)
    renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    await screen.findByText("No scrubber is set up")
    expect(screen.getByRole("status", { name: "Loading diversions" })).toBeInTheDocument()
    await act(async () => { rows.resolve(json([])) })
    await waitFor(() => expect(screen.queryByText("Diverted now")).not.toBeInTheDocument())
  })

  it("does not say that nothing is diverted when the diversions could not be read without a scrubber", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", off)
    controller.route("GET", "/v1/diversions", () => failure(500))
    renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    expect(await screen.findByText("The diversions could not be loaded")).toBeVisible()
  })

  it("names the customer, who started it and why", async () => {
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [{ customer_id: "acme", name: "Acme Hosting", prefixes: [], services: [] }], total_customers: 1, total_services: 0, total_assets: 0, loaded_at: "2026-12-23T08:00:00Z" }))
    await render({ rows: [{ ...active, customer_id: "acme", actor: "alice", reason: "Large flood", created_at: new Date(Date.now() - 300_000).toISOString() }] })
    await waitFor(() => expect(document.getElementById("diversion-operation-1")).toHaveTextContent(/Acme Hosting.*started [45]m ago by alice: Large flood/))
  })

  it("shows a state that it does not know as unknown", async () => {
    // SAFETY: a newer controller can send a state that this version does not know.
    await render({ rows: [{ ...active, status: "partially_returned" as ScrubberDiversion["status"] }] })
    expect(await screen.findByText("Unknown state: partially_returned")).toHaveAttribute("data-tone", "warn")
  })

  it("closes the form without sending anything, and gives the focus back", async () => {
    await setup()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    expect(screen.queryByLabelText("Address")).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole("button", { name: "Divert traffic" })).toHaveFocus())
    fireEvent.click(screen.getByRole("button", { name: "Divert traffic" }))
    expect(screen.getByLabelText("Address")).toHaveValue("")
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })

  it("closes the form after the diversion was saved", async () => {
    await setup()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    fireEvent.click(await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." }))
    fireEvent.click(screen.getByRole("button", { name: "Start diversion" }))
    expect(await screen.findByText("The diversion of 203.0.113.20/32 is saved. Its state is below.")).toBeVisible()
    expect(screen.queryByLabelText("Address")).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByText("Diverted now")).toHaveFocus())
  })
})

/** The dot beside the state of the one router in a list. */
const peerTone = (list: HTMLElement) => within(list).getByText("Committed to peer (Adj-RIB-Out)").querySelector("[data-tone]")?.getAttribute("data-tone")

describe("scrubber re-arm and access", () => {
  it("re-arms a ready, unarmed profile with its configured revision", async () => {
    await render({ armed: false, rows: [] })
    controller.route("POST", "/v1/scrubbers/a/arm", () => json(null))
    const rearm = await screen.findByRole("button", { name: "Re-arm a" })

    await waitFor(() => expect(rearm).toBeEnabled())
    fireEvent.click(rearm)
    await screen.findByText("a is armed again. Nothing is diverted by that.")
    expect(controller.calls("POST", "/v1/scrubbers/a/arm")).toHaveLength(1)
    expect(JSON.parse(controller.calls("POST", "/v1/scrubbers/a/arm")[0].body ?? "")).toEqual({ revision: "v1" })
  })

  it.each([{ armed: true, ready: true }, { armed: false, ready: false }])("disables re-arm when armed=$armed and ready=$ready", async ({ armed, ready }) => {
    await render({ armed, ready, rows: [] })
    const rearm = await screen.findByRole("button", { name: "Re-arm a" })

    await settle()
    expect(rearm).toBeDisabled()
    fireEvent.click(rearm)
    await settle()
    expect(mutations()).toHaveLength(0)
  })

  it.each(["viewer", "operator"] as const)("shows the %s role profiles and diversions read-only and offers no mutation", async role => {
    await render({ role, armed: false })
    expect(await screen.findByText("203.0.113.20/32 → 192.0.2.99 · a@v1")).toBeInTheDocument()
    expect(screen.getByText("Ready, not armed")).toBeInTheDocument()
    expect(screen.getByText("Only an admin can arm a scrubber, or start and withdraw a diversion.")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Withdraw|Re-arm|Preview|Divert/ })).not.toBeInTheDocument()
    await settle()
    expect(mutations()).toHaveLength(0)
  })

  it("offers administrators every mutation control without the read-only notice", async () => {
    await render({ armed: false })
    expect(await screen.findByRole("button", { name: "Withdraw 203.0.113.20/32" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Re-arm a" })).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Divert traffic" }))
    expect(screen.getByRole("button", { name: "Preview diversion" })).toBeInTheDocument()
    expect(screen.queryByText(/^Only an admin can arm/)).not.toBeInTheDocument()
  })

  it("anchors each diversion row for links from Mitigations and IP history", async () => {
    await render()
    await screen.findByText("203.0.113.20/32 → 192.0.2.99 · a@v1")
    expect(document.getElementById("diversion-operation-1")).toHaveTextContent("203.0.113.20/32 → 192.0.2.99 · a@v1")
  })

  it("reports unknown profile state when scrubber profiles cannot be loaded", async () => {
    await render({ scrubbers: () => failure(500) })
    const alert = await screen.findByRole("alert")

    expect(alert).toHaveTextContent("The scrubbers could not be loaded")
    expect(alert).toHaveTextContent("Whether they are ready or armed is not known.")
    expect(screen.queryByRole("button", { name: /Re-arm/ })).not.toBeInTheDocument()
  })

  it("never shows a failed diversions read as an empty list", async () => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", () => json(profiles(true, true)))
    controller.route("GET", "/v1/diversions", () => failure(500))
    renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    expect(await screen.findByRole("alert")).toHaveTextContent("The diversions could not be loaded")
    expect(screen.queryByText("Nothing is diverted")).not.toBeInTheDocument()
  })

  it("shows loading rows until profiles and diversions arrive", async () => {
    const scrubbers = deferred<Response>()
    const rows = deferred<Response>()

    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", () => scrubbers.promise)
    controller.route("GET", "/v1/diversions", () => rows.promise)
    renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    expect(await screen.findByRole("status", { name: "Loading the scrubbers" })).toBeInTheDocument()
    expect(screen.getByRole("status", { name: "Loading diversions" })).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1, name: "Scrubbers" })).toBeInTheDocument()
    expect(screen.queryByText("Nothing is diverted")).not.toBeInTheDocument()
    await act(async () => { scrubbers.resolve(json(profiles(true, true))); rows.resolve(json([])) })
    expect(await screen.findByText("Nothing is diverted")).toBeInTheDocument()
    expect(screen.queryByRole("status", { name: "Loading diversions" })).not.toBeInTheDocument()
  })

  it("says in words whether a scrubber is ready and armed", async () => {
    await render({ armed: false, ready: true, rows: [] })
    expect(await screen.findByText("Ready, not armed")).toHaveAttribute("data-tone", "warn")
    expect(screen.getByText(/^Until an admin arms it again/)).toBeInTheDocument()
  })

  it("counts down to expiry in the display time zone instead of a raw timestamp", async () => {
    const expiresAt = new Date(Date.now() + 10 * 60_000 + 30_000).toISOString()

    await render({ rows: [{ ...active, expires_at: expiresAt }] })
    const line = await screen.findByText(/The speaker has the rule/)

    expect(line).toHaveTextContent(/It ends by itself in 10m, at \d{2} \w{3} \d{2}:\d{2}:\d{2} UTC/)
    expect(line).not.toHaveTextContent(expiresAt)
    expect(screen.getByText("Active")).toHaveAttribute("data-tone", "ok")
  })

  it("does not show the raw code for a peer without a session and does not count it as a router", async () => {
    const peers = [committed("192.0.2.2"), notEstablished("192.0.2.3")]

    await render({ rows: [{ ...active, export_observation: { observed_at: "2030-01-01T00:00:00Z", peers } }] })

    const table = await screen.findByRole("list", { name: "What was sent to the routers" })

    expect(table.closest("li")?.querySelector("summary")).toHaveTextContent("Sent to: 1 of 1 router")

    expect(within(table).getByText("192.0.2.2")).toBeInTheDocument()
    expect(within(table).getByText("192.0.2.3")).toBeInTheDocument()
    expect(within(table).getByText("No session, so sent nothing")).toBeInTheDocument()
    expect(document.body.textContent).not.toContain("not_established")
  })

  it("shows retained rows as historical after a failed diversions refresh", async () => {
    const peers = [committed("192.0.2.2")]

    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/scrubbers", () => json(profiles(true, true)))
    controller.route("GET", "/v1/diversions", () => json([{ ...active, export_observation: { observed_at: "2030-01-01T00:00:00Z", peers } }]))
    const view = renderApp(<ScrubbersContent />, { url: "/scrubbers" })
    const table = await screen.findByRole("list", { name: "What was sent to the routers" })

    expect(peerTone(table)).toBe("ok")
    controller.route("GET", "/v1/diversions", () => failure(500))
    await act(async () => { await view.mutate()("scrubber-diversions").catch(() => {}) })
    expect(await screen.findByText("The scrubbers could not be read again, so their state now is not known.")).toBeInTheDocument()
    const stale = screen.getByRole("list", { name: "What was sent to the routers, when last read" })

    expect(peerTone(stale)).toBe("muted")
    expect(screen.getByText(/This is what was seen at/)).toHaveTextContent("Now it is not known: the diversions could not be read again")
    expect(screen.getByText("Active when last read")).toHaveAttribute("data-tone", "muted")
    expect(screen.getByText(/At the last read: The speaker has the rule/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Withdraw 203.0.113.20/32" })).toBeEnabled()
  })

  it("never presents a failed first export read as a successful empty observation", async () => {
    await render({ rows: [{ ...active, export_observation: { observed_at: "2030-01-01T00:00:00Z", peers: [], error: "export inventory unsupported" } }] })
    expect(await screen.findByText("No router from an earlier, complete read is kept.")).toBeInTheDocument()
    expect(screen.queryByText("The last complete read listed no router.")).not.toBeInTheDocument()
    expect(screen.getByText("Not known now")).toHaveClass("text-warning")
  })

  it("labels export evidence from a failed read as historical in a per-peer table", async () => {
    const peers = [committed("192.0.2.2")]

    await render({ rows: [{ ...active, export_observation: { observed_at: "2030-01-01T00:00:00Z", peers, error: "scrubber export observation timed out" } }] })
    expect(await screen.findByText(/This is what was seen at .*Now it is not known: scrubber export observation timed out/)).not.toHaveTextContent("2030-01-01T00:00:00Z")
    const table = screen.getByRole("list", { name: "What was sent to the routers, when last read" })

    expect(within(table).getByText("192.0.2.2")).toBeInTheDocument()
    expect(peerTone(table)).toBe("muted")
  })

  it("shows both legs, the return leg as destination any, and separate export evidence", async () => {
    const inbound = [committed("192.0.2.2")]
    const returned = [committed("192.0.2.3")]
    const row = pairResult().candidate

    await render({ rows: [{ ...row, status: "active", export_observation: { observed_at: "2030-01-01T00:00:00Z", peers: inbound }, return_export_observation: { observed_at: "2030-01-01T00:00:05Z", peers: returned, error: "scrubber export observation timed out" } }] })
    expect(await screen.findByText("Return leg: destination any · src 203.0.113.20/32 · protocol 6 · src ports 443 · flags SYN+ACK → 192.0.2.99 · community 64496:100")).toBeInTheDocument()
    expect(screen.getByText(/The speaker has the rules for both directions/)).toHaveTextContent(/It ends by itself in .*, at 01 Jan 2030 00:00:00 UTC/)
    const inboundTable = screen.getByRole("list", { name: "Way in, to the scrubber" })
    const returnTable = screen.getByRole("list", { name: "Way back, the answers of the address, when last read" })

    expect(within(inboundTable).getByText("192.0.2.2")).toBeInTheDocument()
    expect(peerTone(inboundTable)).toBe("ok")
    expect(within(inboundTable).queryByText("192.0.2.3")).not.toBeInTheDocument()
    expect(within(returnTable).getByText("192.0.2.3")).toBeInTheDocument()
    expect(peerTone(returnTable)).toBe("muted")
    expect(screen.getByText(/This is what was seen at/)).toHaveTextContent("This is what was seen at 01 Jan 2030 00:00:05 UTC. Now it is not known: scrubber export observation timed out")
    const dialog = await openWithdraw()

    expect(dialog).toHaveTextContent("and its return leg destination any · src 203.0.113.20/32")
    expect(dialog).toHaveTextContent("may expose the victim to the attack again")
  })

  it("previews and confirms both legs of a pair with the exact confirmation", async () => {
    await setup()
    controller.route("POST", "/v1/diversions/preview", () => json(pairResult()))
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    const confirm = await screen.findByRole("checkbox", { name: "I confirm both legs' traffic matches and the scrubber target." })

    expect(screen.getByText("Return leg: destination any · src 203.0.113.20/32 · protocol 6 · src ports 443 · flags SYN+ACK → 192.0.2.99 · community 64496:100 · peers 192.0.2.3")).toBeInTheDocument()
    fireEvent.click(confirm)
    fireEvent.click(screen.getByRole("button", { name: "Start diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/diversions")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("POST", "/v1/diversions")[0].body ?? "{}")

    expect(sent.confirmation).toBe(pairResult().confirmation)
    expect(sent).not.toHaveProperty("return_rule")
    expect(sent.scope).not.toHaveProperty("tcp_flags")
  })

  it("shows a profile's return leg and keeps inbound-only profiles unchanged", async () => {
    const configured = profiles(true, true)

    configured.configuration.push({ id: "b", revision: "v2", ipv4_target: "192.0.2.99", ipv6_target: null, return_leg: { router_peers: ["192.0.2.3"], policy_binding: "client-side-v1", export_community: "64496:100", tcp_flags: "syn_ack" } })
    await render({ rows: [], scrubbers: () => json(configured) })
    expect(await screen.findByText("peers 192.0.2.3 · community 64496:100 · SYN+ACK only")).toBeInTheDocument()
    expect(screen.getByText("Only the traffic to the address goes through it")).toBeInTheDocument()
  })
})

function pairResult(): DiversionPreview {
  const preview = result()
  const returnLeg = { router_peers: ["192.0.2.3"], policy_binding: "client-side-v1", export_community: "64496:100", tcp_flags: "syn_ack" as const }

  preview.candidate.profile.return_leg = returnLeg
  delete preview.candidate.rule.nlri.src_prefix
  preview.candidate.return_rule = {
    nlri: { dst_prefix: "", src_prefix: "203.0.113.20/32", protocol: 6, dst_ports: [], src_ports: [443], tcp_flags: { set: ["syn", "ack"] } },
    target: "192.0.2.99", owner: "profile-owner", revision: 1, export_community: "64496:100",
  }
  preview.confirmation = "exact-inbound-match; return leg destination any exact-return-match"

  return preview
}

function vpnResult(family: "ipv4" | "ipv6", routingScope = "TRANSIT"): DiversionPreview {
  const preview = result()
  preview.candidate.profile.scope = routingScope
  preview.candidate.rule.nlri.scope = { family, rd: "64500:40" }
  preview.candidate.rule.route_targets = ["64500:777"]

  if (family === "ipv6") {
    preview.candidate.rule.nlri.dst_prefix = "2001:db8::20/128"
    preview.candidate.rule.nlri.src_prefix = "2001:db8:bad::/64"
    preview.candidate.rule.target = "2001:db8::99"
  }

  return preview
}

function vpnRequest(family: "ipv4" | "ipv6"): DiversionRequest {
  const preview = vpnResult(family)

  return { profile: "a", scope: preview.candidate.rule.nlri, ttl_seconds: 60, reason: "Investigated attack", confirmation: preview.confirmation }
}

describe("VPN diversion boundary", { timeout: 10_000 }, () => {
  it.each(["ipv4", "ipv6"] as const)("uses only scope-aware endpoints for %s and rechecks before creation", async family => {
    const preview = vpnResult(family)
    const request = vpnRequest(family)
    controller.route("POST", "/v1/vpn/diversions/preview", () => json(preview))
    controller.route("POST", "/v1/vpn/diversions", () => json(preview.candidate))
    await expect(previewDiversion(request, "TRANSIT")).resolves.toMatchObject({ candidate: { profile: { scope: "TRANSIT" } } })
    await createDiversion(request, "TRANSIT")
    expect(controller.calls("POST", "/v1/vpn/diversions/preview")).toHaveLength(2)
    expect(JSON.parse(controller.calls("POST", "/v1/vpn/diversions")[0].body ?? "{}")).toEqual({ scope: "TRANSIT", diversion: request })
    expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })

  it("refuses an older controller without global fallback", async () => {
    controller.route("POST", "/v1/vpn/diversions/preview", () => json({ code: "route_not_found", error: "not found" }, 404))
    await expect(createDiversion(vpnRequest("ipv4"), "TRANSIT")).rejects.toThrow("404")
    expect(controller.calls("POST", "/v1/vpn/diversions")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })

  it.each(["scope", "identity", "targets"])("refuses a missing or mismatched %s acknowledgement before creation", async field => {
    const preview = vpnResult("ipv4")

    if (field === "scope") preview.candidate.profile.scope = "OTHER"

    if (field === "identity") delete preview.candidate.rule.nlri.scope

    if (field === "targets") preview.candidate.rule.route_targets = []

    controller.route("POST", "/v1/vpn/diversions/preview", () => json(preview))
    await expect(createDiversion(vpnRequest("ipv4"), "TRANSIT")).rejects.toThrow("did not acknowledge")
    expect(controller.calls("POST", "/v1/vpn/diversions")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })

  it("requires a new confirmation when fresh scoped preview changes", async () => {
    const preview = vpnResult("ipv4")
    preview.confirmation = "new-scope-or-target"
    controller.route("POST", "/v1/vpn/diversions/preview", () => json(preview))
    await expect(createDiversion(vpnRequest("ipv4"), "TRANSIT")).rejects.toThrow("changed after confirmation")
    expect(controller.calls("POST", "/v1/vpn/diversions")).toHaveLength(0)
  })

  it("keeps the acknowledged scope through operator confirmation", async () => {
    await setup(false, "TRANSIT")
    const preview = vpnResult("ipv4")
    controller.route("POST", "/v1/vpn/diversions/preview", () => json(preview))
    controller.route("POST", "/v1/vpn/diversions", () => json({ ...preview.candidate, status: "active" }, 202))
    expect(screen.getByText("In the routing table TRANSIT.")).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Preview diversion" }))
    const confirm = await screen.findByRole("checkbox", { name: "I confirm this traffic match and scrubber target." })

    expect(screen.getByText("In the routing table TRANSIT, as confirmed by the controller.")).toBeInTheDocument()
    fireEvent.click(confirm)
    fireEvent.click(screen.getByRole("button", { name: "Start diversion" }))
    await waitFor(() => expect(controller.calls("POST", "/v1/vpn/diversions")).toHaveLength(1))
    expect(JSON.parse(controller.calls("POST", "/v1/vpn/diversions")[0].body ?? "{}").scope).toBe("TRANSIT")
    expect(controller.calls("POST", "/v1/diversions/preview")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/diversions")).toHaveLength(0)
  })
})

describe("configured VRF redirect target", { timeout: 10_000 }, () => {
  it("shows the action RT separately from scope RTs in preview and withdrawal", async () => {
    const preview = vpnResult("ipv4")
    delete preview.candidate.rule.target
    preview.candidate.rule.redirect_route_target = "64500:888"
    const configured = profiles(true, true)
    configured.configuration[0] = { ...configured.configuration[0], scope: "TRANSIT", ipv4_target: null, redirect_route_target: "64500:888" }
    await render({ rows: [{ ...preview.candidate, status: "active" }], scrubbers: () => json(configured) })
    expect(screen.getByText("VRF RT 64500:888")).toBeInTheDocument()
    expect(screen.getByText(/203.0.113.20\/32 → VRF RT 64500:888/)).toHaveTextContent("RT 64500:777")
    const dialog = await openWithdraw()
    expect(within(dialog).getByText("VRF RT 64500:888")).toBeInTheDocument()
  })

  it.each(["ipv4", "ipv6"] as const)("keeps the configured VRF action in fresh %s confirmation", async family => {
    const preview = vpnResult(family)
    delete preview.candidate.rule.target
    preview.candidate.rule.redirect_route_target = "64500:888"
    preview.confirmation = "VPN-scoped-match -> VRF RT 64500:888"
    const request = { ...vpnRequest(family), confirmation: preview.confirmation }
    controller.route("POST", "/v1/vpn/diversions/preview", () => json(preview))
    controller.route("POST", "/v1/vpn/diversions", () => json(preview.candidate))
    await expect(createDiversion(request, "TRANSIT")).resolves.toMatchObject({ rule: { redirect_route_target: "64500:888" } })
    const sent = JSON.parse(controller.calls("POST", "/v1/vpn/diversions")[0].body ?? "{}")
    expect(sent.diversion).not.toHaveProperty("target")
    expect(sent.diversion).not.toHaveProperty("redirect_route_target")
  })

  it.each(["missing", "mixed"])("refuses a %s action target in scoped read-back", async targetCase => {
    const preview = vpnResult("ipv4")

    if (targetCase === "missing") delete preview.candidate.rule.target
    else preview.candidate.rule.redirect_route_target = "64500:888"
    controller.route("POST", "/v1/vpn/diversions/preview", () => json(preview))
    await expect(createDiversion(vpnRequest("ipv4"), "TRANSIT")).rejects.toThrow("did not acknowledge")
    expect(controller.calls("POST", "/v1/vpn/diversions")).toHaveLength(0)
  })
})
