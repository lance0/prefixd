import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { FlowSpecRuleDialog } from "@/components/dashboard/flowspec-rule-dialog"
import { FENCE_LOST_MESSAGE, parseFlowSpecAdmissionPreview, previewFlowSpecAdmission, STANDBY_MESSAGE } from "@/lib/api"
import { json, renderApp, settle, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

// Radix Select uses these browser APIs when selecting a police action in jsdom.
const pointerApis = ["hasPointerCapture", "releasePointerCapture", "scrollIntoView"] as const
const originals = new Map(pointerApis.map((name) => [name, Object.getOwnPropertyDescriptor(Element.prototype, name)]))

const request = { victim_ip: "203.0.112.0/22", protocol: "udp", dst_ports: [443], action: "discard" as const, ttl_seconds: 300, reason: "attack across allocation" }

const result = {
  outcome: "admissible", checked_at: "2026-10-23T09:50:00Z", mode: "enforced", speaker_state: "unobserved",
  candidate: {
    victim_ip: "203.0.112.0/22", customer_id: "allocation", service_id: null, pop: "test-pop",
    scope: { dst_prefix: "203.0.112.0/22", protocol: 17, dst_ports: [443] },
    action: { action_type: "discard" }, ttl_seconds: 300, expires_at_cap: null,
  }, failed_check: null, reason: null,
}

beforeEach(() => {
  for (const name of pointerApis) Object.defineProperty(Element.prototype, name, { configurable: true, value: vi.fn(() => false) })
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal("matchMedia", vi.fn((media: string) => ({ media, matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })))
})

afterEach(() => {
  for (const [name, descriptor] of originals) {
    if (descriptor) Object.defineProperty(Element.prototype, name, descriptor)
    else Reflect.deleteProperty(Element.prototype, name)
  }
})

function fill(label: RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
}

async function openForm(onOpenChange = vi.fn()) {
  controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { dst_prefix_minlen: 22, dst_prefix_maxlen: 32 } }, loaded_at: result.checked_at }))
  const view = renderApp(<FlowSpecRuleDialog open onOpenChange={onOpenChange} />, { withoutAuth: true })

  await settle()
  fill(/^Destination IP or CIDR/, request.victim_ip)
  fill(/^Destination ports/, "443")
  fill(/^Reason/, request.reason)

  return view
}

describe("admission response boundary", () => {
  it("accepts a complete canonical result and refuses contradictory HTTP outcomes", () => {
    expect(parseFlowSpecAdmissionPreview(result, 200)).toMatchObject({ outcome: "admissible", candidate: result.candidate })
    expect(parseFlowSpecAdmissionPreview({ ...result, warning: "Address belongs to no customer" }, 200)).toMatchObject({ warning: "Address belongs to no customer" })
    expect(parseFlowSpecAdmissionPreview({ ...result, warning: 7 }, 200)).toBeNull()
    expect(parseFlowSpecAdmissionPreview(result, 503)).toBeNull()
    expect(parseFlowSpecAdmissionPreview({ ...result, outcome: "unavailable", failed_check: "safelist", reason: "Cannot read safelist", code: "lookup_unavailable" }, 200)).toBeNull()
  })

  it("requires a nested code on refusals and unavailable results, and omits it when admissible", () => {
    const refused = { ...result, outcome: "refused", candidate: null, failed_check: "safelist", reason: "destination is safelisted" }
    const unavailable = { ...result, outcome: "unavailable", candidate: null, failed_check: "safelist", reason: "Safelist check failed" }

    expect(parseFlowSpecAdmissionPreview({ ...refused, code: "safelisted" }, 422)).toMatchObject({ outcome: "refused", code: "safelisted" })
    expect(parseFlowSpecAdmissionPreview({ ...unavailable, code: "lookup_unavailable" }, 503)).toMatchObject({ outcome: "unavailable", code: "lookup_unavailable" })
    // Negative controls: missing, malformed or wrong-kind codes never produce a parsed refusal or a passed check.
    expect(parseFlowSpecAdmissionPreview(refused, 422)).toBeNull()
    expect(parseFlowSpecAdmissionPreview(unavailable, 503)).toBeNull()
    expect(parseFlowSpecAdmissionPreview({ ...unavailable, code: "standby" }, 503)).toBeNull()
    expect(parseFlowSpecAdmissionPreview({ ...refused, code: "invalid_body" }, 422)).toBeNull()

    for (const code of ["", "Safelisted", "with space", 7, null]) {
      expect(parseFlowSpecAdmissionPreview({ ...refused, code }, 422)).toBeNull()
      expect(parseFlowSpecAdmissionPreview({ ...unavailable, code }, 503)).toBeNull()
    }

    expect(parseFlowSpecAdmissionPreview({ ...result, code: "validation_failed" }, 200)).toBeNull()
  })

  it("keeps the reason of any coded client refusal at its documented status, and never admits it", () => {
    const refused = { ...result, outcome: "refused", candidate: null, failed_check: "lifetime", reason: "lifetime state changed" }

    for (const [code, status] of [["conflict_lifetime_state", 409], ["conflict_scrubber_state", 409], ["not_found", 404], ["validation_failed", 404]] as const) {
      expect(parseFlowSpecAdmissionPreview({ ...refused, code }, status)).toMatchObject({ outcome: "refused", code, reason: "lifetime state changed" })
    }

    for (const [code, status] of [["malformed_json", 400], ["config_invalid", 422], ["conflict_lifetime_state", 422], ["no_such_code", 409], ["internal_error", 500]] as const) {
      expect(parseFlowSpecAdmissionPreview({ ...refused, code }, status)).toBeNull()
    }
  })

  it.each([
    { checked_at: "not-a-date" }, { checked_at: null }, { mode: "unknown" }, { speaker_state: "installed" },
    { candidate: null }, { candidate: { ...result.candidate, scope: {} } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, dst_ports: null } } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, dst_prefix: "203.0.113.10/22" } } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, src_prefix: "" } } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, src_prefix: "2001:db8::/32" } } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, packet_length: { min: 1400, max: 1000 } } } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, tcp_flags: "syn" } } },
    { candidate: { ...result.candidate, scope: { ...result.candidate.scope, fragment: "all" } } },
    { candidate: { ...result.candidate, action: { action_type: "redirect" } } },
    { candidate: { ...result.candidate, action: { action_type: "police", rate_bps: 0 } } },
    { candidate: { ...result.candidate, expires_at_cap: "invalid" } },
  ])("refuses malformed, widened or unknown response fields %j", (change) => {
    expect(parseFlowSpecAdmissionPreview({ ...result, ...change }, 200)).toBeNull()
  })

  it("returns structured refusals and unavailable checks but treats malformed results as unavailable", async () => {
    for (const [status, outcome, code] of [[422, "refused", "safelisted"], [503, "unavailable", "lookup_unavailable"]] as const) {
      controller.route("POST", "/v1/mitigations/preview", () => json({ ...result, outcome, failed_check: "safelist", reason: "Safelist check", code }, status))
      await expect(previewFlowSpecAdmission(request)).resolves.toMatchObject({ outcome, code })
    }

    // An uncoded refusal is malformed, so it is shown as unavailable rather than as a decision.
    controller.route("POST", "/v1/mitigations/preview", () => json({ ...result, outcome: "refused", failed_check: "safelist", reason: "Safelist check" }, 422))
    await expect(previewFlowSpecAdmission(request)).rejects.toThrow("Admission check unavailable")

    controller.route("POST", "/v1/mitigations/preview", () => json({ ...result, checked_at: "invalid" }))

    await expect(previewFlowSpecAdmission(request)).rejects.toThrow("Admission check unavailable")
  })

  it("shows coded standby, lost-fence and rate-limit failures instead of a bare HTTP status", async () => {
    controller.route("POST", "/v1/mitigations/preview", () => json({ code: "standby", error: "controller is standby" }, 503))
    await expect(previewFlowSpecAdmission(request)).rejects.toThrow(STANDBY_MESSAGE)

    controller.route("POST", "/v1/mitigations/preview", () => json({ code: "fence_lost", error: "fence changed" }, 503))
    await expect(previewFlowSpecAdmission(request)).rejects.toThrow(FENCE_LOST_MESSAGE)

    controller.route("POST", "/v1/mitigations/preview", () => json({
      code: "rate_limited", error: "rate_limited", retry_after_seconds: 9,
    }, 429))
    await expect(previewFlowSpecAdmission(request)).rejects.toThrow("Too many requests. Retry after 9 seconds.")

    // Negative controls: without the codes these are not classified as standby, lost fence or rate limiting.
    controller.route("POST", "/v1/mitigations/preview", () => json({ error: "controller is standby" }, 503))
    await expect(previewFlowSpecAdmission(request)).rejects.toThrow("Admission check unavailable (HTTP 503)")

    controller.route("POST", "/v1/mitigations/preview", () => json({ code: "unavailable", error: "unavailable" }, 503))
    await expect(previewFlowSpecAdmission(request)).rejects.toThrow("unavailable")
  })

  it("accepts a timed-out check with or without an already prepared candidate", async () => {
    for (const candidate of [null, result.candidate]) {
      controller.route("POST", "/v1/mitigations/preview", () => json({
        ...result, outcome: "unavailable", candidate, failed_check: "timeout", code: "lookup_unavailable",
        reason: "Admission check timed out after five seconds. No intent was saved; retry the check.",
      }, 503))
      await expect(previewFlowSpecAdmission(request)).resolves.toMatchObject({
        outcome: "unavailable", candidate, failed_check: "timeout",
      })
    }

    expect(parseFlowSpecAdmissionPreview({
      ...result, outcome: "refused", failed_check: "timeout", reason: "Admission check timed out", code: "validation_failed",
    }, 422)).toBeNull()
  })
})

describe("optional controller admission check", () => {
  it("shows the exact server police rate alongside its readable shorthand", async () => {
    controller.route("POST", "/v1/mitigations/preview", () => json({ ...result, candidate: { ...result.candidate, action: { action_type: "police", rate_bps: 1048576 } } }))
    await openForm()
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Action" }), { key: "Enter" })
    fireEvent.click(await screen.findByRole("option", { name: "police" }))
    fill(/^Rate/, "1048576")
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    const region = screen.getByRole("region", { name: "Controller admission" })
    expect(await within(region).findByText("Controller checks passed")).toBeInTheDocument()
    expect(region).toHaveTextContent("then rate-limit 1.0 Mbps")
    expect(region).toHaveTextContent("Police rate: 1048576 bps")
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations/preview")[0].body ?? "")).toMatchObject({ action: "police", rate_bps: 1048576 })
  })

  it("shows the exact server candidate and evidence limits without creating intent", async () => {
    controller.route("POST", "/v1/mitigations/preview", () => json(result))
    await openForm()
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    const region = screen.getByRole("region", { name: "Controller admission" })
    expect(await within(region).findByText("Controller checks passed")).toBeInTheDocument()
    expect(region).toHaveTextContent("match destination 203.0.112.0/22 protocol udp destination-port 443 then discard")
    expect(region).toHaveTextContent("Customer allocation · POP test-pop · 300s requested · enforced")
    expect(region).toHaveTextContent("no capacity is reserved")
    expect(region).toHaveTextContent("Creation rechecks")
    expect(region).toHaveTextContent("are unobserved")
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations/preview")[0].body ?? "")).toEqual(request)
    fill(/^Destination ports/, "53")
    expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
  })

  it("requires confirmation when a direct submit preview warns and warns after create", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, warning,
      candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
    }))
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "unowned", customer_id: null }, 201))
    const view = await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    expect(screen.getByRole("alert")).toHaveTextContent(warning)
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    expect(controller.calls("POST", "/v1/mitigations/preview")).toHaveLength(1)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/unowned"))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
    expect(controller.calls("POST", "/v1/mitigations/preview")).toHaveLength(1)
    expect(await screen.findByText("Destination belongs to no customer; rule saved")).toBeInTheDocument()
    expect(screen.queryByText("Rule created")).not.toBeInTheDocument()
  })

  it("requires confirmation and keeps a known warning when a later global preview fails", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    let previews = 0
    controller.route("POST", "/v1/mitigations/preview", () => {
      previews += 1

      if (previews === 1) return json({
        ...result, warning,
        candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
      })

      return new Response("inventory unavailable", { status: 500 })
    })
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "unchecked" }, 201))
    const view = await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    expect(await screen.findByRole("alert")).toHaveTextContent(warning)
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByText("Ownership could not be checked")).toBeInTheDocument()
    expect(screen.getByRole("alert")).toHaveTextContent(warning)
    expect(screen.getByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/unchecked"))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
  })

  it("clears a pending confirmation when a recheck starts and refuses", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    let previews = 0
    let releaseRecheck: ((response: Response) => void) | undefined
    controller.route("POST", "/v1/mitigations/preview", () => {
      previews += 1

      if (previews === 1) return json({
        ...result, warning,
        candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
      })

      return new Promise<Response>(resolve => { releaseRecheck = resolve })
    })
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "stale" }, 201))
    await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    await waitFor(() => expect(releaseRecheck).toBeDefined())
    expect(screen.queryByRole("button", { name: "Create anyway" })).not.toBeInTheDocument()
    await act(async () => {
      releaseRecheck?.(json({ ...result, outcome: "refused", candidate: null, failed_check: "ownership", reason: "Address belongs to no customer", code: "not_owned" }, 422))
    })
    expect(await screen.findByText("Admission refused")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Create anyway" })).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("shows Create anyway when a submit supersedes an in-flight admission check", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    let previews = 0
    let releaseCheck: ((response: Response) => void) | undefined
    controller.route("POST", "/v1/mitigations/preview", () => {
      previews += 1

      if (previews === 1) return new Promise<Response>(resolve => { releaseCheck = resolve })

      return json({
        ...result, warning,
        candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
      })
    })
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "superseded", customer_id: null }, 201))
    const view = await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    await waitFor(() => expect(releaseCheck).toBeDefined())
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/superseded"))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
    await act(async () => {
      releaseCheck?.(json(result))
    })
  })

  it("requires confirmation when a global preview is unavailable", async () => {
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, outcome: "unavailable", candidate: null, failed_check: "ownership", reason: "Ownership inventory unavailable", code: "lookup_unavailable",
    }, 503))
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "unavailable-preview" }, 201))
    const view = await openForm()
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByText("Ownership could not be checked")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/unavailable-preview"))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
  })

  it("mentions both an unconfirmed announcement and an unowned destination in the toast", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, warning,
      candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
    }))
    controller.route("POST", "/v1/mitigations", () => json({
      mitigation_id: "both", customer_id: null, announcement_outcome: "unconfirmed",
    }, 201))
    const view = await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    fireEvent.click(await screen.findByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/both"))
    expect(await screen.findByText("Rule intent saved; announcement unconfirmed and destination belongs to no customer")).toBeInTheDocument()
    expect(screen.queryByText("Rule created")).not.toBeInTheDocument()
  })

  it("offers no Create anyway when a refused preview also carries an ownership warning", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, outcome: "refused", failed_check: "safelist", reason: "Destination matches a safelist entry", code: "safelisted", warning,
      candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
    }, 422))
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "refused-warning" }, 201))
    await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const region = screen.getByRole("region", { name: "Controller admission" })
    expect(await within(region).findByRole("alert")).toHaveTextContent(warning)
    expect(region).toHaveTextContent("Destination matches a safelist entry")
    expect(screen.queryByRole("button", { name: "Create anyway" })).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("removes Create anyway when an operator edits a form field after a warning", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, warning,
      candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
    }))
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "edited" }, 201))
    await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    fill(/^Reason/, "updated after warning")
    expect(screen.queryByRole("button", { name: "Create anyway" })).not.toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("says admission checks could not finish when the unavailable preview already has a customer", async () => {
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, outcome: "unavailable", failed_check: "timeout", reason: "Admission check timed out after five seconds.", code: "lookup_unavailable",
    }, 503))
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "timed-out" }, 201))
    const view = await openForm()
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByText("Admission checks could not finish")).toBeInTheDocument()
    expect(screen.queryByText("Ownership could not be checked")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create anyway" })).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/timed-out"))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
  })

  it("says admission checks could not finish when the unavailable preview found no customer", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, outcome: "unavailable", failed_check: "timeout", reason: "Admission check timed out after five seconds.", code: "lookup_unavailable", warning,
      candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
    }, 503))
    controller.route("POST", "/v1/mitigations", () => json({ mitigation_id: "unowned-timed-out", customer_id: null }, 201))
    const view = await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByText("Admission checks could not finish")).toBeInTheDocument()
    expect(screen.queryByText("Ownership could not be checked")).not.toBeInTheDocument()
    expect(within(screen.getByRole("region", { name: "Controller admission" })).getByRole("alert")).toHaveTextContent(warning)
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(view.router.push).toHaveBeenCalledWith("/mitigations/unowned-timed-out"))
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
  })

  it("shows an unowned-address warning in the form before creation", async () => {
    const warning = "Address 198.51.100.10 belongs to no customer in the inventory."
    controller.route("POST", "/v1/mitigations/preview", () => json({
      ...result, warning,
      candidate: { ...result.candidate, victim_ip: "198.51.100.10", customer_id: null, scope: { ...result.candidate.scope, dst_prefix: "198.51.100.10/32" } },
    }))
    await openForm()
    fill(/^Destination IP or CIDR/, "198.51.100.10")
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    const region = screen.getByRole("region", { name: "Controller admission" })
    expect(await within(region).findByRole("alert")).toHaveTextContent(warning)
    expect(within(region).getByText("Controller checks passed")).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    expect(screen.getByRole("button", { name: "Create rule" })).toBeEnabled()
  })

  it("ignores an in-flight result after any form edit", async () => {
    let release: ((response: Response) => void) | undefined
    controller.route("POST", "/v1/mitigations/preview", () => new Promise<Response>(resolve => { release = resolve }))
    await openForm()
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    await waitFor(() => expect(release).toBeDefined())
    fill(/^Reason/, "new evidence")
    await act(async () => { release?.(json(result)) })
    expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Check admission" })).toBeEnabled()
  })

  it("discards a deferred result on Cancel while preserving the form for a fresh check", async () => {
    let release: ((response: Response) => void) | undefined
    controller.route("POST", "/v1/mitigations/preview", () => new Promise<Response>(resolve => { release = resolve }))
    const onOpenChange = vi.fn()
    const view = await openForm(onOpenChange)

    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    await waitFor(() => expect(release).toBeDefined())
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
    expect(onOpenChange).toHaveBeenCalledWith(false)
    view.rerender(<FlowSpecRuleDialog open={false} onOpenChange={onOpenChange} />)
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    view.rerender(<FlowSpecRuleDialog open onOpenChange={onOpenChange} />)
    expect(screen.getByLabelText(/^Destination IP or CIDR/)).toHaveValue(request.victim_ip)
    expect(screen.getByLabelText(/^Reason/)).toHaveValue(request.reason)
    await act(async () => { release?.(json(result)) })
    expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
    expect(screen.queryByText(/^Checked /)).not.toBeInTheDocument()

    controller.route("POST", "/v1/mitigations/preview", () => json(result))
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    expect(await screen.findByText("Controller checks passed")).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations/preview")).toHaveLength(2)
  })

  it.each([[422, "refused", "Admission refused"], [503, "unavailable", "Checks unavailable"]] as const)("distinguishes %s %s", async (status, outcome, label) => {
    controller.route("POST", "/v1/mitigations/preview", () => json({ ...result, outcome, failed_check: "safelist", reason: "Protected address overlaps the destination", code: status === 422 ? "safelisted" : "lookup_unavailable" }, status))
    await openForm()
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    expect(await screen.findByText(label)).toBeInTheDocument()
    expect(screen.getByText("Protected address overlaps the destination")).toBeInTheDocument()
    expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Create rule" })).toBeEnabled()
  })

  it("keeps a malformed date or candidate from crashing or showing success", async () => {
    controller.route("POST", "/v1/mitigations/preview", () => json({ ...result, checked_at: "invalid", candidate: {} }))
    await openForm()
    fireEvent.click(screen.getByRole("button", { name: "Check admission" }))
    expect(await screen.findByText(/Admission check unavailable/)).toBeInTheDocument()
    expect(screen.queryByText("Controller checks passed")).not.toBeInTheDocument()
  })
})
