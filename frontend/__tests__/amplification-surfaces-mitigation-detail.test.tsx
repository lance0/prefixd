import { choose } from "./support/native-select"
import { Suspense } from "react"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import MitigationDetailPage from "@/app/(dashboard)/mitigations/[id]/page"
import { AddRuleForms } from "@/components/dashboard/add-rule"
import { FlowSpecRuleDialog, toRequest, validateRule, type RuleForm } from "@/components/dashboard/flowspec-rule-dialog"
import { describeMatch, formatFlowSpecRule } from "@/components/dashboard/flowspec-preview"
import { RulesView } from "@/components/dashboard/rules-view"
import { createMitigation, DEFAULT_REQUEST_TIMEOUT_MS, FENCE_LOST_MESSAGE, STANDBY_MESSAGE } from "@/lib/api"
import { deferred, json, operatorResponse, renderApp, settle, signIn, timeoutWithTestClock, useFakeController } from "./support/fake-controller"
import { addByHand, itemButton, itemIds } from "./support/list-page"
import {
  createdAt, fragmentRule, installAmplificationEnvironment, lengthRule, rule, sourcePortRule, validForm,
} from "./support/amplification-surfaces"

const controller = useFakeController()

installAmplificationEnvironment(controller)

describe("amplification match display", () => {
  it("shows every component on the detail page and links rules from the same event", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", `/v1/mitigations/${sourcePortRule.mitigation_id}`, () => json(sourcePortRule))
    await act(async () => {
      renderApp(
        <Suspense fallback={<p>Loading...</p>}>
          <MitigationDetailPage params={Promise.resolve({ id: sourcePortRule.mitigation_id })} />
        </Suspense>,
        { url: `/mitigations/${sourcePortRule.mitigation_id}` },
      )
    })
    const inFull = await screen.findByRole("region", { name: "The rule in full" })
    expect(inFull).toHaveTextContent("UDP from 198.51.100.0/24 src 123, 389, 1900, 3702, 5353, 11211 to 203.0.113.10")
    expect(inFull).toHaveTextContent("source-port 123,389,1900,3702,5353,11211 then discard")

    const siblings = await screen.findByRole("region", { name: "Other rules from the same report" })
    expect(controller.calls("GET", "/v1/mitigations").some((call) => call.query.get("victim_ip") === "203.0.113.10")).toBe(true)
    // Only the rule with the same triggering event is a sibling.
    expect(within(siblings).getByRole("link", { name: "UDP non-first fragments" })).toHaveAttribute("href", `/mitigations/${fragmentRule.mitigation_id}`)
    expect(within(siblings).queryByText(/11211 length/)).not.toBeInTheDocument()
  })

  it("shows fragment and packet-length fields for those rules", async () => {
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", `/v1/mitigations/${lengthRule.mitigation_id}`, () => json(lengthRule))
    await act(async () => {
      renderApp(
        <Suspense fallback={<p>Loading...</p>}>
          <MitigationDetailPage params={Promise.resolve({ id: lengthRule.mitigation_id })} />
        </Suspense>,
        { url: `/mitigations/${lengthRule.mitigation_id}` },
      )
    })
    const inFull = await screen.findByRole("region", { name: "The rule in full" })
    expect(inFull).toHaveTextContent("length 1000–65535 B to")
    expect(inFull).toHaveTextContent("packet-length 1000-65535")
    expect(inFull).not.toHaveTextContent("fragment")
  })

  it("shows TCP flags on the detail page, in the summary and in the rule", async () => {
    const synRule = rule("00000000-0000-4000-8000-000000000009", {
      vector: "syn_flood", protocol: 6, dst_ports: [443], src_ports: undefined,
      tcp_flags: { not_set: ["ack"], set: ["syn"] },
    })

    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", `/v1/mitigations/${synRule.mitigation_id}`, () => json(synRule))
    await act(async () => {
      renderApp(
        <Suspense fallback={<p>Loading...</p>}>
          <MitigationDetailPage params={Promise.resolve({ id: synRule.mitigation_id })} />
        </Suspense>,
        { url: `/mitigations/${synRule.mitigation_id}` },
      )
    })
    const inFull = await screen.findByRole("region", { name: "The rule in full" })
    expect(inFull).toHaveTextContent("TCP dst 443 flags SYN !ACK to")
    expect(inFull).toHaveTextContent("destination-port 443 tcp-flags SYN !ACK then discard")
    expect(describeMatch({ protocol: 6, dst_ports: [], tcp_flags: { set: ["ack", "syn"] }, src_prefix: "203.0.113.1/32", action_type: "discard" }))
      .toBe("TCP from 203.0.113.1/32 flags SYN+ACK")
    expect(describeMatch({ protocol: 6, dst_ports: [], action_type: "discard" })).toBe("all TCP")
  })
})

describe("manual rule validation", () => {
  const guardrails = { maxPorts: 8, allowFragmentMatch: false, allowPacketLengthMatch: false }

  it("admits aligned destination CIDRs only within explicit prefix bounds", () => {
    const allowed = { maxPorts: 5, dstPrefixMinlen: 22, dstPrefixMaxlen: 32, dstPrefixMinlenV6: 48, dstPrefixMaxlenV6: 128, allowSrcPrefixMatch: true }

    for (const [victimIp, srcPrefix] of [["203.0.112.0/22", "198.51.100.0/24"], ["2001:db8:1234::/48", "2001:db8:ffff::/64"]]) {
      const form = { ...validForm, victimIp, srcPrefix, dstPorts: "443" }
      expect(validateRule(form, allowed)).toEqual({})
      expect(toRequest(form)).toMatchObject({ victim_ip: victimIp, src_prefix: srcPrefix, dst_ports: [443], src_ports: [123, 389] })
    }

    expect(validateRule({ ...validForm, victimIp: "203.0.112.0/22" }, { maxPorts: 5, dstPrefixMinlen: 32 }).victimIp).toContain("dst_prefix_minlen=32")
    expect(validateRule({ ...validForm, victimIp: "2001:db8:1234::/48" }, { maxPorts: 5, dstPrefixMinlenV6: 128 }).victimIp).toContain("dst_prefix_minlen_v6=128")
    expect(validateRule({ ...validForm, victimIp: "203.0.113.1/22" }, allowed).victimIp).toContain("203.0.112.0/22")
    expect(validateRule({ ...validForm, victimIp: "2001:db8:1234::1/48" }, allowed).victimIp).toContain("2001:db8:1234::/48")
  })

  it("keeps source CIDR independent of the UDP-only components and preserves it in requests and displays", () => {
    for (const [victimIp, srcPrefix] of [["203.0.113.10", "198.51.100.9/24"], ["2001:db8::1", "2001:db8:1::/64"]]) {
      const form = { ...validForm, victimIp, srcPrefix, protocol: "tcp", srcPorts: "" }
      expect(validateRule(form, { maxPorts: 5, allowSrcPrefixMatch: true })).toEqual({})
      expect(toRequest(form).src_prefix).toBe(srcPrefix)
      expect(validateRule(form, { maxPorts: 5, allowSrcPrefixMatch: false }).srcPrefix).toContain("allow_src_prefix_match=false")
      const fields = { dst_prefix: `${victimIp}/${victimIp.includes(":") ? 128 : 32}`, src_prefix: srcPrefix, protocol: 6, dst_ports: [], action_type: "discard", rate_bps: null }
      expect(describeMatch(fields)).toBe(`TCP from ${srcPrefix}`)
      expect(formatFlowSpecRule(fields)).toContain(`source ${srcPrefix} protocol tcp`)
    }

    expect(toRequest({ ...validForm, srcPrefix: "  " })).not.toHaveProperty("src_prefix")
  })

  it.each(["198.51.100.1", "198.51.100.1/33", "2001:db8::/64", "bad/24", "198.51.100.0/24/0", "1:2:3/64"])("refuses malformed or foreign-family source %s", (srcPrefix) => {
    expect(validateRule({ ...validForm, srcPrefix }, { maxPorts: 5 }).srcPrefix).toBeTruthy()
  })

  it.each<[string, Partial<RuleForm>, keyof RuleForm, string]>([
    ["source ports need UDP", { protocol: "tcp" }, "protocol", "require protocol UDP"],
    ["ports and fragment never share a rule", { nonFirstFragments: true }, "nonFirstFragments", "cannot share a rule"],
    ["fragments need the opt-in", { srcPorts: "", nonFirstFragments: true }, "nonFirstFragments", "guardrails.allow_fragment_match=false"],
    ["length needs source ports", { srcPorts: "", lengthMin: "1000", lengthMax: "65535" }, "lengthMin", "requires source ports"],
    ["length min must exceed the IPv4 header floor", { lengthMin: "28", lengthMax: "65535" }, "lengthMin", "min above 28"],
    ["length min must exceed the IPv6 header floor", { victimIp: "2001:db8::10", lengthMin: "48", lengthMax: "65535" }, "lengthMin", "min above 48"],
    ["length needs the opt-in", { lengthMin: "1000", lengthMax: "65535" }, "lengthMin", "guardrails.allow_packet_length_match=false"],
    ["source ports are capped by max_ports", { srcPorts: "1,2,3,4,5,6,7,8,9" }, "srcPorts", "guardrails.max_ports=8"],
    ["ports are u16", { srcPorts: "65536" }, "srcPorts", "0-65535"],
    ["ICMP must match the address family", { victimIp: "2001:db8::10", protocol: "icmp", srcPorts: "" }, "protocol", "address family"],
    ["ICMP has no ports", { protocol: "icmp", srcPorts: "", dstPorts: "2048" }, "dstPorts", "icmp has no ports"],
    ["ICMPv6 has no ports", { victimIp: "2001:db8::10", protocol: "icmpv6", srcPorts: "", dstPorts: "2048" }, "dstPorts", "icmpv6 has no ports"],
  ])("%s", (_label, change, field, message) => {
    expect(validateRule({ ...validForm, ...change }, guardrails)[field]).toContain(message)
  })

  it("counts repeated destination ports once", () => {
    expect(validateRule({ ...validForm, dstPorts: "1,2,3,4,5,1" }, { maxPorts: 5 })).toEqual({})
    expect(validateRule({ ...validForm, dstPorts: "1,2,3,4,5,6,1" }, { maxPorts: 5 }).dstPorts).toContain("Too many ports: 6")
  })

  it("accepts each component once its guardrail allows it", () => {
    const allowed = { maxPorts: 8, allowFragmentMatch: true, allowPacketLengthMatch: true }
    expect(validateRule(validForm, allowed)).toEqual({})
    expect(validateRule({ ...validForm, srcPorts: "", nonFirstFragments: true }, allowed)).toEqual({})
    expect(validateRule({ ...validForm, srcPorts: "11211", lengthMin: "1000", lengthMax: "65535" }, allowed)).toEqual({})
    // Duplicates count once, as the controller canonicalises them.
    expect(validateRule({ ...validForm, srcPorts: "1,2,3,4,5,6,7,8,8" }, allowed)).toEqual({})
    // Without loaded settings the opt-ins are left to the controller.
    expect(validateRule({ ...validForm, srcPorts: "", nonFirstFragments: true }, { maxPorts: 8 })).toEqual({})
  })
})

describe("manual rule dialog", () => {
  function fill(label: RegExp, value: string) {
    fireEvent.change(screen.getByLabelText(label), { target: { value } })
  }

  function serveOwnedPreview(victim = "203.0.113.10", dstPrefix = `${victim}/32`) {
    controller.route("POST", "/v1/mitigations/preview", () => json({
      outcome: "admissible", checked_at: createdAt, mode: "enforced", speaker_state: "unobserved",
      candidate: {
        victim_ip: victim, customer_id: "customer-1", service_id: null, pop: "test-pop",
        scope: { dst_prefix: dstPrefix, protocol: 17, dst_ports: [] },
        action: { action_type: "discard" }, ttl_seconds: 300, expires_at_cap: null,
      },
      failed_check: null, reason: null,
    }))
  }

  it("shows an unsupported source prefix reason and sends no create", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8, allow_src_prefix_match: true } }, loaded_at: createdAt }))
    controller.route("GET", "/v1/health/detail", () => json({ gobgp: { status: "connected" }, speaker: { capabilities: { flowspec_match: { source_prefix: false } } } }))
    serveOwnedPreview()
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Source prefix/, "198.51.100.0/24")
    fill(/^Reason/, "source filtered")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("This controller does not support source prefix matching.")
    expect(alert).not.toHaveTextContent("The outcome is unknown")
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("reports a network failure on the create itself as unknown", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: createdAt }))
    controller.route("POST", "/v1/mitigations", () => Promise.reject(new TypeError("network offline")))
    serveOwnedPreview()
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Reason/, "network lost")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("The outcome is unknown; refresh before retrying.")
    expect(alert).not.toHaveTextContent("network offline")
  })

  it("reports an unanswered create as unknown and lets the operator close the dialog", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: createdAt }))
    const pending = deferred<Response>()
    controller.route("POST", "/v1/mitigations", () => pending.promise)
    serveOwnedPreview()
    const close = vi.fn()
    renderApp(<FlowSpecRuleDialog open onOpenChange={close} />, { withoutAuth: true })
    await settle()
    vi.useFakeTimers()
    const timeout = timeoutWithTestClock()

    try {
      fill(/^Destination IP or CIDR/, "203.0.113.10")
      fill(/^Reason/, "unanswered create")
      fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
      await act(async () => {})
      expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(1)
      expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled()

      await act(() => vi.advanceTimersByTimeAsync(DEFAULT_REQUEST_TIMEOUT_MS))
      const alert = screen.getByRole("alert")
      expect(alert).toHaveTextContent("The outcome is unknown; refresh before retrying.")
      expect(screen.getByRole("button", { name: "Cancel" })).toBeEnabled()
      fireEvent.click(screen.getByRole("button", { name: "Cancel" }))
      expect(close).toHaveBeenCalledWith(false)
    } finally {
      timeout.mockRestore()
      // Let jsdom finish the pending render frame before replacing its clock.
      await act(() => vi.runOnlyPendingTimersAsync())
      vi.clearAllTimers()
      vi.useRealTimers()
    }
  })

  it.each([502, 504])("reports HTTP %i on create as unknown", async (status) => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: createdAt }))
    controller.route("POST", "/v1/mitigations", () => new Response("gateway error", { status }))
    serveOwnedPreview()
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Reason/, "proxy failure")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("The outcome is unknown; refresh before retrying.")
    expect(alert).not.toHaveTextContent(/API error/)
  })

  it.each([["empty", ""], ["empty object", "{}"]])("reports an incomplete %s create response as unknown", async (_label, body) => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8 } }, loaded_at: createdAt }))
    controller.route("POST", "/v1/mitigations", () => new Response(body, { status: 200 }))
    serveOwnedPreview()
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Reason/, "incomplete response")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("The outcome is unknown; refresh before retrying.")
    expect(alert).not.toHaveTextContent(/API error|Cannot read/)
  })

  it("completes from the keyboard and posts the source ports", async () => {
    controller.route("GET", "/v1/health/detail", () => json({ gobgp: { status: "connected" }, speaker: { capabilities: { flowspec_match: { source_prefix: true } } } }))
    controller.route("POST", "/v1/mitigations", () => json(sourcePortRule, 201))
    serveOwnedPreview()
    signIn(controller, "credentials", operatorResponse("operator"))
    let router: ReturnType<typeof renderApp>["router"] | undefined
    await act(async () => {
      router = renderApp(<><RulesView /><AddRuleForms /></>, { url: "/mitigations" }).router
    })
    await addByHand(/^Custom rule/)
    const dialog = await screen.findByRole("dialog", { name: "Add a custom rule" })
    // Focus moves into the dialog, and every control is reachable in reading order.
    await waitFor(() => expect(within(dialog).getByLabelText(/^Destination IP or CIDR/)).toHaveFocus())
    const order = Array.from(dialog.querySelectorAll<HTMLElement>("input, button, select")).filter((element) => element.tabIndex >= 0)
    expect(order.map((element) => element.getAttribute("id") ?? element.textContent?.trim())).toEqual([
      "fs-ip", "fs-protocol", "fs-dst", "fs-src-prefix", "fs-src", "fs-length-min", "fs-length-max", "fs-fragment", "fs-action",
      "fs-ttl", "fs-reason", "Check admission", "Cancel", "Create rule", "Close",
    ])
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Source prefix/, "198.51.100.0/24")
    fill(/^Source ports/, "389, 123")
    fill(/^Reason/, "NTP and CLDAP reflection")
    // Enter in a field submits the form.
    fireEvent.submit(within(dialog).getByLabelText(/^Reason/).closest("form")!)
    await waitFor(() => expect(router?.push).toHaveBeenCalledWith(`/mitigations/${sourcePortRule.mitigation_id}`))
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations")[0].body ?? "")).toEqual({
      victim_ip: "203.0.113.10", protocol: "udp", action: "discard", ttl_seconds: 1800,
      reason: "NTP and CLDAP reflection", src_prefix: "198.51.100.0/24", src_ports: [389, 123],
    })
  })

  it.each([null, undefined])("applies effective host-only IPv6 bounds when loaded settings contain %s", async (bound) => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { dst_prefix_minlen: 32, dst_prefix_maxlen: 32, dst_prefix_minlen_v6: bound, dst_prefix_maxlen_v6: bound } }, loaded_at: createdAt }))
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "2001:db8:1234::/48")
    fill(/^Reason/, "subnet attack")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByText(/dst_prefix_minlen_v6=128/)).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("previews a subnet's complete match, policing scope and expiry before posting", async () => {
    const subnetRule = rule("subnet", { victim_ip: "203.0.112.0/22", dst_prefix: "203.0.112.0/22", dst_ports: [443], action_type: "police", rate_bps: 8_000_000 })
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { dst_prefix_minlen: 22, dst_prefix_maxlen: 32 } }, loaded_at: createdAt }))
    controller.route("POST", "/v1/mitigations", () => json(subnetRule, 201))
    const { router } = renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "203.0.112.0/22")
    fill(/^Destination ports/, "443")
    fill(/^Reason/, "UDP port 443 subnet attack")
    await choose(screen.getByRole("combobox", { name: "Action" }), "Limit (police)")
    fill(/^Rate/, "8000000")
    const preview = screen.getByRole("region", { name: "What will be added" })
    expect(preview).toHaveTextContent("match destination 203.0.112.0/22 protocol udp destination-port 443 then rate-limit 8.0 Mbps")
    expect(preview).toHaveTextContent("Limit UDP port 443 to 8 Mbps")
    expect(preview).toHaveTextContent(/Ends at .+, after 30 minutes/)
    expect(preview).toHaveTextContent("across the whole destination")
    fill(/^Destination ports/, "invalid")
    expect(preview).toHaveTextContent("Enter a destination and an action to see the rule.")
    expect(preview).not.toHaveTextContent("then rate-limit")
    fill(/^Destination ports/, "443")
    fireEvent.submit(screen.getByLabelText(/^Reason/).closest("form")!)
    expect(await screen.findByText("Ownership could not be checked")).toBeInTheDocument()
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
    fireEvent.click(screen.getByRole("button", { name: "Create anyway" }))
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/mitigations/subnet"))
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations")[0].body ?? "")).toMatchObject({ victim_ip: "203.0.112.0/22", protocol: "udp", dst_ports: [443], action: "police", rate_bps: 8_000_000, ttl_seconds: 1800 })
  })

  it("names the source on the panel and page without offering history for any destination", async () => {
    const source = rule("source", { victim_ip: "any", dst_prefix: "", src_prefix: "198.51.100.0/24" })
    const name = "198.51.100.0/24 → any"
    signIn(controller, "credentials", operatorResponse("operator"))
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [source], count: 1, has_more: false, next_cursor: null }))
    controller.route("GET", "/v1/mitigations/source", () => json(source))
    const list = renderApp(<RulesView />, { url: "/mitigations?id=source" })
    expect(await screen.findByRole("heading", { level: 2, name })).toBeVisible()
    expect(screen.queryByRole("link", { name: "History of this address" })).toBeNull()
    list.unmount()
    renderApp(<Suspense><MitigationDetailPage params={Promise.resolve({ id: "source" })} /></Suspense>, { url: "/mitigations/source" })
    expect(await screen.findByRole("heading", { level: 1, name })).toBeVisible()
  })

  it("explains viewer access on Rules and in details while keeping host history available", async () => {
    signIn(controller, "credentials", operatorResponse("viewer"))
    controller.route("GET", `/v1/mitigations/${sourcePortRule.mitigation_id}`, () => json(sourcePortRule))
    renderApp(<RulesView />, { url: "/mitigations" })
    expect(await screen.findByText(/Only an operator or admin can add or change rules/)).toBeVisible()
    fireEvent.click(itemButton(sourcePortRule.mitigation_id))
    expect(await screen.findByText("Only an operator or admin can change this rule.")).toBeVisible()
    expect(screen.getByRole("link", { name: "History of this address" })).toHaveAttribute("href", "/ip-history?ip=203.0.113.10")
    expect(screen.queryByRole("button", { name: "Withdraw" })).toBeNull()
  })

  it("keeps subnet list links and incident reports on the exact CIDR", async () => {
    const subnetRule = rule("cidr-rule", { victim_ip: "203.0.112.0/22", dst_prefix: "203.0.112.0/22", dst_ports: [443] })
    controller.route("GET", "/v1/mitigations", () => json({ mitigations: [subnetRule], count: 1, has_more: false, next_cursor: null }))
    signIn(controller, "credentials", operatorResponse("operator"))
    const list = renderApp(<RulesView />, { url: "/mitigations" })
    await waitFor(() => expect(itemIds()).toEqual(["cidr-rule"]))
    fireEvent.click(itemButton("cidr-rule"))
    expect(screen.queryByRole("link", { name: "History of this address" })).toBeNull()
    expect(await screen.findByRole("link", { name: "Open the full page" })).toHaveAttribute("href", "/mitigations/cidr-rule")
    expect(document.querySelector('a[href*="ip-history?ip=203.0"]')).toBeNull()
    list.unmount()
    controller.route("GET", "/v1/mitigations/cidr-rule", () => json(subnetRule))
    controller.route("GET", "/v1/reports/incident", () => new Response("# Exact CIDR incident", { headers: { "Content-Type": "text/markdown" } }))
    await act(async () => {
      renderApp(<Suspense fallback={<p>Loading...</p>}><MitigationDetailPage params={Promise.resolve({ id: "cidr-rule" })} /></Suspense>, { url: "/mitigations/cidr-rule" })
    })
    const inFull = await screen.findByRole("region", { name: "The rule in full" })
    expect(inFull).toHaveTextContent("Reports and rules for single addresses in it are not part of them.")
    expect(document.querySelector('a[href*="ip-history?ip=203.0"]')).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Report" }))
    await screen.findByText("# Exact CIDR incident")
    expect(controller.calls("GET", "/v1/reports/incident")[0].query.get("mitigation_id")).toBe("cidr-rule")
    expect(controller.calls("GET", "/v1/reports/incident")[0].query.has("ip")).toBe(false)
  })

  it.each([undefined, false, "error"])("never posts a source selector when controller support is %s", async (support) => {
    controller.route("GET", "/v1/health/detail", () => support === "error" ? json({ code: "storage_unavailable", error: "unavailable" }, 503) : json({ gobgp: { status: "connected" }, speaker: { capabilities: { flowspec_match: { source_prefix: support } } } }))
    const request = toRequest({ ...validForm, srcPrefix: "198.51.100.0/24" })
    await expect(createMitigation(request)).rejects.toThrow(support === "error" ? /unavailable/ : /does not support/)
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("names the guardrail from settings and sends nothing until it is fixed", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: { guardrails: { max_ports: 8, allow_fragment_match: false, allow_packet_length_match: true } }, loaded_at: createdAt }))
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    await settle()
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Reason/, "fragment tail")
    fireEvent.click(screen.getByRole("checkbox", { name: "Match non-first fragments only" }))
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    expect(await screen.findByText(/guardrails\.allow_fragment_match=false/)).toBeInTheDocument()
    expect(screen.getByRole("checkbox", { name: "Match non-first fragments only" })).toHaveAccessibleDescription(/allow_fragment_match/)
    expect(controller.calls("POST", "/v1/mitigations")).toHaveLength(0)
  })

  it("shows the controller's coded guardrail refusal verbatim and stays open", async () => {
    controller.route("POST", "/v1/mitigations", () => json({
      code: "packet_length_match_not_allowed",
      error: "guardrail violation: packet length matching not allowed (guardrails.allow_packet_length_match=false)",
    }, 422))
    serveOwnedPreview()
    const close = vi.fn()
    renderApp(<FlowSpecRuleDialog open onOpenChange={close} />, { withoutAuth: true })
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Source ports/, "11211")
    fill(/Minimum packet length/, "1000")
    fill(/Maximum packet length/, "65535")
    fill(/^Reason/, "memcached")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("guardrails.allow_packet_length_match=false")
    expect(alert).not.toHaveTextContent("API error")
    expect(JSON.parse(controller.calls("POST", "/v1/mitigations")[0].body ?? "")).toEqual(expect.objectContaining({
      src_ports: [11211], packet_length: { min: 1000, max: 65535 },
    }))
    expect(close).not.toHaveBeenCalled()
  })

  it("shows coded quota, rate and standby failures and reads the error field without showing raw JSON", async () => {
    const cases = [
      [422, { code: "quota_exceeded", error: "quota exceeded: active (8/8)" }, "quota exceeded: active (8/8)"],
      [429, { code: "rate_limited", error: "rate_limited", retry_after_seconds: 5 }, "Too many requests. Retry after 5 seconds."],
      [503, { code: "standby", error: "standby wording" }, STANDBY_MESSAGE],
      [503, { code: "fence_lost", error: "fence wording" }, FENCE_LOST_MESSAGE],
    ] as const

    for (const [status, body, expected] of cases) {
      controller.route("POST", "/v1/mitigations", () => json(body, status))
      serveOwnedPreview()
      const view = renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
      fill(/^Destination IP or CIDR/, "203.0.113.10")
      fill(/^Reason/, "quota or limit")
      fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
      const alert = await screen.findByRole("alert")
      expect(alert).toHaveTextContent(expected)
      expect(alert).not.toHaveTextContent("API error")
      view.unmount()
    }

    controller.route("POST", "/v1/mitigations", () => json({
      error: "quota exceeded: active (8/8)",
      details: { reason: "submitted value 203.0.113.10" },
      echo: "submitted value 203.0.113.10",
    }, 422))
    serveOwnedPreview()
    renderApp(<FlowSpecRuleDialog open onOpenChange={vi.fn()} />, { withoutAuth: true })
    fill(/^Destination IP or CIDR/, "203.0.113.10")
    fill(/^Reason/, "uncoded quota")
    fireEvent.click(screen.getByRole("button", { name: "Create rule" }))
    const alert = await screen.findByRole("alert")
    expect(alert).toHaveTextContent("quota exceeded: active (8/8)")
    expect(alert).not.toHaveTextContent("submitted value")
    expect(alert).not.toHaveTextContent('"error"')
  })
})
