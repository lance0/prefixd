import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { PlaybookYamlEditor } from "@/components/dashboard/playbook-yaml-editor"
import type { ConfigPlaybook } from "@/lib/api"
import { operatorResponse, signIn, useFakeController } from "./support/fake-controller"
import { itemButton } from "./support/list-page"
import { editPlaybook, openPlaybook, renderEditor } from "./support/playbook-editor"

// Shaped like GET /v1/config/playbooks: every optional field is present as null.
const fromApi = [
  {
    name: "udp_flood_police_first",
    mode: "enforce",
    match: { vector: "udp_flood", require_top_ports: false },
    correlation: null,
    steps: [
      { action: "police", rate_bps: 5000000, ttl_seconds: 1800, require_confidence_at_least: null, require_persistence_seconds: null },
      { action: "discard", rate_bps: null, ttl_seconds: 1800, require_confidence_at_least: 0.7, require_persistence_seconds: 120 },
    ],
  },
  {
    name: "syn_flood_police",
    mode: "enforce",
    match: { vector: "syn_flood", require_top_ports: false },
    correlation: { min_sources: 2, confidence_threshold: null, confidence_decay_half_life_seconds: null },
    steps: [{ action: "police", rate_bps: 10000000, ttl_seconds: 1800, require_confidence_at_least: null, require_persistence_seconds: null }],
  },
] satisfies ConfigPlaybook[]

const controller = useFakeController()

beforeEach(() => signIn(controller, "credentials", operatorResponse("admin")))

afterEach(cleanup)

/** The YAML editor's textarea, checked rather than asserted. */
function yamlText(): string {
  const textbox = screen.getByRole("textbox")

  if (!(textbox instanceof HTMLTextAreaElement)) throw new Error("expected the YAML textarea")

  return textbox.value
}

describe("playbook form editor", () => {
  it("is clean on load when the API sends null optional fields and a correlation key", () => {
    renderEditor({ playbooks: fromApi, onSave: vi.fn() })
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument()
    // No buttons that can do nothing.
    expect(screen.queryByRole("button", { name: /Save all/ })).not.toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Discard/ })).not.toBeInTheDocument()
  })

  it("marks a real edit dirty and saves without dropping correlation overrides", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    renderEditor({ playbooks: fromApi, onSave })
    openPlaybook("udp_flood_police_first")
    fireEvent.click(screen.getByRole("button", { name: "Remove playbook udp_flood_police_first" }))
    expect(screen.getByText("Unsaved changes")).toBeInTheDocument()

    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0]).toEqual([fromApi[1]])
  })
})

describe("playbook YAML editor", () => {
  it("round-trips a correlation override and omits unset fields", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={fromApi} onSave={onSave} saving={false} />)
    const text = yamlText()
    expect(text).toContain("min_sources: 2")
    expect(text).not.toContain("confidence_threshold")
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument()

    fireEvent.change(screen.getByRole("textbox"), { target: { value: text.replace("ttl_seconds: 1800", "ttl_seconds: 900") } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0][1].correlation).toEqual({ min_sources: 2 })
  })
})

describe("match fields", () => {
  const match = {
    vector: "udp_flood", require_top_ports: false, scope: "host",
    source: "fastnetmon", customer_id: "cust_example", service_id: "svc_dns", min_pps: 500000, min_bps: Number.MAX_SAFE_INTEGER,
  } as const

  const matched = [{ ...fromApi[0], match }, fromApi[1]] satisfies ConfigPlaybook[]

  it("survive a form edit of the same playbook", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    renderEditor({ playbooks: matched, onSave })
    editPlaybook("udp_flood_police_first")
    fireEvent.click(screen.getByRole("checkbox"))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0][0].match).toEqual({ ...match, require_top_ports: true })
    expect(JSON.stringify(onSave.mock.calls[0][0])).toContain('"min_bps":9007199254740991')
  })

  it("omits cleared keys and keeps zero as a real floor", async () => {
    const onSave = vi.fn()
    renderEditor({ playbooks: matched, onSave })
    editPlaybook("udp_flood_police_first")
    fireEvent.change(screen.getByLabelText("Detector"), { target: { value: "" } })
    fireEvent.change(screen.getByLabelText(/Minimum packets/), { target: { value: "0" } })
    const bits = screen.getByLabelText(/Minimum bits/)
    fireEvent.change(bits, { target: { value: "5000000000" } })
    expect(bits).toHaveAccessibleDescription(/^5\sGbps$/)
    expect(screen.getByLabelText(/Minimum packets/)).toHaveAccessibleDescription(/Requires a reported value/)
    fireEvent.change(bits, { target: { value: "5000000001" } })
    expect(bits).toHaveAccessibleDescription(/^≈ 5\sGbps$/)
    fireEvent.change(bits, { target: { value: "" } })
    expect(bits).toHaveAccessibleDescription("No minimum")
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledOnce())
    const saved = onSave.mock.calls[0][0][0].match
    expect(saved).not.toHaveProperty("source")
    expect(saved).not.toHaveProperty("min_bps")
    expect(saved.min_pps).toBe(0)
  })

  it("keeps an unknown customer and service through a source edit", async () => {
    const onSave = vi.fn()
    renderEditor({ playbooks: matched, customers: [], onSave })
    editPlaybook("udp_flood_police_first")
    expect(screen.getByLabelText("Customer")).toHaveTextContent("cust_example")
    expect(screen.getByLabelText("Service")).toHaveTextContent("svc_dns")
    expect(screen.getByLabelText("Customer")).toHaveAccessibleDescription(/matches nothing/)
    fireEvent.change(screen.getByLabelText("Detector"), { target: { value: "CaseSensitive" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(screen.getByText(/so this playbook matches nothing/)).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledOnce())
    expect(onSave.mock.calls[0][0][0].match).toEqual({ ...match, source: "CaseSensitive" })
  })

  it("blocks invalid floor text instead of widening the playbook", () => {
    const onSave = vi.fn()
    renderEditor({ playbooks: matched, onSave })
    editPlaybook("udp_flood_police_first")
    fireEvent.click(screen.getByRole("checkbox"))

    for (const field of screen.getAllByLabelText(/^Minimum (bits|packets)/)) {
      for (const value of ["-1", "1.0", "1e3", "9007199254740992", "9007199254740991.1", "  "]) {
        fireEvent.change(field, { target: { value } })
        expect(field).toHaveAttribute("aria-invalid", "true")
        expect(screen.getByRole("button", { name: /Save all/ })).toBeDisabled()
        expect(screen.getByRole("button", { name: "Done" })).toBeDisabled()
      }

      fireEvent.change(field, { target: { value: "9007199254740991" } })
      expect(screen.getByRole("button", { name: /Save all/ })).toBeEnabled()
    }

    expect(onSave).not.toHaveBeenCalled()
  })

  it("places the controller refusal on the reordered playbook and clears it on correction", async () => {
    const message = 'playbook[1] ("udp_flood_police_first") can never be selected: playbook[0] comes first'
    const onSave = vi.fn().mockRejectedValue(new Error(message))
    renderEditor({ playbooks: matched, onSave })
    openPlaybook("udp_flood_police_first")
    fireEvent.click(screen.getByRole("button", { name: "Move udp_flood_police_first down" }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(onSave.mock.calls[0][0]).toEqual([matched[1], matched[0]])
    const error = await screen.findByText(message)
    expect(itemButton("udp_flood_police_first").closest("li")).toContainElement(error)
    fireEvent.click(screen.getByRole("button", { name: "Move udp_flood_police_first up" }))
    expect(screen.queryByText(message)).toBeNull()
    expect(screen.queryByRole("button", { name: /Save all/ })).not.toBeInTheDocument()
  })

  it("retains a noncoverage refusal on edit until discard", async () => {
    const onSave = vi.fn().mockRejectedValue(new Error("Playbook storage unavailable"))
    renderEditor({ playbooks: matched, onSave })
    editPlaybook("udp_flood_police_first")
    const source = screen.getByLabelText("Detector")
    fireEvent.change(source, { target: { value: "first" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    expect(await screen.findByText("Playbook storage unavailable")).toBeVisible()
    fireEvent.change(source, { target: { value: "third" } })
    expect(screen.getByText("Playbook storage unavailable")).toBeVisible()
    fireEvent.click(screen.getByRole("button", { name: "Discard" }))
    expect(screen.queryByText("Playbook storage unavailable")).toBeNull()
  })

  it("survive a YAML edit", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={matched} onSave={onSave} saving={false} />)
    fireEvent.change(screen.getByRole("textbox"), { target: { value: yamlText().replace("ttl_seconds: 1800", "ttl_seconds: 900") } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0][0].match).toEqual(match)
    expect(JSON.stringify(onSave.mock.calls[0][0])).toContain('"min_bps":9007199254740991')
  })

  // What the controller receives must still be a value it refuses: over the limit, fractional,
  // null or a string. A literal that would round to an allowed integer is stopped here.
  it.each([
    ["9007199254740992", "9007199254740992"],
    ["9007199254740993", "9007199254740992"],
    ["18446744073709551615", "18446744073709552000"],
    ["0x20000000000001", "9007199254740992"],
    ["1e400", '"1e400"'],
    ["9".repeat(400), `"${"9".repeat(400)}"`],
    [".inf", "null"],
    [".nan", "null"],
    ["500000.5", "500000.5"],
    ["9007199254740991.4", null],
    ["4503599627370497.5", null],
    ["9007199254740990999e-3", null],
    ["500000.00000000000000001", null],
  ])("never turns a typed floor of %s into an allowed one", async (typed, sent) => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={matched} onSave={onSave} saving={false} />)
    fireEvent.change(screen.getByRole("textbox"), { target: { value: yamlText().replace("min_bps: 9007199254740991", `min_bps: ${typed}`) } })
    const apply = screen.getByRole("button", { name: "Apply" })

    if (sent === null) {
      expect(apply).toBeDisabled()
      expect(screen.getByText(/YAML parse error/)).toBeVisible()
    } else {
      fireEvent.click(apply)
      await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
      expect(JSON.stringify(onSave.mock.calls[0][0])).toContain(`"min_bps":${sent}`)
    }
  })

  it.each([["5e5", 500000], ["1.5e3", 1500], ["500000.0", 500000]])("still accepts %s, which is a whole number", async (typed, value) => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={matched} onSave={onSave} saving={false} />)
    fireEvent.change(screen.getByRole("textbox"), { target: { value: yamlText().replace("min_pps: 500000", `min_pps: ${typed}`) } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0][0].match.min_pps).toBe(value)
  })
})

describe("unexecuted steps", () => {
  it("marks only steps after the first as not used in the details", () => {
    renderEditor({ playbooks: fromApi, onSave: vi.fn() })
    openPlaybook("udp_flood_police_first")
    const steps = within(screen.getByRole("region", { name: "What it does" })).getAllByRole("listitem")
    expect(steps.map((step) => step.textContent)).toEqual([
      expect.not.stringContaining("Not used today"), expect.stringMatching(/Drop for 30.min.*Needs confidence of 70% or more and 2.min of attack.*Not used today/),
    ])
  })

  it("explains in the edit view that later steps are never selected", () => {
    renderEditor({ playbooks: fromApi, onSave: vi.fn() })
    editPlaybook("udp_flood_police_first")
    expect(screen.getAllByText("Not used today.")).toHaveLength(1)
    expect(screen.getByText(/prefixd runs only the first step of a playbook/)).toBeVisible()

    // The thresholds belong to the step that never runs, so their inputs point
    // assistive technology at the explanation.
    for (const label of ["Minimum confidence (0–1)", "After an attack of (seconds)"]) {
      expect(screen.getByLabelText(label)).toHaveAccessibleDescription(
        /prefixd runs only the first step of a playbook/,
      )
    }
  })
})

describe("prefix playbooks", () => {
  const prefix = [
    {
      name: "carpet_udp",
      mode: "enforce",
      match: { vector: "udp_flood", require_top_ports: false, scope: "prefix" },
      correlation: null,
      steps: [{ action: "police", rate_bps: 50000000, ttl_seconds: 120, require_confidence_at_least: null, require_persistence_seconds: null }],
    },
  ] satisfies ConfigPlaybook[]

  it("keeps scope through the form editor and labels the playbook", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    renderEditor({ playbooks: [...fromApi, ...prefix], onSave })
    expect(itemButton("carpet_udp")).toHaveAccessibleName(/^UDP flood on a network\./)
    editPlaybook("carpet_udp")
    expect(screen.getByLabelText("Service")).toBeDisabled()
    openPlaybook("udp_flood_police_first")
    fireEvent.click(screen.getByRole("button", { name: "Remove playbook udp_flood_police_first" }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0]).toEqual([fromApi[1], prefix[0]])
  })

  it("keeps scope through the YAML editor", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined)
    render(<PlaybookYamlEditor playbooks={prefix} onSave={onSave} saving={false} />)
    const text = yamlText()
    expect(text).toContain("scope: prefix")

    fireEvent.change(screen.getByRole("textbox"), { target: { value: text.replace("ttl_seconds: 120", "ttl_seconds: 121") } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1))
    expect(onSave.mock.calls[0][0][0].match).toEqual({ vector: "udp_flood", require_top_ports: false, scope: "prefix" })
    expect(onSave.mock.calls[0][0][0].steps[0].ttl_seconds).toBe(121)
  })
})
