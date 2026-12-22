import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react"
import { afterEach, beforeEach, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { deferred, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const path = "/v1/config/playbooks"
const base = { name: "edge", match: { vector: "udp_flood", scope: "prefix" }, steps: [{ action: "police", rate_bps: 8000000, ttl_seconds: 120 }] }

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  let file = { playbooks: [base], loaded_at: "2026-12-21T08:00:00Z" }
  controller.route("GET", path, () => json(file))
  controller.route("PUT", path, (request) => {
    file = { ...JSON.parse(request.body ?? ""), loaded_at: "2026-12-21T09:00:00Z" }

    return json(file)
  })
  controller.route("GET", "/v1/config/settings", () => json({ settings: {} }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { webhook_adapters: [
    { name: "hmac-east", enabled: true, auth: { type: "hmac" } },
    { name: "hmac-west", enabled: false, auth: { type: "hmac" } },
  ] } }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
})

afterEach(cleanup)

function button(name: string) {
  return screen.getByRole("button", { name })
}

async function openYaml() {
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  fireEvent.click(await screen.findByRole("button", { name: "YAML" }))

  return screen.getByLabelText("Playbooks YAML")
}

it.each([
  "scope:", "scope: network", "require_top_ports:", "require_top_ports: 'true'", "min_bsp:", "min_bsp: 4",
  "customer_id: null", "service_id: false", "source: 42", "min_pps: null", "min_bps: '5'",
])("blocks a lossy Form switch for match field %s", async (field) => {
  const editor = await openYaml()
  const value = `playbooks:\n  - name: edge\n    match:\n      vector: udp_flood\n      ${field}\n    steps: [{action: police, rate_bps: 8000000, ttl_seconds: 120}]`
  fireEvent.change(editor, { target: { value } })
  fireEvent.click(button("Form"))
  expect(screen.getByLabelText("Playbooks YAML")).toHaveValue(value)
  expect(button("Form")).toBeDisabled()
  expect(controller.calls("PUT", path)).toHaveLength(0)
})

const rule = { match: { src_ports: [53] }, action: "discard" }
const step = { rules: [rule], ttl_seconds: 120 }

it.each([
  { correlation: null }, { correlation: { min_sources: "1" } }, { correlation: { confidence_threshold: null } },
  { steps: [{ ...step, rate_bps: null }] }, { steps: [{ ...step, rate_bps: "7" }] },
  { steps: [{ ...step, rules: [null] }] }, { steps: [{ ...step, rules: [{ ...rule, action: 7 }] }] },
  { steps: [{ ...step, rules: [{ ...rule, match: null }] }] },
  { steps: [{ ...step, rules: [{ ...rule, match: { fragment: null } }] }] },
  { steps: [{ ...step, rules: [{ ...rule, match: { src_ports: "53" } }] }] },
  { steps: [{ ...step, rules: [{ ...rule, match: { packet_length: { min: 1, max: null } } }] }] },
])("keeps refused nested YAML in the editor: %j", async (change) => {
  const editor = await openYaml()
  const value = JSON.stringify({ playbooks: [{ name: "amp", match: { vector: "udp_amplification" }, steps: [step], ...change }] })
  fireEvent.change(editor, { target: { value } })
  expect(button("Form")).toBeDisabled()
  expect(editor).toHaveValue(value)
})

it("keeps keyboard focus on each selected view", async () => {
  await openYaml()

  for (const view of ["Form", "YAML"]) {
    const target = button(view)
    target.focus()
    fireEvent.click(target)
    expect(button(view)).toHaveFocus()
  }
})

it("stays in YAML after Apply refreshes the file", async () => {
  const editor = await openYaml()
  fireEvent.change(editor, { target: { value: JSON.stringify({ playbooks: [{ ...base, name: "changed" }] }) } })
  fireEvent.click(button("Apply"))
  await waitFor(() => expect(editor).not.toBeInTheDocument())
  expect(button("YAML")).toHaveAttribute("aria-pressed", "true")
  expect(screen.getByLabelText("Playbooks YAML")).toHaveDisplayValue(/changed/)
})

it("sends the same Apply payload with or without a form round trip", async () => {
  const value = JSON.stringify({ playbooks: [base, {
    name: "amp", match: { vector: "udp_amplification", require_top_ports: false, source: "x", min_bps: 0, min_pps: 9007199254740991 },
    correlation: { min_sources: 2, confidence_threshold: 0.75 }, steps: [step],
  }] })

  controller.route("PUT", path, () => json({ code: "validation_failed", error: "Check the playbook" }, 400))
  const editor = await openYaml()
  fireEvent.change(editor, { target: { value } })
  fireEvent.click(button("Apply"))
  await screen.findByRole("alert")
  fireEvent.click(button("Form"))
  expect(button("Form")).toHaveAttribute("aria-pressed", "true")
  fireEvent.click(button("YAML"))
  fireEvent.click(button("Apply"))
  await waitFor(() => expect(controller.calls("PUT", path)).toHaveLength(2))
  const [direct, switched] = controller.calls("PUT", path).map((request) => JSON.parse(request.body ?? ""))
  expect(switched).toStrictEqual(direct)
  expect(switched.playbooks).toStrictEqual(JSON.parse(value).playbooks)
})

it("shows enabled HMAC sources and waits for inventory before warning", async () => {
  const inventory = deferred<Response>()
  controller.route("GET", "/v1/config/inventory", () => inventory.promise)
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
  expect(screen.getByLabelText("Customer")).toHaveAccessibleDescription(/Loading inventory/)
  expect(screen.queryByText("Inventory unavailable")).toBeNull()
  inventory.resolve(json({ customers: [] }))
  await waitFor(() => expect(screen.queryByText(/Loading inventory/)).toBeNull())
  const source = screen.getByLabelText("Source")

  if (!(source instanceof HTMLInputElement)) throw new Error("expected source input")
  expect(source.list?.querySelector('option[value="hmac-east"]')).not.toBeNull()
  expect(source.list?.querySelector('option[value="hmac-west"]')).toBeNull()
})
