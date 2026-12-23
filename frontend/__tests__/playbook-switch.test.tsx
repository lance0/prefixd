import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { afterEach, beforeEach, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { confirmSaveReview, deferred, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { itemButton, windowWidth } from "./support/list-page"
import { editPlaybook, findPlaybooks } from "./support/playbook-editor"

const controller = useFakeController()
const path = "/v1/config/playbooks"
const base = { name: "edge", mode: "enforce", match: { vector: "udp_flood", scope: "prefix" }, steps: [{ action: "police", rate_bps: 8000000, ttl_seconds: 120 }] }

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  let file = { playbooks: [base], total_playbooks: 1, loaded_at: "2026-12-21T08:00:00Z", revision: "playbooks-rev-1" }
  controller.route("GET", path, () => json(file))
  controller.route("PUT", path, (request) => {
    const body = JSON.parse(request.body ?? "")
    file = { playbooks: body.playbooks, total_playbooks: body.playbooks.length, loaded_at: "2026-12-21T09:00:00Z", revision: "playbooks-rev-2" }

    return json(file)
  })
  controller.route("GET", "/v1/config/settings", () => json({ settings: {} }))
  controller.route("GET", "/v1/config/correlation", () => json({ config: { webhook_adapters: [
    { name: "hmac-east", enabled: true, auth: { type: "hmac" } },
    { name: "hmac-west", enabled: false, auth: { type: "hmac" } },
  ] }, loaded_at: "2026-12-21T08:00:00Z", revision: "correlation-rev-1" }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
})

afterEach(cleanup)

function button(name: string) {
  return screen.getByRole("button", { name })
}

async function openYaml() {
  windowWidth(1440)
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

function holdSave() {
  const pending = deferred<Response>()

  let file = {
    playbooks: [base, { ...base, name: "second" }],
    total_playbooks: 2,
    loaded_at: "2026-12-21T08:00:00Z",
    revision: "playbooks-rev-1",
  }

  controller.route("GET", path, () => json(file))
  controller.route("PUT", path, async (request) => {
    const reply = await pending.promise

    if (reply.ok) {
      const body = JSON.parse(request.body ?? "")
      file = {
        playbooks: body.playbooks,
        total_playbooks: body.playbooks.length,
        loaded_at: "2026-12-21T09:00:00Z",
        revision: "playbooks-rev-2",
      }

      return json(file)
    }

    return reply
  })

  return pending
}

it("locks the order and form fields during a pending save", async () => {
  const pending = holdSave()
  windowWidth(1440)
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  await findPlaybooks()
    editPlaybook("edge")
  const source = screen.getByLabelText("Detector")

  if (!(source instanceof HTMLInputElement)) throw new Error("expected source input")
  fireEvent.change(source, { target: { value: "sensor" } })
  source.focus()
  source.setSelectionRange(2, 4)
  fireEvent.click(button("Save all"))
  expect(screen.getByRole("dialog")).toBeInTheDocument()
  confirmSaveReview()
  expect([source.selectionStart, source.selectionEnd]).toEqual([2, 4])
  fireEvent.click(itemButton("second"))
  const hiddenButton = (name: string) => screen.getByRole("button", { name, hidden: true })
  fireEvent.click(hiddenButton("Move second up"))
  expect(hiddenButton("Move second up").compareDocumentPosition(source) & Node.DOCUMENT_POSITION_PRECEDING).toBeTruthy()
  fireEvent.change(source, { target: { value: "late" } })
  expect(source).toHaveValue("sensor")
  expect(source).toHaveAttribute("readonly")
  expect(screen.getByLabelText("Step 1 TTL (seconds)")).toHaveAttribute("readonly")

  expect(screen.getByText("Add playbook").closest("button")).toBeDisabled()

  for (const name of ["Remove playbook second", "Add step", "Done", "YAML"]) {
    expect(hiddenButton(name)).toBeDisabled()
  }

  fireEvent.click(within(screen.getAllByRole("dialog").at(-1)!).getByRole("button", { name: "Saving…" }))
  await waitFor(() => expect(controller.calls("PUT", path)).toHaveLength(1))
  pending.resolve(json({}))
  await waitFor(() => expect(source).not.toBeInTheDocument())
  expect(itemButton("edge")).toHaveAccessibleName(/reported by sensor/)
  expect(screen.queryByRole("button", { name: "Save all" })).not.toBeInTheDocument()
})

it("locks YAML during a pending save and reloads the submitted draft", async () => {
  const pending = holdSave()
  const editor = await openYaml()

  if (!(editor instanceof HTMLTextAreaElement)) throw new Error("expected YAML")
  const value = editor.value.replace("name: edge", "name: renamed")
  fireEvent.change(editor, { target: { value } })
  editor.focus()
  editor.setSelectionRange(7, 7)
  fireEvent.click(button("Apply"))
  expect(screen.getByRole("dialog")).toBeInTheDocument()
  confirmSaveReview()
  expect(editor.selectionStart).toBe(7)
  fireEvent.change(editor, { target: { value: "playbooks: []" } })
  expect(editor).toHaveValue(value)
  expect(editor).toHaveAttribute("readonly")
  expect(screen.getByRole("button", { name: "Form", hidden: true })).toBeDisabled()
  pending.resolve(json({}))
  await waitFor(() => expect(editor).not.toBeInTheDocument())
  expect(screen.getByLabelText("Playbooks YAML")).toHaveDisplayValue(/name: renamed/)
})

it.each(["form", "yaml"])("unlocks %s after a refused pending save", async (view) => {
  const pending = holdSave()
  const yaml = view === "yaml"
  const editor = await openYaml()

  if (!yaml) {
    fireEvent.click(button("Form"))
    editPlaybook("edge")
  }

  const field = yaml ? editor : screen.getByLabelText("Detector")
  const value = (name: string) => yaml ? JSON.stringify({ playbooks: [{ ...base, name }] }) : name
  fireEvent.change(field, { target: { value: value("submitted") } })
  fireEvent.click(button(yaml ? "Apply" : "Save all"))
  confirmSaveReview()
  expect(field).toHaveAttribute("readonly")
  pending.resolve(json({ code: "validation_failed", error: "Refused" }, 400))
  await waitFor(() => expect(field).not.toHaveAttribute("readonly"))
  expect(field).toHaveValue(value("submitted"))
  fireEvent.change(field, { target: { value: value("corrected") } })
  expect(field).toHaveValue(value("corrected"))
  expect(button(yaml ? "Apply" : "Save all")).toBeEnabled()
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
  confirmSaveReview()
  await waitFor(() => expect(editor).not.toBeInTheDocument())
  expect(button("YAML")).toHaveAttribute("aria-pressed", "true")
  expect(screen.getByLabelText("Playbooks YAML")).toHaveDisplayValue(/changed/)
})

it("sends the same Apply payload with or without a form round trip", async () => {
  const value = JSON.stringify({ playbooks: [base, {
    name: "amp", mode: "enforce", match: { vector: "udp_amplification", require_top_ports: false, source: "x", min_bps: 0, min_pps: 9007199254740991 },
    correlation: { min_sources: 2, confidence_threshold: 0.75 }, steps: [step],
  }] })

  controller.route("PUT", path, () => json({ code: "validation_failed", error: "Check the playbook" }, 400))
  const editor = await openYaml()
  fireEvent.change(editor, { target: { value } })
  fireEvent.click(button("Apply"))
  confirmSaveReview()
  await screen.findByRole("alert")
  fireEvent.click(button("Form"))
  expect(button("Form")).toHaveAttribute("aria-pressed", "true")
  fireEvent.click(button("YAML"))
  fireEvent.click(button("Apply"))
  confirmSaveReview()
  await waitFor(() => expect(controller.calls("PUT", path)).toHaveLength(2))
  const [direct, switched] = controller.calls("PUT", path).map((request) => JSON.parse(request.body ?? ""))
  expect(switched).toStrictEqual(direct)
  expect(switched.playbooks).toStrictEqual(JSON.parse(value).playbooks)
})

it("shows enabled HMAC sources and waits for inventory before warning", async () => {
  const inventory = deferred<Response>()
  controller.route("GET", "/v1/config/inventory", () => inventory.promise)
  windowWidth(1440)
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  await findPlaybooks()
    editPlaybook("edge")
  expect(screen.getByLabelText("Customer")).toHaveAccessibleDescription(/Loading inventory/)
  expect(screen.queryByText("Inventory unavailable")).toBeNull()
  inventory.resolve(json({ customers: [] }))
  await waitFor(() => expect(screen.queryByText(/Loading inventory/)).toBeNull())
  const source = screen.getByLabelText("Detector")

  if (!(source instanceof HTMLInputElement)) throw new Error("expected source input")
  expect(source.list?.querySelector('option[value="hmac-east"]')).not.toBeNull()
  expect(source.list?.querySelector('option[value="hmac-west"]')).toBeNull()
})
