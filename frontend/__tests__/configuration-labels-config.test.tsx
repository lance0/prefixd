import { choose } from "./support/native-select"
import { cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import ConfigPage from "@/app/(dashboard)/config/page"
import type { AlertingDestination, ConfigPlaybook } from "@/lib/api"
import { confirmSaveReview, json, renderApp, useFakeController } from "./support/fake-controller"
import { expectUniqueIds, setupConfigurationLabels } from "./support/configuration-labels"
import { detectorsPage } from "./support/config-drafts"
import { editDestination, serveDetectorReads } from "./support/detectors"
import { itemButton, windowWidth } from "./support/list-page"
import { editPlaybook, findPlaybooks, renderEditor } from "./support/playbook-editor"

const controller = useFakeController()

setupConfigurationLabels(controller)

beforeEach(() => {
  windowWidth(1440)
  serveDetectorReads(controller)
  controller.route("GET", "/v1/config/playbooks", () => json({ playbooks: [], loaded_at: "2026-10-24T00:00:00Z", revision: "playbooks-rev-1" }))
})

async function addDetector(kind: RegExp, title: string) {
  detectorsPage()
  fireEvent.click(await screen.findByRole("button", { name: "Add detector" }))
  fireEvent.click(await screen.findByRole("menuitem", { name: kind }))

  return within(await screen.findByRole("dialog", { name: title }))
}

describe("operator configuration accessible names", () => {
  it("keeps webhook names, conditional controls and field descriptions associated as validation changes", async () => {
    const dialog = await addDetector(/webhook/, "Add a webhook")
    const name = dialog.getByRole("textbox", { name: "Name" })
    const nameId = name.id
    expect(name).toHaveAttribute("aria-invalid", "false")
    expect(dialog.getByText("Still needed: a name, the variable of the secret")).toBeVisible()
    fireEvent.change(name, { target: { value: "provider-alerts" } })
    expect(name.id).toBe(nameId)
    expect(name).toHaveAttribute("aria-invalid", "false")
    expect(name).toHaveAccessibleDescription("Its reports get this name, and it posts to /v1/signals/webhook/provider-alerts.")
    fireEvent.change(name, { target: { value: "Invalid Name" } })
    expect(name).toHaveAttribute("aria-invalid", "true")
    expect(name).toHaveAccessibleDescription(/^name must match \^\[a-z0-9\]\[a-z0-9-\]\{0,63\}\$/)

    for (const summary of ["Other values", "Names of attacks", "Shape of the message"]) fireEvent.click(dialog.getByText(summary))

    for (const label of ["Description", "Secret variable", "Header with the signature", /victim_ip$/, /^Kind of attack/, /timestamp$/, /bps$/, /pps$/, /confidence$/, /source_id$/, /top_dst_ports$/, /top_src_ports$/, /action$/, /root_path$/, /default_vector$/, /source_id_prefix$/, /vector_map$/]) {
      expect(dialog.getByRole("textbox", { name: label })).toBeVisible()
    }

    expect(dialog.getByRole("spinbutton", { name: /confidence_scale$/ })).toBeVisible()
    expect(dialog.getByRole("textbox", { name: "Secret variable" })).toHaveAccessibleDescription("An environment variable of the controller starting with PREFIXD_WEBHOOK_, holding at least 32 bytes. Only its name is saved here.")
    expect(dialog.getByRole("textbox", { name: /victim_ip$/ })).toHaveAccessibleDescription("For example $.target.ip")
    const authentication = dialog.getByRole("combobox", { name: "How the sender proves who it is" })
    expect(within(authentication).getByRole("option", { selected: true })).toHaveTextContent("HMAC-SHA256")
    await choose(authentication, "API token")
    expect(within(authentication).getByRole("option", { selected: true })).toHaveTextContent("API token")
    expect(authentication).toHaveAccessibleDescription(/bound to this name/)
    expect(dialog.queryByRole("textbox", { name: "Secret variable" })).toBeNull()
    expectUniqueIds()
  })

  it("names the settings of a detector even after it is set to only confirm others", async () => {
    const dialog = await addDetector(/sends reports itself/, "Add a detector")
    expect(dialog.getByRole("textbox", { name: "Name" })).toBeVisible()
    expect(dialog.getByRole("spinbutton", { name: "Weight" })).toHaveValue(1)
    expect(within(dialog.getByRole("combobox", { name: "Kind" })).getByRole("option", { selected: true })).toHaveTextContent("Detector")
    fireEvent.click(dialog.getByRole("radio", { name: /Only confirms others/ }))
    expect(dialog.getByRole("radio", { name: /Only confirms others/ })).toBeChecked()
    expect(dialog.getByRole("group", { name: "It confirms an attack on the same" })).toContainElement(dialog.getByRole("checkbox", { name: "customer" }))
  })

  const destinations: { destination: AlertingDestination; label: string; fields: string[] }[] = [
    { destination: { type: "slack", webhook_url: "***", channel: "#alerts" }, label: "Slack", fields: ["Webhook URL", "Channel (legacy only)"] },
    { destination: { type: "discord", webhook_url: "***" }, label: "Discord", fields: ["Webhook URL"] },
    { destination: { type: "teams", webhook_url: "***" }, label: "Microsoft Teams", fields: ["Webhook URL"] },
    { destination: { type: "telegram", bot_token: "***", chat_id: "123" }, label: "Telegram", fields: ["Bot token", "Chat ID"] },
    { destination: { type: "pagerduty", routing_key: "***", events_url: "https://events.pagerduty.com/v2/enqueue" }, label: "PagerDuty", fields: ["Routing key", "Events URL"] },
    { destination: { type: "opsgenie", api_key: "***", region: "eu" }, label: "OpsGenie", fields: ["API Key"] },
    { destination: { type: "generic", url: "https://example.net/hook", secret: "***" }, label: "Generic webhook", fields: ["URL", "HMAC Secret (optional)"] },
  ]

  it.each(destinations)("associates every conditional $label destination field without exposing masked values", async ({ destination, label, fields }) => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: [destination], events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)
    await editDestination(`${destination.type}-1`)

    for (const field of fields) expect(screen.getByLabelText(field, { exact: true })).toBeVisible()
    // What the controller sends for a secret is no value, so the field is empty and says that one is set.
    const masked = fields.map((field) => screen.getByLabelText(field, { exact: true })).filter((element) => /leave it empty to (keep it|change nothing)/i.test(document.getElementById(`${element.id}-help`)?.textContent ?? ""))
    expect(masked).toHaveLength(destination.type === "generic" ? 2 : 1)

    for (const field of masked) expect(field).toHaveValue("")
    expect(document.body.innerHTML).not.toContain("***")

    if (destination.type === "opsgenie") expect(within(screen.getByRole("combobox", { name: "Region" })).getByRole("option", { selected: true })).toHaveTextContent("EU")
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    expect(screen.getByRole("button", { name: `Remove ${label} destination 1` })).toBeVisible()
    expectUniqueIds()
  })

  it("distinguishes two same-type destinations and preserves each label target through edits and save", async () => {
    const destinations: AlertingDestination[] = [
      { type: "pagerduty", routing_key: "routing-key-first", events_url: "https://example.net/first" },
      { type: "pagerduty", routing_key: "routing-key-second", events_url: "https://example.net/second" },
    ]

    controller.route("GET", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-1" }))
    controller.route("PUT", "/v1/config/alerting", () => json({ destinations, events: [], revision: "alerting-rev-2" }))
    renderApp(<AlertingConfigPanel />)
    await editDestination("pagerduty-1")
    const first = screen.getByRole("textbox", { name: "Events URL" })
    const firstId = first.id
    expect(first).toHaveValue("https://example.net/first")
    fireEvent.change(first, { target: { value: "https://example.net/changed" } })
    expect(screen.getByRole("textbox", { name: "Events URL" }).id).toBe(firstId)
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    await editDestination("pagerduty-2")
    const second = screen.getByRole("textbox", { name: "Events URL" })
    expect(second).toHaveValue("https://example.net/second")
    expect(second.id).not.toBe(firstId)
    const label = Array.from(document.querySelectorAll("label")).find((element) => element.htmlFor === second.id)
    expect(label?.control).toBe(second)
    expectUniqueIds()
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    expect(JSON.parse(controller.calls("PUT", "/v1/config/alerting")[0].body!)).toEqual({
      destinations: [
        { ...destinations[0], events_url: "https://example.net/changed", saved_index: 0 },
        { ...destinations[1], saved_index: 1 },
      ],
      events: [],
      revision: "alerting-rev-1",
    })
  })

  it("keeps unsaved matchers and inventory choices across form and YAML switches", async () => {
    const customers = [
      { customer_id: "east", services: [{ service_id: "dns", assets: [] }] },
      { customer_id: "west", services: [{ service_id: "web", assets: [] }] },
    ]

    controller.route("GET", "/v1/config/inventory", () => json({ customers }))
    const playbooks: ConfigPlaybook[] = [{ name: "udp", match: { vector: "udp_flood", customer_id: "east", service_id: "dns" }, steps: [{ action: "discard", ttl_seconds: 300 }] }]
    controller.route("GET", "/v1/config/playbooks", () => json({ playbooks, loaded_at: "2026-10-24T00:00:00Z", revision: "playbooks-rev-1" }))
    controller.route("PUT", "/v1/config/playbooks", () => json({ playbooks, loaded_at: "2026-10-24T00:00:00Z", revision: "playbooks-rev-2" }))
    windowWidth(1440)
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    await findPlaybooks()
    editPlaybook("udp")
    await waitFor(() => expect(screen.queryAllByText(/Loading inventory/)).toHaveLength(0))
    fireEvent.click(screen.getByLabelText("Service"))
    expect(screen.getByRole("option", { name: "dns" })).toBeVisible()
    expect(screen.queryByRole("option", { name: "web" })).toBeNull()
    await choose(screen.getByLabelText("Service"), "Any service")
    fireEvent.change(screen.getByLabelText("Detector"), { target: { value: "custom" } })
    fireEvent.change(screen.getByLabelText(/Minimum packets/), { target: { value: "0" } })
    fireEvent.click(screen.getByRole("button", { name: "YAML" }))
    const yaml = screen.getByLabelText("Playbooks YAML")

    if (!(yaml instanceof HTMLTextAreaElement)) throw new Error("expected YAML")
    expect(yaml.value).toContain("min_pps: 0")
    expect(yaml.value).not.toContain("service_id")
    fireEvent.change(yaml, { target: { value: yaml.value.replace("min_pps: 0", "min_pps: 0\n      min_bps: 5000000000") } })
    fireEvent.click(screen.getByRole("button", { name: "Form" }))
    expect(itemButton("udp")).toHaveAccessibleName(/^UDP flood of 5.Gbps and 0.pps or more, reported by custom, for east\./)
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(1))
    const saved = JSON.parse(controller.calls("PUT", "/v1/config/playbooks")[0].body ?? "")
    expect(saved.playbooks[0].match).toStrictEqual({ vector: "udp_flood", customer_id: "east", source: "custom", min_pps: 0, min_bps: 5000000000 })
  })

  it("associates playbook metadata and every editable step parameter", () => {
    const playbooks: ConfigPlaybook[] = [{ name: "udp", match: { vector: "udp_flood" }, steps: [
      { action: "police", rate_bps: 5_000_000, ttl_seconds: 300 },
      { action: "police", rate_bps: 1_000_000, ttl_seconds: 600, require_confidence_at_least: 0.8, require_persistence_seconds: 30 },
    ] }]

    renderEditor({ playbooks, onSave: vi.fn() })
    editPlaybook("udp")
    expect(screen.getByRole("textbox", { name: "Name" })).toHaveValue("udp")
    expect(within(screen.getByRole("combobox", { name: "Attack" })).getByRole("option", { selected: true })).toHaveTextContent("UDP flood")
    expect(screen.getAllByRole("spinbutton", { name: "Rate (bps)" })).toHaveLength(2)
    expect(screen.getByRole("spinbutton", { name: "Minimum confidence (0–1)" })).toHaveValue(0.8)
    expect(screen.getByRole("spinbutton", { name: "After an attack of (seconds)" })).toHaveValue(30)
    expect(screen.getAllByLabelText("Action")).toHaveLength(2)
    expect(screen.getAllByLabelText("TTL (seconds)")).toHaveLength(2)
    expectUniqueIds()
  })

  it("names checkbox and toggle groups and keeps the hint about the common choice at full muted contrast", async () => {
    controller.route("GET", "/v1/config/alerting", () => json({ destinations: [{ type: "discord", webhook_url: "***" }], events: [], revision: "alerting-rev-1" }))
    renderApp(<AlertingConfigPanel />)
    await editDestination("discord-1")
    const events = screen.getByRole("group", { name: "Its own choice of news" })
    expect(within(events).getByRole("checkbox", { name: /mitigation\.created/ })).toBeVisible()
    expect(within(events).getByRole("group", { name: "Attacks" })).toBeVisible()
    const hint = within(events).getByText("Nothing is chosen, so it gets what all destinations get: all about rules and attacks.")
    expect(hint).toHaveClass("text-muted-foreground")
    expect(hint.className).not.toMatch(/muted-foreground\/\d/)
    expect(events).toHaveAccessibleDescription(hint.textContent)
    cleanup()

    const playbooks: ConfigPlaybook[] = [{ name: "udp", match: { vector: "udp_flood" }, steps: [{ action: "police", rate_bps: 5_000_000, ttl_seconds: 300 }] }]
    renderEditor({ playbooks, onSave: vi.fn() })
    editPlaybook("udp")
    const form = within(screen.getByRole("region", { name: "Edit udp" }))
    expect(form.getByRole("group", { name: "Mode" })).toBeVisible()
    expect(form.getByRole("spinbutton", { name: "Rate (bps)" })).toBeVisible()
    fireEvent.click(form.getByText("Later steps"))
    expect(form.getByRole("button", { name: "Add step" })).toBeVisible()
  })

  it("announces correlation errors and links each to the field it describes", async () => {
    detectorsPage()
    fireEvent.click(await screen.findByRole("button", { name: "Change when detectors agree" }))
    const window = screen.getByRole("spinbutton", { name: "Time (seconds)" })
    expect(window).toHaveAccessibleDescription(/^1.min from the first report$/)
    fireEvent.change(window, { target: { value: "0" } })
    const message = "window_seconds must be a whole number of 1 or more"
    expect(screen.getByText(message)).toHaveAttribute("role", "alert")
    expect(window).toHaveAttribute("aria-invalid", "true")
    expect(window).toHaveAccessibleDescription(`${message} From the first report`)
    expect(screen.getByRole("spinbutton", { name: "Detectors" })).toHaveAccessibleDescription("How many must agree")
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()
    fireEvent.change(window, { target: { value: "60" } })
    expect(screen.queryByText(message)).toBeNull()
    expect(window).toHaveAttribute("aria-invalid", "false")
  })

  it("says what a confirming detector still needs, and keeps it from being added", async () => {
    const dialog = await addDetector(/sends reports itself/, "Add a detector")
    fireEvent.change(dialog.getByRole("textbox", { name: "Name" }), { target: { value: "netflow" } })
    fireEvent.click(dialog.getByRole("radio", { name: /Only confirms others/ }))
    expect(dialog.getByText("Still needed: what it matches by")).toBeVisible()
    expect(dialog.getByRole("button", { name: "Add" })).toBeDisabled()
    fireEvent.click(dialog.getByRole("checkbox", { name: "customer" }))
    expect(dialog.getByRole("button", { name: "Add" })).toBeEnabled()
  })

  it("announces playbook validation errors", () => {
    const playbooks: ConfigPlaybook[] = [{ name: "udp", match: { vector: "udp_flood" }, steps: [{ action: "police", rate_bps: 5_000_000, ttl_seconds: 300 }] }]
    renderEditor({ playbooks, onSave: vi.fn() })
    editPlaybook("udp")
    fireEvent.change(screen.getByRole("textbox", { name: "Name" }), { target: { value: "" } })
    expect(screen.getByText('Playbook "#1": name is required').closest('[role="alert"]')).not.toBeNull()
  })
})
