import { useState } from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import * as yaml from "js-yaml"
import { beforeEach, describe, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { Version } from "@/components/dashboard/config-alerts"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import type { AlertingDestination, ConfigPlaybook, CorrelationConfig } from "@/lib/api"
import { alertingReview } from "@/lib/config-change-review"
import { confirmSaveReview, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()
const PLAYBOOKS = "/v1/config/playbooks"
const ALERTING = "/v1/config/alerting"
const CORRELATION = "/v1/config/correlation"

const playbook = (name: string, ttl = 120): ConfigPlaybook => ({
  name,
  mode: "enforce",
  match: { vector: "udp_flood" },
  steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: ttl }],
})

const correlation = (window = 300): CorrelationConfig => ({
  enabled: true,
  window_seconds: window,
  min_sources: 2,
  confidence_threshold: 0.5,
  default_weight: 1,
  sources: { fastnetmon: { weight: 1, type: "detector", confidence_mapping: {} } },
  webhook_adapters: [],
})

const basePlaybooks = (list: ConfigPlaybook[] = [playbook("edge")]) => ({
  playbooks: list,
  total_playbooks: list.length,
  loaded_at: "2026-12-22T08:00:00Z",
  revision: "rev-1",
})

interface PlaybookPut {
  playbooks: ConfigPlaybook[]
  revision?: string
}

interface AlertingPut {
  destinations: AlertingDestination[]
  events: string[]
  revision?: string
}

interface CorrelationPut {
  config: CorrelationConfig
  revision?: string
}

type ShownConfig = { playbooks: ConfigPlaybook[] } | { destinations: AlertingDestination[]; events: string[] } | CorrelationConfig

function bodyOf<T>(body: string | null): T {
  // SAFETY: these fake routes parse only JSON written by the dashboard code under test.
  return JSON.parse(body ?? "") as T
}

function shownAfter(): ShownConfig {
  const dialog = screen.getByRole("dialog")
  const showAll = within(dialog).queryByRole("button", { name: "Show all lines" })

  if (showAll) fireEvent.click(showAll)

  const pre = within(dialog).getByRole("region", { name: "What will be sent" }).querySelector("pre")

  if (!pre) throw new Error("expected the review diff")
  const lines: string[] = []

  for (const child of Array.from(pre.children)) {
    const text = child.textContent ?? ""

    if (child.tagName === "DEL") continue

    if (child.tagName === "INS") lines.push(text.slice(1))
    else lines.push(text)
  }

  const parsed = yaml.load(lines.join("").trimEnd())

  // SAFETY: the review renders YAML from one of the three test configuration shapes.
  return parsed as ShownConfig
}

function setupPlaybookRoutes(list: ConfigPlaybook[] = [playbook("edge")]) {
  let current = basePlaybooks(list)
  const puts: PlaybookPut[] = []

  controller.route("GET", PLAYBOOKS, () => json(current))
  controller.route("PUT", PLAYBOOKS, (request) => {
    const body = bodyOf<PlaybookPut>(request.body)
    puts.push(body)
    current = { ...current, playbooks: body.playbooks, revision: "rev-2" }
    const saved = { ...current }

    return json(saved)
  })
  controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: current.loaded_at }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", CORRELATION, () => json({ config: correlation(), loaded_at: current.loaded_at, revision: "corr-1" }))

  return { puts, set: (next: typeof current) => { current = next } }
}

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
})

describe("the review dialog shows the request body", () => {
  it("matches the form playbook request", async () => {
    const routes = setupPlaybookRoutes()
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "edited" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))

    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    expect(within(dialog).getByText("What changes")).toBeVisible()
    const shown = shownAfter()

    if (!("playbooks" in shown)) throw new Error("expected playbooks")
    confirmSaveReview()

    await waitFor(() => expect(routes.puts).toHaveLength(1))
    expect(shown.playbooks).toStrictEqual(routes.puts[0].playbooks)
    expect(shown.playbooks[0].name).toBe("edited")
  })

  it("matches the YAML playbook request", async () => {
    const routes = setupPlaybookRoutes()
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "YAML" }))
    const yamlBox = screen.getByLabelText("Playbooks YAML")

    if (!(yamlBox instanceof HTMLTextAreaElement)) throw new Error("expected YAML")
    fireEvent.change(yamlBox, { target: { value: yamlBox.value.replace("ttl_seconds: 120", "ttl_seconds: 240") } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))

    await screen.findByRole("dialog", { name: "Review configuration changes" })
    const shown = shownAfter()

    if (!("playbooks" in shown)) throw new Error("expected playbooks")
    confirmSaveReview()

    await waitFor(() => expect(routes.puts).toHaveLength(1))
    expect(shown.playbooks).toStrictEqual(routes.puts[0].playbooks)
    expect(shown.playbooks[0].steps[0].ttl_seconds).toBe(240)
  })

  it("matches the alerting request", async () => {
    const puts: AlertingPut[] = []
    controller.route("GET", ALERTING, () => json({ destinations: [{ type: "slack", webhook_url: "***", channel: "#old" }], events: [], revision: "rev-1" }))
    controller.route("PUT", ALERTING, (request) => {
      const put = bodyOf<AlertingPut>(request.body)
      puts.push(put)

      return json({ destinations: put.destinations, events: put.events, revision: "rev-2" })
    })
    renderApp(<AlertingConfigPanel />)
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit Slack destination 1" }))
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#new" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    await screen.findByRole("dialog", { name: "Review configuration changes" })
    const shown = shownAfter()

    if (!("destinations" in shown)) throw new Error("expected destinations")
    confirmSaveReview()
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(shown).toStrictEqual({ destinations: puts[0].destinations, events: puts[0].events })
  })

  it("matches the correlation settings request", async () => {
    const puts: CorrelationPut[] = []
    controller.route("GET", CORRELATION, () => json({ config: correlation(), loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, (request) => {
      const put = bodyOf<CorrelationPut>(request.body)
      puts.push(put)

      return json({ config: put.config, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" })
    })
    renderApp(<ConfigTab />, { url: "/correlation?tab=config" })
    fireEvent.change(await screen.findByLabelText("Window (seconds)"), { target: { value: "111" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    await screen.findByRole("dialog", { name: "Review configuration changes" })
    const shown = shownAfter()

    if (!("sources" in shown)) throw new Error("expected correlation config")
    confirmSaveReview()
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(shown).toStrictEqual(JSON.parse(JSON.stringify(puts[0].config)))
  })
})

describe("secrets in the review", () => {
  const oldSecret = "seeded-old-secret-value"
  const newSecret = "seeded-new-secret-value"
  const otherSecret = "seeded-unchanged-secret-value"
  const headerSecret = "seeded-header-secret-value"

  const cases: Array<{
    name: string
    type: string
    destination: AlertingDestination
    field: string
    key: "webhook_url" | "bot_token" | "routing_key" | "api_key" | "url" | "secret"
    value?: string
  }> = [
    { name: "Slack webhook", type: "Slack", destination: { type: "slack", webhook_url: oldSecret, channel: "#alerts" }, field: "Webhook URL", key: "webhook_url" },
    { name: "Discord webhook", type: "Discord", destination: { type: "discord", webhook_url: oldSecret }, field: "Webhook URL", key: "webhook_url" },
    { name: "Teams webhook", type: "Microsoft Teams", destination: { type: "teams", webhook_url: oldSecret }, field: "Webhook URL", key: "webhook_url" },
    { name: "Telegram bot token", type: "Telegram", destination: { type: "telegram", bot_token: oldSecret, chat_id: "-100" }, field: "Bot token", key: "bot_token" },
    { name: "PagerDuty routing key", type: "PagerDuty", destination: { type: "pagerduty", routing_key: oldSecret, events_url: "https://events.example.net" }, field: "Routing key", key: "routing_key" },
    { name: "OpsGenie API key", type: "OpsGenie", destination: { type: "opsgenie", api_key: oldSecret, region: "us" }, field: "API Key", key: "api_key" },
    {
      name: "generic URL with seeded unchanged secrets",
      type: "Generic webhook",
      destination: { type: "generic", url: oldSecret, secret: otherSecret, headers: { "X-Token": headerSecret } },
      field: "URL",
      key: "url",
    },
    { name: "generic signing secret", type: "Generic webhook", destination: { type: "generic", url: "https://example.net/hook", secret: oldSecret }, field: "HMAC Secret (optional)", key: "secret" },
  ]

  it.each(cases)("masks old and new values and reads changed for $name", async ({ type, destination, field, key }) => {
    const puts: AlertingPut[] = []
    const seeded = { ...destination, webhook_url: destination.webhook_url ?? (key === "webhook_url" ? oldSecret : undefined) }

    controller.route("GET", ALERTING, () => json({ destinations: [seeded], events: [], revision: "rev-1" }))
    controller.route("PUT", ALERTING, (request) => {
      const put = bodyOf<AlertingPut>(request.body)
      puts.push(put)

      return json({ destinations: put.destinations, events: [], revision: "rev-2" })
    })
    renderApp(<AlertingConfigPanel />)
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: `Edit ${type} destination 1` }))
    fireEvent.change(screen.getByLabelText(field, { exact: true }), { target: { value: newSecret } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })

    expect(dialog).toHaveTextContent("changed")

    for (const secret of [oldSecret, newSecret, otherSecret, headerSecret]) {
      expect(dialog.textContent).not.toContain(secret)
      expect(dialog.innerHTML).not.toContain(secret)
    }

    confirmSaveReview()
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].destinations[0][key]).toBe(newSecret)
  })

  it("masks every secret field and header in the text helper", () => {
    const before = {
      destinations: [{
        type: "generic" as const,
        url: "https://old.example.net/hook",
        secret: "old-signing-secret",
        headers: { "X-Token": "old-header-secret" },
        webhook_url: "old-webhook-secret",
        bot_token: "old-bot-token",
        routing_key: "old-routing-key",
        api_key: "old-api-key",
      }],
      events: [],
    }

    const after = {
      destinations: [{
        type: "generic" as const,
        url: "https://new.example.net/hook",
        secret: "new-signing-secret",
        headers: { "X-Token": "new-header-secret" },
        webhook_url: "new-webhook-secret",
        bot_token: "new-bot-token",
        routing_key: "new-routing-key",
        api_key: "new-api-key",
      }],
      events: [],
    }

    const review = alertingReview(before, after)

    for (const text of [review.before, review.after, review.summary.join("\n")]) {
      for (const secret of ["old-signing-secret", "new-signing-secret", "old-header-secret", "new-header-secret", "old-webhook-secret", "new-webhook-secret", "old-bot-token", "new-bot-token", "old-routing-key", "new-routing-key", "old-api-key", "new-api-key"]) {
        expect(text).not.toContain(secret)
      }
    }

    expect(review.after).toContain("changed")
    expect(review.summary.join(" ")).toContain("X-Token header changed")
  })
})

describe("the dialog follows the draft", () => {
  it("closes on a new revision and keeps the playbook draft", async () => {
    const routes = setupPlaybookRoutes()
    const app = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "mine" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await screen.findByRole("dialog")
    routes.set({ ...basePlaybooks([playbook("theirs")]), revision: "rev-2" })
    await act(async () => { await app.mutate()("config-playbooks") })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.getByLabelText("Name")).toHaveValue("mine")
    expect(routes.puts).toHaveLength(0)
  })

  it("closes on an edit and keeps the correlation draft", async () => {
    controller.route("GET", CORRELATION, () => json({ config: correlation(), loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    renderApp(<ConfigTab />, { url: "/correlation?tab=config" })
    const windowField = await screen.findByLabelText("Window (seconds)")
    fireEvent.change(windowField, { target: { value: "111" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await screen.findByRole("dialog")
    fireEvent.change(windowField, { target: { value: "222" } })
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(windowField).toHaveValue(222)
    expect(controller.calls("PUT", CORRELATION)).toHaveLength(0)
  })

  it("closes on a reload and keeps the alerting draft", async () => {
    controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: "2026-12-22T08:00:00Z" }))
    controller.route("GET", PLAYBOOKS, () => json(basePlaybooks()))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
    controller.route("GET", ALERTING, () => json({ destinations: [{ type: "slack", webhook_url: "***", channel: "#old" }], events: [], revision: "rev-1" }))
    controller.route("GET", CORRELATION, () => json({ config: correlation(), loaded_at: "2026-12-22T08:00:00Z", revision: "corr-1" }))
    controller.route("POST", "/v1/config/reload", () => json({ reloaded: ["alerting"], restart_required: [], timestamp: "2026-12-22T08:05:00Z" }))
    renderApp(<ConfigPage />, { url: "/config?tab=alerting" })
    const reload = await screen.findByRole("button", { name: "Reload" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    const created = screen.getByRole("checkbox", { name: "mitigation.created" })
    fireEvent.click(created)
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await screen.findByRole("dialog")
    fireEvent.click(reload)
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.getByRole("checkbox", { name: "mitigation.created" })).toBeChecked()
    expect(controller.calls("PUT", ALERTING)).toHaveLength(0)
  })
})

it("closes on Escape and returns focus to the save button", async () => {
  setupPlaybookRoutes()
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "edited" } })
  const save = screen.getByRole("button", { name: /Save all/ })
  save.focus()
  fireEvent.click(save)
  const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
  expect(within(dialog).getByRole("region", { name: "Configuration changes" })).toHaveAttribute("tabindex", "0")
  fireEvent.keyDown(document.activeElement ?? dialog, { key: "Escape" })
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  expect(screen.getByRole("button", { name: /Save all/ })).toHaveFocus()
})

it("sends nothing for a no-op YAML edit and says so", async () => {
  const routes = setupPlaybookRoutes()
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  fireEvent.click(await screen.findByRole("button", { name: "YAML" }))
  const yamlBox = screen.getByLabelText("Playbooks YAML")

  if (!(yamlBox instanceof HTMLTextAreaElement)) throw new Error("expected YAML")
  fireEvent.change(yamlBox, { target: { value: `${yamlBox.value}\n` } })
  fireEvent.click(screen.getByRole("button", { name: "Apply" }))
  expect(await screen.findByText("No changes to save.")).toBeVisible()
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
  expect(routes.puts).toHaveLength(0)
  expect(yamlBox.value.endsWith("\n\n")).toBe(true)
})

function ContextHarness({ before, after }: { before: string; after: string }) {
  const [showAll, setShowAll] = useState(false)

  return <Version title="What will be sent" before={before} text={after} context={3} showAll={showAll} onShowAllChange={setShowAll} />
}

it("shows three context lines around changes with a way to show all", () => {
  const lines = Array.from({ length: 12 }, (_, index) => `  line${index}: value${index}`)
  const before = lines.join("\n")
  const after = [...lines.slice(0, 6), "  line6: changed", ...lines.slice(7)].join("\n")
  render(<ContextHarness before={before} after={after} />)

  const pre = screen.getByRole("region", { name: "What will be sent" }).querySelector("pre")

  if (!pre) throw new Error("expected the diff")
  expect(pre).not.toHaveTextContent("line0: value0")
  expect(pre).toHaveTextContent("line3: value3")
  expect(pre).toHaveTextContent("line9: value9")
  expect(pre).not.toHaveTextContent("line10: value10")
  expect(screen.getAllByText(/unchanged lines hidden/).length).toBeGreaterThan(0)
  expect(pre.querySelector("ins")?.textContent).toContain("+")
  expect(pre.querySelector("del")?.textContent).toContain("−")
  fireEvent.click(screen.getByRole("button", { name: "Show all lines" }))
  expect(pre).toHaveTextContent("line0: value0")
  expect(pre).toHaveTextContent("line11: value11")
  expect(screen.queryByText(/unchanged lines hidden/)).not.toBeInTheDocument()
})
