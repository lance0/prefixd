import { useState } from "react"
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import * as yaml from "js-yaml"
import { beforeEach, describe, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { Version } from "@/components/dashboard/config-alerts"
import type { AlertingDestination, ConfigPlaybook, CorrelationConfig, WebhookAdapter } from "@/lib/api"
import { alertingReview, correlationReview, playbookReview, sameConfigValue } from "@/lib/config-change-review"
import { confirmSaveReview, json, operatorResponse, renderApp, signIn, useFakeController } from "./support/fake-controller"
import { detectorsPage, inDetails } from "./support/config-drafts"
import { editCommonNews, editDestination, openDestination, serveDetectorReads } from "./support/detectors"
import { windowWidth } from "./support/list-page"
import { editPlaybook, findPlaybooks } from "./support/playbook-editor"

const controller = useFakeController()

beforeEach(() => serveDetectorReads(controller))

function renderAlerts() {
  windowWidth(1440)
  renderApp(<AlertingConfigPanel />, { url: "/config?tab=alerting" })
}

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
    windowWidth(1440)
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    await findPlaybooks()
    editPlaybook("edge")
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "edited" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))

    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    expect(within(dialog).getByText("Review what will change. Nothing is sent until you confirm. Secret values are hidden.")).toBeVisible()
    expect(within(dialog).getByText("What changes")).toBeVisible()
    const shown = shownAfter()

    if (!("playbooks" in shown)) throw new Error("expected playbooks")
    confirmSaveReview()

    await waitFor(() => expect(routes.puts).toHaveLength(1))
    expect(shown.playbooks).toStrictEqual(routes.puts[0].playbooks)
    expect(shown.playbooks[0].name).toBe("edited")
  })

  it("keeps an explicit YAML null in the review and sends it", async () => {
    const routes = setupPlaybookRoutes()
    windowWidth(1440)
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "YAML" }))
    const yamlBox = screen.getByLabelText("Playbooks YAML")

    if (!(yamlBox instanceof HTMLTextAreaElement)) throw new Error("expected YAML")
    // SAFETY: the YAML editor renders the playbook this route serves; this test adds one nullable match field.
    const parsed = yaml.load(yamlBox.value) as { playbooks: { match: { min_pps?: number | null } }[] }
    parsed.playbooks[0].match.min_pps = null
    fireEvent.change(yamlBox, { target: { value: yaml.dump(parsed) } })
    fireEvent.click(screen.getByRole("button", { name: "Apply" }))

    await screen.findByRole("dialog", { name: "Review configuration changes" })
    const shown = shownAfter()

    if (!("playbooks" in shown)) throw new Error("expected playbooks")
    expect(shown.playbooks[0].match.min_pps).toBeNull()
    confirmSaveReview()
    await waitFor(() => expect(routes.puts).toHaveLength(1))
    expect(routes.puts[0].playbooks[0].match.min_pps).toBeNull()
  })

  it("treats a saved null as equal to an omitted field but keeps an added null", () => {
    const edge = playbook("edge")
    const savedNull = { ...edge, correlation: null }

    expect(sameConfigValue({ playbooks: [savedNull] }, { playbooks: [edge] })).toBe(true)
    expect(sameConfigValue({ playbooks: [edge] }, { playbooks: [{ ...edge, correlation: null }] })).toBe(false)
  })

  it("matches the YAML playbook request", async () => {
    const routes = setupPlaybookRoutes()
    windowWidth(1440)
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
    renderAlerts()
    await editDestination("slack-1")
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#new" } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))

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
    detectorsPage()
    fireEvent.click(await screen.findByRole("button", { name: "Change when detectors agree" }))
    fireEvent.change(screen.getByLabelText("Time (seconds)"), { target: { value: "111" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    await screen.findByRole("dialog", { name: "Review configuration changes" })
    const shown = shownAfter()

    if (!("sources" in shown)) throw new Error("expected correlation config")
    confirmSaveReview()
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(shown).toStrictEqual(JSON.parse(JSON.stringify(puts[0].config)))
  })
})

const adapter = (name: string, secret: string): WebhookAdapter => ({
  name,
  description: "",
  enabled: true,
  auth: { type: "hmac", secret_env: secret, header: "X-Signature", algorithm: "sha256" },
  fields: { victim_ip: "$.victim_ip" },
})

describe("stable destination and adapter pairing", () => {
  it("keeps an untouched secret unchanged and names the removed first Slack destination", async () => {
    const first = { type: "slack" as const, webhook_url: "first-old-secret", channel: "#first" }
    const second = { type: "slack" as const, webhook_url: "second-old-secret", channel: "#second" }
    const puts: AlertingPut[] = []

    controller.route("GET", ALERTING, () => json({ destinations: [first, second], events: [], revision: "rev-1" }))
    controller.route("PUT", ALERTING, (request) => {
      const put = bodyOf<AlertingPut>(request.body)
      puts.push(put)

      return json({ destinations: put.destinations, events: put.events, revision: "rev-2" })
    })
    renderAlerts()
    await openDestination("slack-1")
    fireEvent.click(screen.getByRole("button", { name: "Remove Slack destination 1" }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    const summary = within(dialog).getByRole("region", { name: "Summary of changes" })

    expect(summary).toHaveTextContent("Slack destination 1 removed.")
    expect(summary).not.toHaveTextContent("Slack destination 2 removed.")
    expect(within(dialog).getByRole("region", { name: "What will be sent" })).not.toHaveTextContent(/:\s*['"]?changed/)
    expect(dialog).not.toHaveTextContent("first-old-secret")
    expect(dialog).not.toHaveTextContent("second-old-secret")

    confirmSaveReview()
    await waitFor(() => expect(puts).toHaveLength(1))
    expect(puts[0].destinations).toStrictEqual([{ ...second, saved_index: 1 }])
  })

  it("does not call a channel edit an addition and removal or mark secrets changed", async () => {
    const first = { type: "slack" as const, webhook_url: "first-old-secret", channel: "#first" }
    const second = { type: "slack" as const, webhook_url: "second-old-secret", channel: "#second" }

    controller.route("GET", ALERTING, () => json({ destinations: [first, second], events: [], revision: "rev-1" }))
    renderAlerts()
    await editDestination("slack-1")
    fireEvent.change(screen.getByLabelText("Channel (legacy only)"), { target: { value: "#renamed" } })
    fireEvent.click(screen.getByRole("button", { name: "Done" }))
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    const summary = within(dialog).getByRole("region", { name: "Summary of changes" })

    expect(summary).toHaveTextContent("Destination settings changed for Slack destination 1.")
    expect(summary).not.toHaveTextContent(/added|removed/)
    expect(within(dialog).getByRole("region", { name: "What will be sent" })).not.toHaveTextContent("webhook_url: changed")
    expect(dialog).not.toHaveTextContent("first-old-secret")
    expect(dialog).not.toHaveTextContent("second-old-secret")
  })

  it("pairs reordered destinations by their ids", () => {
    const one = { type: "slack" as const, webhook_url: "one-old-secret", channel: "#one" }
    const two = { type: "slack" as const, webhook_url: "two-old-secret", channel: "#two" }

    const review = alertingReview(
      { destinations: [one, two], events: [] },
      { destinations: [two, one], events: [] },
      { before: ["saved:0", "saved:1"], after: ["saved:1", "saved:0"] },
    )

    expect(review.summary).toContain("Destination order changed.")
    expect(review.summary.join(" ")).not.toMatch(/added|removed/)
    expect(review.after).not.toContain("changed")
    expect(review.after).not.toContain("old-secret")
  })

  it("keeps an untouched adapter secret unchanged when the first adapter is removed", async () => {
    const first = adapter("first", "first-old-secret")
    const second = adapter("second", "second-old-secret")
    const config = { ...correlation(), webhook_adapters: [first, second] }

    controller.route("GET", CORRELATION, () => json({ config, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    detectorsPage()
    await inDetails("first", "Remove")
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })

    expect(within(dialog).getByRole("region", { name: "Summary of changes" })).toHaveTextContent('Webhook adapter "first" removed.')
    expect(within(dialog).getByRole("region", { name: "What will be sent" })).not.toHaveTextContent(/:\s*['"]?changed/)
    expect(dialog).not.toHaveTextContent("first-old-secret")
    expect(dialog).not.toHaveTextContent("second-old-secret")
  })
})

describe("no-change notices inside edit dialogs", () => {
  const source = { weight: 1, type: "detector", confidence_mapping: {}, mode: "primary" as const, match_dimensions: [] }

  const migratedAdapter: WebhookAdapter = {
    name: "radware",
    description: "",
    enabled: true,
    auth: { type: "hmac", secret_env: "PREFIXD_WEBHOOK_RADWARE_SECRET", header: "X-Signature", algorithm: "sha256" },
    fields: { victim_ip: "$.victim_ip" },
  }

  beforeEach(() => {
    controller.route("GET", CORRELATION, () => json({
      config: { ...correlation(), sources: { fastnetmon: source }, webhook_adapters: [migratedAdapter] },
      loaded_at: "2026-12-22T08:00:00Z",
      revision: "rev-1",
    }))
  })

  it("announces no changes inside the source edit dialog", async () => {
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    expect(within(dialog).getByRole("status")).toHaveTextContent("No changes to save.")
    expect(controller.calls("PUT", CORRELATION)).toHaveLength(0)
  })

  it("keeps reports_end when a source is saved, and changes it only when asked", async () => {
    const saved = { ...correlation(), sources: { fastnetmon: { ...source, reports_end: true } } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()

    for (const [index, change, sent] of [
      [0, (dialog: HTMLElement) => fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Weight" }), { target: { value: "2" } }), { weight: 2, reports_end: true }],
      [1, (dialog: HTMLElement) => fireEvent.click(within(dialog).getByRole("checkbox", { name: "Tells when an attack ends" })), { weight: 1, reports_end: false }],
    ] as const) {
      await inDetails("fastnetmon", "Edit")
      const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
      expect(within(dialog).getByRole("checkbox", { name: "Tells when an attack ends" })).toBeChecked()
      change(dialog)
      fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
      confirmSaveReview()
      await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(index + 1))
      expect(bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[index].body).config.sources.fastnetmon).toMatchObject(sent)
    }
  })

  it("names a changed reports_end in the review", () => {
    const on = { ...correlation(), sources: { fastnetmon: { ...source, reports_end: true } } }
    const off = { ...correlation(), sources: { fastnetmon: source } }
    expect(correlationReview(off, on).summary).toEqual(['Source "fastnetmon" now keeps its attacks open until it reports their end.'])
    expect(correlationReview(on, off).summary).toEqual(['Source "fastnetmon" no longer keeps attacks open. Its open attacks end now.'])
  })

  it("keeps heartbeat settings untouched while editing a source, including through a mode change", async () => {
    const saved = {
      ...correlation(),
      sources: { fastnetmon: { ...source, heartbeat_interval_seconds: 90, heartbeat_traffic: true } },
    }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Weight" }), { target: { value: "2" } })
    fireEvent.click(within(dialog).getByRole("radio", { name: /Only confirms others/ }))
    fireEvent.click(within(dialog).getByRole("checkbox", { name: "customer" }))
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    const sent = bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[0].body).config.sources.fastnetmon
    expect(sent).toMatchObject({
      weight: 2,
      mode: "corroborating",
      match_dimensions: ["customer_id"],
      heartbeat_interval_seconds: 90,
      heartbeat_traffic: true,
    })
  })

  it("keeps absent heartbeat settings absent when a source is saved", async () => {
    const saved = { ...correlation(), sources: { fastnetmon: source } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Weight" }), { target: { value: "2" } })
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    const sent = bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[0].body).config.sources.fastnetmon
    expect(sent).toMatchObject({ weight: 2 })
    expect(sent).not.toHaveProperty("heartbeat_interval_seconds")
    expect(sent).not.toHaveProperty("heartbeat_traffic")
  })

  it("names changed heartbeat settings in the review", () => {
    const watching = { ...correlation(), sources: { fastnetmon: { ...source, heartbeat_interval_seconds: 90 } } }
    const changed = { ...correlation(), sources: { fastnetmon: { ...source, heartbeat_interval_seconds: 120 } } }
    const withTraffic = { ...watching, sources: { fastnetmon: { ...source, heartbeat_interval_seconds: 90, heartbeat_traffic: true } } }
    const plain = { ...correlation(), sources: { fastnetmon: source } }

    expect(correlationReview(plain, watching).summary).toEqual(['Source "fastnetmon" heartbeat interval set to 90s.'])
    expect(correlationReview(watching, changed).summary).toEqual(['Source "fastnetmon" heartbeat interval changed from 90s to 120s.'])
    expect(correlationReview(watching, plain).summary).toEqual(['Source "fastnetmon" heartbeat interval removed.'])
    expect(correlationReview(watching, withTraffic).summary).toEqual(['Source "fastnetmon" heartbeat now expects traffic progress.'])
    expect(correlationReview(withTraffic, watching).summary).toEqual(['Source "fastnetmon" heartbeat no longer expects traffic progress.'])
    expect(correlationReview(withTraffic, { ...plain, sources: {} }).summary).toEqual([
      'Source "fastnetmon" removed.',
      'Source "fastnetmon" heartbeat interval removed.',
      'Source "fastnetmon" heartbeat no longer expects traffic progress.',
    ])
    expect(correlationReview(withTraffic, withTraffic)).toMatchObject({ changed: false, summary: [] })
  })

  it("sets both heartbeat inputs and names them in the review", async () => {
    const saved = { ...correlation(), sources: { fastnetmon: source } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    const gap = within(dialog).getByRole("spinbutton", { name: "Longest gap (seconds)" })
    const traffic = within(dialog).getByRole("checkbox", { name: "Expects traffic counters" })

    expect(gap).toHaveValue(null)
    expect(traffic).not.toBeChecked()
    expect(traffic).toBeDisabled()
    fireEvent.change(gap, { target: { value: "90" } })
    expect(traffic).toBeEnabled()
    fireEvent.click(traffic)
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    const review = await screen.findByRole("dialog", { name: "Review configuration changes" })
    const summary = within(review).getByRole("region", { name: "Summary of changes" })

    expect(summary).toHaveTextContent('Source "fastnetmon" heartbeat interval set to 90s.')
    expect(summary).toHaveTextContent('Source "fastnetmon" heartbeat now expects traffic progress.')
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    expect(bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[0].body).config.sources.fastnetmon).toMatchObject({
      heartbeat_interval_seconds: 90,
      heartbeat_traffic: true,
    })
  })

  it("leaves the traffic expectation off when only the heartbeat gap is set", async () => {
    const saved = { ...correlation(), sources: { fastnetmon: source } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Longest gap (seconds)" }), { target: { value: "120" } })
    expect(within(dialog).getByRole("checkbox", { name: "Expects traffic counters" })).not.toBeChecked()
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    const review = await screen.findByRole("dialog", { name: "Review configuration changes" })

    expect(within(review).getByRole("region", { name: "Summary of changes" })).toHaveTextContent('Source "fastnetmon" heartbeat interval set to 120s.')
    expect(within(review).getByRole("region", { name: "Summary of changes" })).not.toHaveTextContent("traffic progress")
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    const sent = bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[0].body).config.sources.fastnetmon

    expect(sent.heartbeat_interval_seconds).toBe(120)
    expect(sent).not.toHaveProperty("heartbeat_traffic")
  })

  it("removes both heartbeat fields when the gap is cleared", async () => {
    const saved = {
      ...correlation(),
      sources: { fastnetmon: { ...source, heartbeat_interval_seconds: 90, heartbeat_traffic: true } },
    }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    const traffic = within(dialog).getByRole("checkbox", { name: "Expects traffic counters" })

    expect(traffic).toBeChecked()
    fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Longest gap (seconds)" }), { target: { value: "" } })
    expect(traffic).not.toBeChecked()
    expect(traffic).toBeDisabled()
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    const review = await screen.findByRole("dialog", { name: "Review configuration changes" })
    const summary = within(review).getByRole("region", { name: "Summary of changes" })

    expect(summary).toHaveTextContent('Source "fastnetmon" heartbeat interval removed.')
    expect(summary).toHaveTextContent('Source "fastnetmon" heartbeat no longer expects traffic progress.')
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    const sent = bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[0].body).config.sources.fastnetmon

    expect(sent).not.toHaveProperty("heartbeat_interval_seconds")
    expect(sent).not.toHaveProperty("heartbeat_traffic")
  })

  it("turns off a saved traffic expectation and names it in the review", async () => {
    const saved = {
      ...correlation(),
      sources: { fastnetmon: { ...source, heartbeat_interval_seconds: 90, heartbeat_traffic: true } },
    }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    controller.route("PUT", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:01:00Z", revision: "rev-2" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    fireEvent.click(within(dialog).getByRole("checkbox", { name: "Expects traffic counters" }))
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    const review = await screen.findByRole("dialog", { name: "Review configuration changes" })

    expect(within(review).getByRole("region", { name: "Summary of changes" })).toHaveTextContent('Source "fastnetmon" heartbeat no longer expects traffic progress.')
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("PUT", CORRELATION)).toHaveLength(1))
    expect(bodyOf<CorrelationPut>(controller.calls("PUT", CORRELATION)[0].body).config.sources.fastnetmon).toMatchObject({
      heartbeat_interval_seconds: 90,
      heartbeat_traffic: false,
    })
  })

  it("refuses an out-of-range heartbeat gap before sending", async () => {
    const saved = { ...correlation(), sources: { fastnetmon: source } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    detectorsPage()
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    const gap = within(dialog).getByRole("spinbutton", { name: "Longest gap (seconds)" })
    const save = within(dialog).getByRole("button", { name: "Save" })

    for (const invalid of ["59", "86401", "60.5"]) {
      fireEvent.change(gap, { target: { value: invalid } })
      expect(within(dialog).getByRole("alert")).toHaveTextContent("heartbeat_interval_seconds must be a whole number from 60 to 86400 seconds")
      expect(save).toBeDisabled()
    }

    fireEvent.change(gap, { target: { value: "60" } })
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
    expect(save).toBeEnabled()
    fireEvent.change(gap, { target: { value: "86400" } })
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
    expect(save).toBeEnabled()
    expect(controller.calls("PUT", CORRELATION)).toHaveLength(0)
  })

  it("refuses a heartbeat watch with authentication disabled, and allows editing without one", async () => {
    signIn(controller, "none", null)
    const saved = { ...correlation(), sources: { fastnetmon: source } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    detectorsPage()
    await screen.findByRole("button", { name: "Add detector" })
    await inDetails("fastnetmon", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit fastnetmon" })
    const gap = within(dialog).getByRole("spinbutton", { name: "Longest gap (seconds)" })
    const save = within(dialog).getByRole("button", { name: "Save" })

    fireEvent.change(gap, { target: { value: "60" } })
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Heartbeat watch needs http.auth.mode credentials; mode none supplies no detector identity")
    expect(save).toBeDisabled()
    fireEvent.change(gap, { target: { value: "" } })
    expect(within(dialog).queryByRole("alert")).not.toBeInTheDocument()
    expect(save).toBeEnabled()
  })

  it("refuses a heartbeat watch under a source name outside the token pattern", async () => {
    const saved = { ...correlation(), sources: { Fast_Net: source } }
    controller.route("GET", CORRELATION, () => json({ config: saved, loaded_at: "2026-12-22T08:00:00Z", revision: "rev-1" }))
    detectorsPage()
    await inDetails("Fast_Net", "Edit")
    const dialog = await screen.findByRole("dialog", { name: "Edit Fast_Net" })
    const save = within(dialog).getByRole("button", { name: "Save" })

    expect(save).toBeEnabled()
    fireEvent.change(within(dialog).getByRole("spinbutton", { name: "Longest gap (seconds)" }), { target: { value: "60" } })
    expect(within(dialog).getByRole("alert")).toHaveTextContent("heartbeat watch source name must match ^[a-z0-9][a-z0-9_-]{0,63}$, the token source pattern")
    expect(save).toBeDisabled()
  })

  it("announces no changes inside the adapter edit dialog", async () => {
    detectorsPage()
    await inDetails("radware", "Edit webhook")
    const dialog = await screen.findByRole("dialog", { name: "Edit webhook radware" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }))
    expect(within(dialog).getByRole("status")).toHaveTextContent("No changes to save.")
    expect(controller.calls("PUT", CORRELATION)).toHaveLength(0)
  })
})

it("names source role and weight changes", () => {
  const before = { ...correlation(), sources: { fastnetmon: { weight: 1, type: "detector", confidence_mapping: {}, mode: "primary" as const } } }
  const heavier = { ...before, sources: { fastnetmon: { ...before.sources.fastnetmon, weight: 3 } } }
  const corroborating = { ...before, sources: { fastnetmon: { ...before.sources.fastnetmon, mode: "corroborating" as const, match_dimensions: ["pop" as const] } } }
  const primary = { ...before, sources: { fastnetmon: { ...before.sources.fastnetmon, mode: "primary" as const } } }
  const onlyCorroborates = correlationReview(before, corroborating)
  const mayStartBan = correlationReview(corroborating, primary)

  expect(correlationReview(before, heavier).summary).toContain('Source "fastnetmon" weight changed from 1 to 3.')
  expect(onlyCorroborates.summary.join(" ")).toContain('Source "fastnetmon" role changed from primary to corroborating (only corroborates; cannot start a ban).')
  expect(mayStartBan.summary.join(" ")).toContain('Source "fastnetmon" role changed from corroborating to primary (may start a ban).')
})

  it("masks valid HMAC secret_env names in the review and names the change", () => {
    const before = { ...correlation(300), webhook_adapters: [adapter("radware", "PREFIXD_WEBHOOK_RADWARE_OLD")] }
    const after = { ...before, webhook_adapters: [adapter("radware", "PREFIXD_WEBHOOK_RADWARE_NEW")] }
    const review = correlationReview(before, after)

    expect(review.changed).toBe(true)
    expect(review.before).not.toContain("PREFIXD_WEBHOOK_RADWARE_OLD")
    expect(review.after).not.toContain("PREFIXD_WEBHOOK_RADWARE_NEW")
    expect(review.before).toMatch(/secret_env: ['"]?\*\*\*/)
    expect(review.after).toMatch(/secret_env: ['"]?changed/)
    expect(review.summary).toContain('Webhook adapter "radware" secret changed.')
  })

  it("summarizes a playbook with a null rule entry without failing", () => {
    const before = [playbook("edge")]
    const malformed = [{ ...playbook("edge"), steps: [{ action: undefined, ttl_seconds: 120, rules: [null] }] }]
    // SAFETY: the YAML editor can produce a null rule entry; this fixture reproduces that malformed draft.
    const after = JSON.parse(JSON.stringify(malformed)) as ConfigPlaybook[]
    const review = playbookReview(before, after)

    expect(review.changed).toBe(true)
    expect(review.summary).toContain('Playbook "edge" changed action: police → rules.')
  })

describe("list entry pairing with null options", () => {
  const nullablePlaybook = (name: string): ConfigPlaybook => ({ ...playbook(name), correlation: null })
  const nullableAdapter = (name: string): WebhookAdapter => ({ ...adapter(name, "secret"), root_path: null })

  function nullableDestination(channel: string): AlertingDestination {
    // SAFETY: the controller can send null for an unset optional destination field.
    return JSON.parse(JSON.stringify({ type: "slack", webhook_url: `${channel}-secret`, channel, events: null })) as AlertingDestination
  }

  it("removes the first playbook without showing the second playbook's null as changed", () => {
    const first = nullablePlaybook("a")
    const second = nullablePlaybook("b")
    const review = playbookReview([first, second], [second])
    // SAFETY: the review YAML has the test configuration shape.
    const before = yaml.load(review.before) as { playbooks: { name: string; correlation?: unknown }[] }

    expect(before.playbooks.find((entry) => entry.name === "b")).not.toHaveProperty("correlation")
  })

  it("adds a playbook before another without showing the untouched playbook's null as changed", () => {
    const first = nullablePlaybook("a")
    const second = nullablePlaybook("b")
    const review = playbookReview([second], [first, second])
    // SAFETY: the review YAML has the test configuration shape.
    const after = yaml.load(review.after) as { playbooks: { name: string; correlation?: unknown }[] }

    expect(after.playbooks.find((entry) => entry.name === "b")).not.toHaveProperty("correlation")
  })

  it("removes the first adapter without showing the second adapter's null as changed", () => {
    const first = nullableAdapter("first")
    const second = nullableAdapter("second")
    const beforeConfig = { ...correlation(300), webhook_adapters: [first, second] }
    const afterConfig = { ...beforeConfig, webhook_adapters: [second] }
    const review = correlationReview(beforeConfig, afterConfig)
    // SAFETY: the review YAML has the test configuration shape.
    const before = yaml.load(review.before) as { webhook_adapters: { name: string; root_path?: unknown }[] }

    expect(before.webhook_adapters.find((entry) => entry.name === "second")).not.toHaveProperty("root_path")
  })

  it("adds an adapter before another without showing the untouched adapter's null as changed", () => {
    const first = nullableAdapter("first")
    const second = nullableAdapter("second")
    const beforeConfig = { ...correlation(300), webhook_adapters: [second] }
    const afterConfig = { ...beforeConfig, webhook_adapters: [first, second] }
    const review = correlationReview(beforeConfig, afterConfig)
    // SAFETY: the review YAML has the test configuration shape.
    const after = yaml.load(review.after) as { webhook_adapters: { name: string; root_path?: unknown }[] }

    expect(after.webhook_adapters.find((entry) => entry.name === "second")).not.toHaveProperty("root_path")
  })

  it("removes the first destination without showing the second destination's null as changed", () => {
    const first = nullableDestination("#first")
    const second = nullableDestination("#second")

    const review = alertingReview(
      { destinations: [first, second], events: [] },
      { destinations: [second], events: [] },
      { before: ["saved:0", "saved:1"], after: ["saved:1"] },
    )

    // SAFETY: the review YAML has the test configuration shape.
    const before = yaml.load(review.before) as { destinations: { channel: string; events?: unknown }[] }

    expect(before.destinations.find((entry) => entry.channel === "#second")).not.toHaveProperty("events")
  })

  it("adds a destination before another without showing the untouched destination's null as changed", () => {
    const first = nullableDestination("#first")
    const second = nullableDestination("#second")

    const review = alertingReview(
      { destinations: [second], events: [] },
      { destinations: [first, second], events: [] },
      { before: ["saved:1"], after: ["new:0", "saved:1"] },
    )

    // SAFETY: the review YAML has the test configuration shape.
    const after = yaml.load(review.after) as { destinations: { channel: string; events?: unknown }[] }

    expect(after.destinations.find((entry) => entry.channel === "#second")).not.toHaveProperty("events")
  })
})

describe("secrets in the review", () => {
  const oldSecret = "seeded-old-secret-value"
  const newSecret = "seeded-new-secret-value"
  const otherSecret = "seeded-unchanged-secret-value"
  const headerSecret = "seeded-header-secret-value"

  const cases: {
    name: string
    type: string
    destination: AlertingDestination
    field: string
    key: "webhook_url" | "bot_token" | "routing_key" | "api_key" | "url" | "secret"
    value?: string
  }[] = [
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
    renderAlerts()
    await editDestination(`${destination.type}-1`)
    fireEvent.change(screen.getByLabelText(field, { exact: true }), { target: { value: newSecret } })
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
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
    windowWidth(1440)
    const app = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    await findPlaybooks()
    editPlaybook("edge")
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
    detectorsPage()
    fireEvent.click(await screen.findByRole("button", { name: "Change when detectors agree" }))
    const windowField = screen.getByLabelText("Time (seconds)")
    fireEvent.change(windowField, { target: { value: "111" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    fireEvent.change(windowField, { target: { value: "222" } })
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Review configuration changes" })).not.toBeInTheDocument())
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
    windowWidth(1440)
    renderApp(<ConfigPage />, { url: "/config?tab=alerting" })
    const reload = await screen.findByRole("button", { name: "Reload" })
    const created = (await editCommonNews()).getByRole("checkbox", { name: /mitigation\.created/ })
    fireEvent.click(created)
    fireEvent.click(screen.getByRole("button", { name: /Save all/ }))
    await screen.findByRole("dialog")
    fireEvent.click(reload)
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.getByRole("checkbox", { name: /mitigation\.created/ })).toBeChecked()
    expect(controller.calls("PUT", ALERTING)).toHaveLength(0)
  })
})

it("closes on Escape and returns focus to the save button", async () => {
  setupPlaybookRoutes()
  windowWidth(1440)
  renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
  await findPlaybooks()
    editPlaybook("edge")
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
  windowWidth(1440)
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

it("shows context around a contiguous block of changes", () => {
  const lines = Array.from({ length: 20 }, (_, index) => `  line${index}: value${index}`)
  const before = lines.join("\n")
  const after = [...lines.slice(0, 8), "  changed: one", "  changed: two", "  changed: three", ...lines.slice(8)].join("\n")
  render(<ContextHarness before={before} after={after} />)

  const pre = screen.getByRole("region", { name: "What will be sent" }).querySelector("pre")

  if (!pre) throw new Error("expected the diff")
  expect(pre).toHaveTextContent("line5: value5")
  expect(pre).not.toHaveTextContent("line4: value4")
  expect(pre).toHaveTextContent("line10: value10")
  expect(pre).not.toHaveTextContent("line11: value11")
  expect(pre).toHaveTextContent("changed: two")
})
