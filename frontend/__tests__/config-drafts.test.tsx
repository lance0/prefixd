import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { AlertingConfigPanel } from "@/components/dashboard/alerting-config-panel"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { WebhookAdaptersEditor } from "@/components/dashboard/correlation/webhook-adapters"
import type {
  AlertingConfigResponse,
  AlertingDestination,
  ConfigPlaybook,
  ConfigPlaybooksResponse,
  CorrelationConfig,
  CorrelationConfigResponse,
  WebhookAdapter,
} from "@/lib/api"
import {
  deferred,
  failure,
  json,
  operatorResponse,
  renderApp,
  settle,
  signIn,
  useFakeController,
} from "./support/fake-controller"

const controller = useFakeController()

const BANNER = "Someone changed this configuration while you were editing."

const playbook: ConfigPlaybook = {
  name: "edge",
  match: { vector: "udp_flood", scope: "prefix" },
  steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: 120 }],
}

const slack: AlertingDestination = { type: "slack", webhook_url: "https://hooks.example/secret", channel: "#alerts" }

const correlationConfig: CorrelationConfig = {
  enabled: true,
  window_seconds: 300,
  min_sources: 2,
  confidence_threshold: 0.5,
  default_weight: 1,
  sources: {
    fastnetmon: { weight: 1, type: "detector", confidence_mapping: {} },
  },
  webhook_adapters: [],
}

const adapter: WebhookAdapter = {
  name: "radware",
  description: "old description",
  enabled: true,
  auth: { type: "hmac", secret_env: "PREFIXD_WEBHOOK_RADWARE_SECRET", header: "X-Signature-SHA256", algorithm: "sha256" },
  root_path: null,
  fields: {
    victim_ip: "$.victim_ip",
    vector: null,
    timestamp: null,
    bps: null,
    pps: null,
    confidence: null,
    source_id: null,
    top_dst_ports: null,
    top_src_ports: null,
    action: null,
  },
  vector_map: {},
  default_vector: null,
  confidence_scale: null,
  source_id_prefix: null,
}

function playbooks(rev: string, list: ConfigPlaybook[] = [playbook]): ConfigPlaybooksResponse {
  return {
    playbooks: list,
    total_playbooks: list.length,
    loaded_at: rev.endsWith("-1") ? "2026-12-21T08:00:00Z" : "2026-12-21T09:00:00Z",
    revision: rev,
  }
}

function alerting(rev: string, destinations: AlertingDestination[] = [slack], events: string[] = []): AlertingConfigResponse {
  return { destinations, events, revision: rev }
}

function correlation(rev: string, config: CorrelationConfig = correlationConfig): CorrelationConfigResponse {
  return { config, loaded_at: "2026-12-21T08:00:00Z", revision: rev }
}

function conflict(reason?: string): Response {
  return json({
    code: "conflict_config_revision",
    error: "configuration changed",
    details: reason === undefined ? {} : { reason },
  }, 409)
}

function admin() {
  signIn(controller, "credentials", operatorResponse("admin"))
}

async function refetch(mutate: ReturnType<typeof renderApp>["mutate"], key: string) {
  await act(async () => {
    await mutate()(key).catch(() => {})
  })
}

async function discardDraft() {
  fireEvent.click(screen.getByRole("button", { name: "Discard my draft" }))
  const dialog = await screen.findByRole("alertdialog", { name: "Discard your draft?" })
  fireEvent.click(within(dialog).getByRole("button", { name: "Discard draft" }))
  await waitFor(() => expect(screen.queryByRole("alertdialog", { name: "Discard your draft?" })).not.toBeInTheDocument())
}

interface PlaybookState {
  response: ConfigPlaybooksResponse
  fail?: boolean
  put?: (body: { playbooks: ConfigPlaybook[]; revision: string }) => Response | Promise<Response>
}

interface AlertingState {
  response: AlertingConfigResponse
  fail?: boolean
  put?: (body: AlertingConfigResponse) => Response
}

interface CorrelationState {
  response: CorrelationConfigResponse
  fail?: boolean
  put?: (body: { config: CorrelationConfig; revision: string }) => Response
}

function playbookRoutes(state: PlaybookState) {
  controller.route("GET", "/v1/config/settings", () => json({ settings: {} }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  controller.route("GET", "/v1/config/correlation", () => json(correlation("correlation-rev-1")))
  controller.route("GET", "/v1/config/playbooks", () => state.fail ? failure(503, "playbooks unavailable") : json(state.response))
  controller.route("PUT", "/v1/config/playbooks", (request) => {
    // SAFETY: the test route wrote this request body.
    const body = JSON.parse(request.body ?? "{}") as { playbooks: ConfigPlaybook[]; revision: string }

    if (state.put) return state.put(body)

    state.response = playbooks("playbooks-rev-saved", body.playbooks)

    return json(state.response)
  })
}

function alertingRoutes(state: AlertingState) {
  controller.route("GET", "/v1/config/alerting", () => state.fail ? failure(503, "alerting unavailable") : json(state.response))
  controller.route("PUT", "/v1/config/alerting", (request) => {
    // SAFETY: the test route wrote this request body.
    const body = JSON.parse(request.body ?? "{}") as AlertingConfigResponse

    if (state.put) return state.put(body)

    state.response = alerting("alerting-rev-saved", body.destinations, body.events)

    return json(state.response)
  })
}

function correlationRoutes(state: CorrelationState) {
  controller.route("GET", "/v1/config/correlation", () => state.fail ? failure(503, "correlation unavailable") : json(state.response))
  controller.route("GET", "/v1/config/playbooks", () => json(playbooks("playbooks-rev-1")))
  controller.route("PUT", "/v1/config/correlation", (request) => {
    // SAFETY: the test route wrote this request body.
    const body = JSON.parse(request.body ?? "{}") as { config: CorrelationConfig; revision: string }

    if (state.put) return state.put(body)

    state.response = correlation("correlation-rev-saved", body.config)

    return json(state.response)
  })
}

describe("playbook workspace drafts", () => {
  it("keeps a dirty draft through a newer version, review, and a knowing rebase", async () => {
    admin()
    const state = { response: playbooks("playbooks-rev-1") }
    playbookRoutes(state)
    const view = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "draft-sensor" } })

    state.response = playbooks("playbooks-rev-2", [{ ...playbook, name: "newer" }])
    await refetch(view.mutate, "config-playbooks")

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByText(/Playbooks changed: added newer/)).toBeInTheDocument()
    expect(screen.getByLabelText("Source")).toHaveValue("draft-sensor")
    expect(screen.getByRole("button", { name: "Save all" })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    const heading = await screen.findByRole("heading", { name: "New version" })
    expect(heading).toHaveFocus()
    expect(screen.getByText(/name: newer/)).toBeInTheDocument()
    expect(screen.getByLabelText("Source")).toHaveValue("draft-sensor")

    fireEvent.click(screen.getByRole("button", { name: "Keep my draft on top of this version" }))
    expect(screen.queryByText(BANNER)).toBeNull()
    fireEvent.click(screen.getByRole("button", { name: "Save all" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/playbooks")[0]!.body ?? "")
    expect(sent.revision).toBe("playbooks-rev-2")
    expect(sent.playbooks[0].match.source).toBe("draft-sensor")
  })

  it("keeps the draft and shows a retry when a refetch fails, then notices the newer version on retry", async () => {
    admin()
    const state: PlaybookState = { response: playbooks("playbooks-rev-1") }
    playbookRoutes(state)
    const view = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "draft-sensor" } })

    state.fail = true
    await refetch(view.mutate, "config-playbooks")
    expect(await screen.findByRole("alert")).toHaveTextContent(/Your draft is still here/)
    expect(screen.getByLabelText("Source")).toHaveValue("draft-sensor")

    state.fail = false
    state.response = playbooks("playbooks-rev-2", [{ ...playbook, name: "newer" }])
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByLabelText("Source")).toHaveValue("draft-sensor")
  })

  it("disables save after a 409 until review and sends the rebased revision", async () => {
    admin()
    let calls = 0

    const state: PlaybookState = { response: playbooks("playbooks-rev-1") }

    state.put = (body) => {
      calls += 1

      if (calls === 1) {
        state.response = playbooks("playbooks-rev-2", [{ ...playbook, name: "newer" }])

        return conflict("version_changed")
      }

      state.response = playbooks("playbooks-rev-saved", body.playbooks)

      return json(state.response)
    }

    playbookRoutes(state)
    renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "draft-sensor" } })
    fireEvent.click(screen.getByRole("button", { name: "Save all" }))

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByLabelText("Source")).toHaveValue("draft-sensor")
    expect(screen.getByRole("button", { name: "Save all" })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(screen.getByRole("button", { name: "Save all" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(2))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/playbooks")[1]!.body ?? "")
    expect(sent.revision).toBe("playbooks-rev-2")
    expect(sent.playbooks[0].match.source).toBe("draft-sensor")
  })

  it("discards a dirty draft only after confirmation and loads the newer version", async () => {
    admin()
    const state = { response: playbooks("playbooks-rev-1") }
    playbookRoutes(state)
    const view = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "draft-sensor" } })

    state.response = playbooks("playbooks-rev-2", [{ ...playbook, name: "newer" }])
    await refetch(view.mutate, "config-playbooks")
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    await discardDraft()

    expect(await screen.findByRole("button", { name: "Edit playbook newer" })).toBeInTheDocument()
    expect(screen.queryByText(BANNER)).toBeNull()
  })

  it("follows a newer version while the editor is clean", async () => {
    admin()
    const state = { response: playbooks("playbooks-rev-1") }
    playbookRoutes(state)
    const view = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    expect(await screen.findByRole("button", { name: "Edit playbook edge" })).toBeInTheDocument()

    state.response = playbooks("playbooks-rev-2", [{ ...playbook, name: "newer" }])
    await refetch(view.mutate, "config-playbooks")

    expect(await screen.findByRole("button", { name: "Edit playbook newer" })).toBeInTheDocument()
    expect(screen.queryByText(BANNER)).toBeNull()
  })

  it("uses the revision from a save response and ignores an older refetch landed during the save", async () => {
    admin()
    const firstSave = deferred<Response>()
    const staleRead = deferred<Response>()
    const sent: Array<{ playbooks: ConfigPlaybook[]; revision: string }> = []

    const state: PlaybookState = { response: playbooks("playbooks-rev-1") }

    state.put = (body) => {
      sent.push(body)

      if (sent.length === 1) return firstSave.promise
      state.response = playbooks("playbooks-rev-3", body.playbooks)

      return json(state.response)
    }

    playbookRoutes(state)
    const view = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "draft-sensor" } })
    controller.route("GET", "/v1/config/playbooks", () => staleRead.promise)
    fireEvent.click(screen.getByRole("button", { name: "Save all" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(1))

    let pendingRead: Promise<unknown> = Promise.resolve()
    await act(async () => {
      pendingRead = view.mutate()("config-playbooks").catch(() => {})
    })
    await act(async () => {
      firstSave.resolve(json(playbooks("playbooks-rev-2", sent[0]!.playbooks)))
    })
    await waitFor(() => expect(screen.getByText(/Source: draft-sensor/)).toBeInTheDocument())
    await act(async () => {
      staleRead.resolve(json(playbooks("playbooks-rev-1")))
      await pendingRead
    })
    await settle()
    expect(screen.getByText(/Source: draft-sensor/)).toBeInTheDocument()
    expect(screen.queryByText(BANNER)).toBeNull()

    fireEvent.click(screen.getByRole("button", { name: "Edit playbook edge" }))
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "second-edit" } })
    fireEvent.click(screen.getByRole("button", { name: "Save all" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/playbooks")).toHaveLength(2))
    expect(sent[1]!.revision).toBe("playbooks-rev-2")
    expect(sent[1]!.playbooks[0]!.match.source).toBe("second-edit")
  })
})

describe("alerting panel drafts", () => {
  async function openSlackChannel() {
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit Slack destination 1" }))

    return screen.getByRole("textbox", { name: "Channel (legacy only)" })
  }

  it("keeps a dirty draft through a newer version, review, and a knowing rebase", async () => {
    admin()
    const state = { response: alerting("alerting-rev-1") }
    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })

    state.response = alerting("alerting-rev-2", [{ ...slack, channel: "#latest" }])
    await refetch(view.mutate, "alerting-config")

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByText("Destinations changed: changed Slack.")).toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "Channel (legacy only)" })).toHaveValue("#draft")
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    expect(await screen.findByRole("heading", { name: "New version" })).toHaveFocus()
    expect(screen.getByText(/#latest/)).toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "Channel (legacy only)" })).toHaveValue("#draft")

    fireEvent.click(screen.getByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/alerting")[0]!.body ?? "")
    expect(sent.revision).toBe("alerting-rev-2")
    expect(sent.destinations[0].channel).toBe("#draft")
  })

  it("keeps the draft and shows a retry when a refetch fails", async () => {
    admin()
    const state: AlertingState = { response: alerting("alerting-rev-1") }
    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })

    state.fail = true
    await refetch(view.mutate, "alerting-config")
    expect(await screen.findByRole("alert")).toHaveTextContent(/Your draft is still here/)
    expect(screen.getByRole("textbox", { name: "Channel (legacy only)" })).toHaveValue("#draft")

    state.fail = false
    state.response = alerting("alerting-rev-2", [{ ...slack, channel: "#latest" }])
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "Channel (legacy only)" })).toHaveValue("#draft")
  })

  it("disables save after a 409 until review and sends the rebased revision", async () => {
    admin()
    let calls = 0

    const state: AlertingState = {
      response: alerting("alerting-rev-1"),
    }

    state.put = (body) => {
      calls += 1

      if (calls === 1) {
        state.response = alerting("alerting-rev-2", [{ ...slack, channel: "#latest" }])

        return conflict("version_changed")
      }

      state.response = alerting("alerting-rev-saved", body.destinations, body.events)

      return json(state.response)
    }

    alertingRoutes(state)
    renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(2))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/alerting")[1]!.body ?? "")
    expect(sent.revision).toBe("alerting-rev-2")
    expect(sent.destinations[0].channel).toBe("#draft")
  })

  it("points a file_changed refusal to reload, then offers review after the reload adopts a new revision", async () => {
    admin()

    const state: AlertingState = {
      response: alerting("alerting-rev-1"),
      put: () => conflict("file_changed"),
    }

    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    expect(await screen.findByText("This configuration file was edited on disk.")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Reload configuration" })).toHaveAttribute("href", "/config")
    expect(screen.queryByRole("button", { name: "Review the new version" })).toBeNull()
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()

    state.response = alerting("alerting-rev-2", [{ ...slack, channel: "#latest" }])
    await refetch(view.mutate, "alerting-config")
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Review the new version" })).toBeInTheDocument()
    expect(screen.getByRole("textbox", { name: "Channel (legacy only)" })).toHaveValue("#draft")
  })

  it("explains restart_required without offering review and disables save", async () => {
    admin()

    const state: AlertingState = {
      response: alerting("alerting-rev-1"),
      put: () => conflict("restart_required"),
    }

    alertingRoutes(state)
    renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    expect(await screen.findByText("The controller must be restarted to load this configuration.")).toBeInTheDocument()
    expect(screen.getByText(/alerting\.yaml/)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Review the new version" })).toBeNull()
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()
  })

  it("treats an unknown 409 reason as version_changed and offers review", async () => {
    admin()

    const state: AlertingState = {
      response: alerting("alerting-rev-1"),
      put: () => conflict("surprise"),
    }

    alertingRoutes(state)
    renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Review the new version" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()
  })

  it("asks for the secret again when the newer version no longer has a masked destination", async () => {
    admin()
    const masked: AlertingDestination = { type: "slack", webhook_url: "***", channel: "#alerts" }
    const state = { response: alerting("alerting-rev-1", [masked]) }
    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit Slack destination 1" }))
    fireEvent.click(screen.getByRole("checkbox", { name: "Operational incidents" }))

    state.response = alerting("alerting-rev-2", [{ type: "discord", webhook_url: "https://discord.example/new" }])
    await refetch(view.mutate, "alerting-config")
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))

    expect(await screen.findByText(/Re-enter the secret for a destination that is no longer in the newer configuration/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()
    fireEvent.click(screen.getByRole("button", { name: "Re-enter secret for Slack" }))
    const secret = screen.getByLabelText("Webhook URL")
    expect(secret).toHaveAttribute("placeholder", "Enter the secret again")
    fireEvent.change(secret, { target: { value: "new-secret" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/alerting")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/alerting")[0]!.body ?? "")
    expect(sent.revision).toBe("alerting-rev-2")
    expect(sent.destinations[0].webhook_url).toBe("new-secret")
  })

  it("keeps a masked secret when the newer version still has its destination", async () => {
    admin()
    const masked: AlertingDestination = { type: "slack", webhook_url: "***", channel: "#alerts" }
    const state = { response: alerting("alerting-rev-1", [masked]) }
    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
    fireEvent.click(screen.getByRole("button", { name: "Edit Slack destination 1" }))
    fireEvent.click(screen.getByRole("checkbox", { name: "Operational incidents" }))

    state.response = alerting("alerting-rev-2", [{ ...masked, channel: "#alerts" }], ["mitigation.created"])
    await refetch(view.mutate, "alerting-config")
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))
    expect(screen.queryByText(/Re-enter the secret/)).toBeNull()
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled()
  })

  it("discards a dirty draft only after confirmation and loads the newer version", async () => {
    admin()
    const state = { response: alerting("alerting-rev-1") }
    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    const channel = await openSlackChannel()
    fireEvent.change(channel, { target: { value: "#draft" } })

    state.response = alerting("alerting-rev-2", [{ ...slack, channel: "#latest" }])
    await refetch(view.mutate, "alerting-config")
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    await discardDraft()

    expect(await screen.findByText("#latest")).toBeInTheDocument()
    expect(screen.queryByText(BANNER)).toBeNull()
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull()
  })

  it("follows a newer version while the panel is clean", async () => {
    admin()
    const state = { response: alerting("alerting-rev-1") }
    alertingRoutes(state)
    const view = renderApp(<AlertingConfigPanel />)
    expect(await screen.findByText("Slack")).toBeInTheDocument()

    state.response = alerting("alerting-rev-2", [{ type: "discord", webhook_url: "https://discord.example/new" }])
    await refetch(view.mutate, "alerting-config")

    expect(await screen.findByText("Discord")).toBeInTheDocument()
    expect(screen.queryByText(BANNER)).toBeNull()
  })
})

describe("correlation settings drafts", () => {
  async function openSettings() {
    const view = renderApp(<ConfigTab />, { url: "/correlation" })
    const input = await screen.findByLabelText("Window (seconds)")
    await settle()

    return { view, input }
  }

  it("keeps a dirty draft through a newer version, review, and a knowing rebase", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, input } = await openSettings()
    fireEvent.change(input, { target: { value: "400" } })

    state.response = correlation("correlation-rev-2", { ...correlationConfig, window_seconds: 600, min_sources: 3 })
    await refetch(view.mutate, "correlation-config")

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByText("Fields changed: window, min sources.")).toBeInTheDocument()
    expect(screen.getByLabelText("Window (seconds)")).toHaveValue(400)
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    expect(await screen.findByRole("heading", { name: "New version" })).toHaveFocus()
    expect(screen.getByText("600")).toBeInTheDocument()
    expect(screen.getByLabelText("Window (seconds)")).toHaveValue(400)

    fireEvent.click(screen.getByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/correlation")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/correlation")[0]!.body ?? "")
    expect(sent.revision).toBe("correlation-rev-2")
    expect(sent.config.window_seconds).toBe(400)
  })

  it("keeps the draft and shows a retry when a refetch fails", async () => {
    admin()
    const state: CorrelationState = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, input } = await openSettings()
    fireEvent.change(input, { target: { value: "400" } })

    state.fail = true
    await refetch(view.mutate, "correlation-config")
    expect(await screen.findByRole("alert")).toHaveTextContent(/Your draft is still here/)
    expect(screen.getByLabelText("Window (seconds)")).toHaveValue(400)

    state.fail = false
    state.response = correlation("correlation-rev-2", { ...correlationConfig, window_seconds: 600 })
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByLabelText("Window (seconds)")).toHaveValue(400)
  })

  it("disables save after a 409 until review and sends the rebased revision", async () => {
    admin()
    let calls = 0

    const state: CorrelationState = { response: correlation("correlation-rev-1") }

    state.put = (body) => {
      calls += 1

      if (calls === 1) {
        state.response = correlation("correlation-rev-2", { ...correlationConfig, window_seconds: 600 })

        return conflict("version_changed")
      }

      state.response = correlation("correlation-rev-saved", body.config)

      return json(state.response)
    }

    correlationRoutes(state)
    const { input } = await openSettings()
    fireEvent.change(input, { target: { value: "400" } })
    fireEvent.click(screen.getByRole("button", { name: "Save" }))

    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    expect(screen.getByLabelText("Window (seconds)")).toHaveValue(400)
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(screen.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(screen.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/correlation")).toHaveLength(2))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/correlation")[1]!.body ?? "")
    expect(sent.revision).toBe("correlation-rev-2")
    expect(sent.config.window_seconds).toBe(400)
  })

  it("discards a dirty draft only after confirmation and loads the newer version", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, input } = await openSettings()
    fireEvent.change(input, { target: { value: "400" } })

    state.response = correlation("correlation-rev-2", { ...correlationConfig, window_seconds: 600 })
    await refetch(view.mutate, "correlation-config")
    expect(await screen.findByText(BANNER)).toBeInTheDocument()
    await discardDraft()

    expect(await screen.findByLabelText("Window (seconds)")).toHaveValue(600)
    expect(screen.queryByText(BANNER)).toBeNull()
  })

  it("follows a newer version while the settings are clean", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view } = await openSettings()
    expect(screen.getByLabelText("Window (seconds)")).toHaveValue(300)

    state.response = correlation("correlation-rev-2", { ...correlationConfig, window_seconds: 600 })
    await refetch(view.mutate, "correlation-config")

    expect(await screen.findByDisplayValue(600)).toBeInTheDocument()
    expect(screen.queryByText(BANNER)).toBeNull()
  })
})

describe("signal source dialog drafts", () => {
  async function openAddSource() {
    const view = renderApp(<ConfigTab />, { url: "/correlation" })
    await screen.findByLabelText("Window (seconds)")
    await settle()
    fireEvent.click(screen.getByRole("button", { name: "Add source" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Add signal source" }))

    return { view, dialog }
  }

  it("keeps a dirty source draft through a newer version, review, and a knowing rebase", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, dialog } = await openAddSource()
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "new-source" } })

    state.response = correlation("correlation-rev-2", {
      ...correlationConfig,
      sources: { ...correlationConfig.sources, other: { weight: 2, type: "detector", confidence_mapping: {} } },
    })
    await refetch(view.mutate, "correlation-config")

    expect(await dialog.findByText(BANNER)).toBeInTheDocument()
    expect(dialog.getByText("Fields changed: signal sources.")).toBeInTheDocument()
    expect(dialog.getByLabelText("Name")).toHaveValue("new-source")
    expect(dialog.getByRole("button", { name: "Add" })).toBeDisabled()

    fireEvent.click(dialog.getByRole("button", { name: "Review the new version" }))
    expect(await screen.findByRole("heading", { name: "New version" })).toHaveFocus()
    expect(dialog.getByText("other")).toBeInTheDocument()
    expect(dialog.getByLabelText("Name")).toHaveValue("new-source")

    fireEvent.click(dialog.getByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(dialog.getByRole("button", { name: "Add" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/correlation")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/correlation")[0]!.body ?? "")
    expect(sent.revision).toBe("correlation-rev-2")
    expect(sent.config.sources["new-source"]).toBeDefined()
    expect(sent.config.sources.other).toBeUndefined()
  })

  it("keeps the source draft and shows a retry when a refetch fails", async () => {
    admin()
    const state: CorrelationState = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, dialog } = await openAddSource()
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "new-source" } })

    state.fail = true
    await refetch(view.mutate, "correlation-config")
    expect(await dialog.findByText(/Your draft is still here/)).toBeInTheDocument()
    expect(dialog.getByRole("button", { name: "Retry" })).toBeInTheDocument()
    expect(dialog.getByLabelText("Name")).toHaveValue("new-source")
  })

  it("disables save after a 409 until review and sends the rebased revision", async () => {
    admin()
    let calls = 0

    const state: CorrelationState = { response: correlation("correlation-rev-1") }

    state.put = (body) => {
      calls += 1

      if (calls === 1) {
        state.response = correlation("correlation-rev-2", {
          ...correlationConfig,
          sources: { ...correlationConfig.sources, other: { weight: 2, type: "detector", confidence_mapping: {} } },
        })

        return conflict("version_changed")
      }

      state.response = correlation("correlation-rev-saved", body.config)

      return json(state.response)
    }

    correlationRoutes(state)
    const { dialog } = await openAddSource()
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "new-source" } })
    fireEvent.click(dialog.getByRole("button", { name: "Add" }))

    expect(await dialog.findByText(BANNER)).toBeInTheDocument()
    expect(dialog.getByLabelText("Name")).toHaveValue("new-source")
    expect(dialog.getByRole("button", { name: "Add" })).toBeDisabled()

    fireEvent.click(dialog.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(dialog.getByRole("button", { name: "Add" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/correlation")).toHaveLength(2))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/correlation")[1]!.body ?? "")
    expect(sent.revision).toBe("correlation-rev-2")
    expect(sent.config.sources["new-source"]).toBeDefined()
  })

  it("discards a dirty source draft only after confirmation and closes with the newer version", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, dialog } = await openAddSource()
    fireEvent.change(dialog.getByLabelText("Name"), { target: { value: "new-source" } })

    state.response = correlation("correlation-rev-2", {
      ...correlationConfig,
      sources: { ...correlationConfig.sources, other: { weight: 2, type: "detector", confidence_mapping: {} } },
    })
    await refetch(view.mutate, "correlation-config")
    expect(await dialog.findByText(BANNER)).toBeInTheDocument()
    await discardDraft()

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Add signal source" })).not.toBeInTheDocument())
    expect(await screen.findByText("other")).toBeInTheDocument()
  })

  it("follows a newer version while an existing source dialog is clean", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const view = renderApp(<ConfigTab />, { url: "/correlation" })
    await screen.findByLabelText("Window (seconds)")
    await settle()
    fireEvent.click(screen.getAllByRole("button", { name: "Edit" })[0]!)
    const dialog = within(await screen.findByRole("dialog", { name: "Edit source: fastnetmon" }))
    expect(dialog.getByLabelText("Weight")).toHaveValue(1)

    state.response = correlation("correlation-rev-2", {
      ...correlationConfig,
      sources: { fastnetmon: { weight: 2, type: "detector", confidence_mapping: {} } },
    })
    await refetch(view.mutate, "correlation-config")

    await waitFor(() => expect(dialog.getByLabelText("Weight")).toHaveValue(2))
    expect(dialog.queryByText(BANNER)).toBeNull()
  })
})

describe("webhook adapter dialog drafts", () => {
  const otherAdapter: WebhookAdapter = { ...adapter, name: "other", description: "the other adapter" }

  async function openNewAdapter() {
    const view = renderApp(<WebhookAdaptersEditor />)
    await screen.findByRole("button", { name: "Add adapter" })
    await settle()
    fireEvent.click(screen.getByRole("button", { name: "Add adapter" }))
    const dialog = within(await screen.findByRole("dialog", { name: "New webhook adapter" }))
    fireEvent.change(dialog.getByRole("textbox", { name: "Name" }), { target: { value: "radware" } })
    fireEvent.change(dialog.getByRole("textbox", { name: "Secret env var" }), {
      target: { value: "PREFIXD_WEBHOOK_RADWARE_SECRET" },
    })

    return { view, dialog }
  }

  it("keeps a dirty adapter draft through a newer version, review, and a knowing rebase", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, dialog } = await openNewAdapter()

    state.response = correlation("correlation-rev-2", { ...correlationConfig, webhook_adapters: [otherAdapter] })
    await refetch(view.mutate, "correlation-config")

    expect(await dialog.findByText(BANNER)).toBeInTheDocument()
    expect(dialog.getByText("Fields changed: webhook adapters.")).toBeInTheDocument()
    expect(dialog.getByRole("textbox", { name: "Name" })).toHaveValue("radware")
    expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(dialog.getByRole("button", { name: "Review the new version" }))
    expect(await screen.findByRole("heading", { name: "New version" })).toHaveFocus()
    expect(dialog.getByText("other")).toBeInTheDocument()
    expect(dialog.getByRole("textbox", { name: "Name" })).toHaveValue("radware")

    fireEvent.click(dialog.getByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(dialog.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/correlation")).toHaveLength(1))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/correlation")[0]!.body ?? "")
    expect(sent.revision).toBe("correlation-rev-2")
    expect(sent.config.webhook_adapters).toHaveLength(1)
    expect(sent.config.webhook_adapters[0].name).toBe("radware")
  })

  it("keeps the adapter draft and shows a retry when a refetch fails", async () => {
    admin()
    const state: CorrelationState = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, dialog } = await openNewAdapter()

    state.fail = true
    await refetch(view.mutate, "correlation-config")
    expect(await dialog.findByText(/Your draft is still here/)).toBeInTheDocument()
    expect(dialog.getByRole("button", { name: "Retry" })).toBeInTheDocument()
    expect(dialog.getByRole("textbox", { name: "Name" })).toHaveValue("radware")
  })

  it("disables save after a 409 until review and sends the rebased revision", async () => {
    admin()
    let calls = 0

    const state: CorrelationState = { response: correlation("correlation-rev-1") }

    state.put = (body) => {
      calls += 1

      if (calls === 1) {
        state.response = correlation("correlation-rev-2", { ...correlationConfig, webhook_adapters: [otherAdapter] })

        return conflict("version_changed")
      }

      state.response = correlation("correlation-rev-saved", body.config)

      return json(state.response)
    }

    correlationRoutes(state)
    const { dialog } = await openNewAdapter()
    fireEvent.click(dialog.getByRole("button", { name: "Save" }))

    expect(await dialog.findByText(BANNER)).toBeInTheDocument()
    expect(dialog.getByRole("textbox", { name: "Name" })).toHaveValue("radware")
    expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled()

    fireEvent.click(dialog.getByRole("button", { name: "Review the new version" }))
    fireEvent.click(await screen.findByRole("button", { name: "Keep my draft on top of this version" }))
    fireEvent.click(dialog.getByRole("button", { name: "Save" }))
    await waitFor(() => expect(controller.calls("PUT", "/v1/config/correlation")).toHaveLength(2))
    const sent = JSON.parse(controller.calls("PUT", "/v1/config/correlation")[1]!.body ?? "")
    expect(sent.revision).toBe("correlation-rev-2")
    expect(sent.config.webhook_adapters[0].name).toBe("radware")
  })

  it("discards a dirty adapter draft only after confirmation and loads the newer version", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1") }
    correlationRoutes(state)
    const { view, dialog } = await openNewAdapter()

    state.response = correlation("correlation-rev-2", { ...correlationConfig, webhook_adapters: [otherAdapter] })
    await refetch(view.mutate, "correlation-config")
    expect(await dialog.findByText(BANNER)).toBeInTheDocument()
    await discardDraft()

    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New webhook adapter" })).not.toBeInTheDocument())
    expect(await screen.findByText("other")).toBeInTheDocument()
  })

  it("follows a newer version while an existing adapter dialog is clean", async () => {
    admin()
    const state = { response: correlation("correlation-rev-1", { ...correlationConfig, webhook_adapters: [adapter] }) }
    correlationRoutes(state)
    const view = renderApp(<WebhookAdaptersEditor />)
    fireEvent.click(await screen.findByRole("button", { name: "Edit adapter" }))
    const dialog = within(await screen.findByRole("dialog", { name: "Edit radware" }))
    expect(dialog.getByRole("textbox", { name: "Description" })).toHaveValue("old description")

    state.response = correlation("correlation-rev-2", {
      ...correlationConfig,
      webhook_adapters: [{ ...adapter, description: "new description" }],
    })
    await refetch(view.mutate, "correlation-config")

    await waitFor(() => expect(dialog.getByRole("textbox", { name: "Description" })).toHaveValue("new description"))
    expect(dialog.queryByText(BANNER)).toBeNull()
  })
})
