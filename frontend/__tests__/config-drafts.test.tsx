import { useEffect, useState, type ReactNode } from "react"
import { SearchParamsContext } from "next/dist/shared/lib/hooks-client-context.shared-runtime"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi, type MockInstance } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { RequireAuth } from "@/components/require-auth"
import { CommandPalette } from "@/components/dashboard/command-palette"
import { UserMenu } from "@/components/user-menu"
import { diffLines } from "@/lib/config-revision"
import type { AlertingDestination, ConfigPlaybook, CorrelationConfig, WebhookAdapter } from "@/lib/api"
import { confirmSaveReview, deferred, failure, json, operatorResponse, renderApp, settle, signIn, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const PLAYBOOKS = "/v1/config/playbooks"
const ALERTING = "/v1/config/alerting"
const CORRELATION = "/v1/config/correlation"
const CHANGED = "This configuration changed while you were editing."

const playbook = (name: string): ConfigPlaybook => ({
  name,
  match: { vector: "udp_flood", scope: "prefix" },
  steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: 120 }],
})

const slack = (channel: string): AlertingDestination => ({ type: "slack", webhook_url: "***", channel })

const adapter = (description: string): WebhookAdapter => ({
  name: "radware",
  description,
  enabled: true,
  auth: { type: "hmac", secret_env: "PREFIXD_WEBHOOK_RADWARE_SECRET", header: "X-Signature-SHA256", algorithm: "sha256" },
  fields: { victim_ip: "$.victim_ip" },
})

const correlation = (window: number, weight = 1, description = "old"): CorrelationConfig => ({
  enabled: true,
  window_seconds: window,
  min_sources: 2,
  confidence_threshold: 0.5,
  default_weight: 1,
  sources: { fastnetmon: { weight, type: "detector", confidence_mapping: {} } },
  webhook_adapters: [adapter(description)],
})

const twoSources = (window = 300): CorrelationConfig => ({
  ...correlation(window),
  sources: {
    fastnetmon: { weight: 1, type: "detector", confidence_mapping: {} },
    alertmanager: { weight: 0.8, type: "telemetry", confidence_mapping: {} },
  },
})

const twoAdapters = (otherDescription: string): CorrelationConfig => ({
  ...correlation(300),
  webhook_adapters: [
    adapter("radware-description"),
    { ...adapter(otherDescription), name: "other" },
  ],
})

type DocumentPath = typeof PLAYBOOKS | typeof ALERTING | typeof CORRELATION

/** The part of a document a test sets; the rest keeps its running value. */
interface DocumentBody {
  playbooks?: ConfigPlaybook[]
  destinations?: AlertingDestination[]
  config?: CorrelationConfig
}

/** The controller's three documents. A save is refused unless it names the running revision. */
function createDocuments() {
  const running = new Map<DocumentPath, DocumentBody & { revision: string }>([
    [PLAYBOOKS, { revision: "rev-a", playbooks: [playbook("edge")] }],
    [ALERTING, { revision: "rev-a", destinations: [slack("#old")] }],
    [CORRELATION, { revision: "rev-a", config: correlation(300) }],
  ])

  const set = (path: DocumentPath, revision: string, body: DocumentBody) => {
    running.set(path, { ...running.get(path), ...body, revision })
  }

  const answer = (path: DocumentPath) => json({ events: [], loaded_at: "2026-12-21T08:00:00Z", ...running.get(path) })

  for (const path of running.keys()) {
    controller.route("GET", path, () => answer(path))
    controller.route("PUT", path, (request) => {
      const { revision, ...body } = JSON.parse(request.body ?? "")

      if (revision !== running.get(path)?.revision) return conflict("version_changed")
      set(path, `${revision}+`, body)

      return answer(path)
    })
  }

  return { set }
}

let documents: ReturnType<typeof createDocuments>
let confirm: MockInstance<typeof window.confirm>

beforeEach(() => {
  signIn(controller, "credentials", operatorResponse("admin"))
  controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: "2026-12-21T08:00:00Z" }))
  controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
  documents = createDocuments()
  confirm = vi.spyOn(window, "confirm").mockReturnValue(true)
})

function conflict(reason: string) {
  return json({ code: "conflict_config_revision", error: "configuration changed", details: { reason } }, 409)
}

const button = (name: string | RegExp) => screen.getByRole("button", { name })
const saves = (path: string) => controller.calls("PUT", path).map((request) => JSON.parse(request.body ?? ""))

async function refetch({ mutate }: ReturnType<typeof renderApp>, key: string) {
  await act(async () => { await mutate()(key) })
}

async function openReview() {
  const details = (await screen.findByText("Review the newer version")).closest("details")!
  details.open = true
  fireEvent(details, new Event("toggle"))

  return {
    newer: await screen.findByRole("region", { name: "Newer saved version" }),
    mine: screen.getByRole("region", { name: "Your draft" }),
  }
}

interface Editor {
  name: string
  path: DocumentPath
  key: string
  render: () => ReturnType<typeof renderApp>
  /** Opens the editor on the current version. */
  open: () => Promise<void>
  field: () => HTMLElement
  save: () => HTMLElement
  /** A document whose edited field holds `value`. */
  body: (value: string) => DocumentBody
  /** The edited field in a saved document. */
  saved: (body: ReturnType<typeof JSON.parse>) => string
  values: { old: string; mine: string; theirs: string }
}

const configTab = () => renderApp(<ConfigTab />, { url: "/correlation?tab=config" })
const inDialog = () => within(screen.getByRole("dialog"))

const editors: Editor[] = [
  {
    name: "playbook form",
    path: PLAYBOOKS,
    key: "config-playbooks",
    render: () => renderApp(<ConfigPage />, { url: "/config?tab=playbooks" }),
    open: async () => { fireEvent.click(await screen.findByRole("button", { name: /^Edit playbook/ })) },
    field: () => screen.getByLabelText("Name"),
    save: () => button(/Save all|Saving/),
    body: (value) => ({ playbooks: [playbook(value)] }),
    saved: (body) => body.playbooks[0].name,
    values: { old: "edge", mine: "mine", theirs: "theirs" },
  },
  {
    name: "alerting",
    path: ALERTING,
    key: "alerting-config",
    render: () => renderApp(<ConfigPage />, { url: "/config?tab=alerting" }),
    open: async () => {
      if (!screen.queryByRole("button", { name: "Edit Slack destination 1" })) fireEvent.click(await screen.findByRole("button", { name: "Edit" }))
      fireEvent.click(button("Edit Slack destination 1"))
    },
    field: () => screen.getByLabelText("Channel (legacy only)"),
    save: () => button(/^(Save|Saving…)$/),
    body: (value) => ({ destinations: [slack(value)] }),
    saved: (body) => body.destinations[0].channel,
    values: { old: "#old", mine: "#mine", theirs: "#theirs" },
  },
  {
    name: "correlation settings",
    path: CORRELATION,
    key: "correlation-config",
    render: configTab,
    open: async () => { await screen.findByLabelText("Window (seconds)") },
    field: () => screen.getByLabelText("Window (seconds)"),
    save: () => button("Save"),
    body: (value) => ({ config: correlation(Number(value)) }),
    saved: (body) => String(body.config.window_seconds),
    values: { old: "300", mine: "111", theirs: "222" },
  },
  {
    name: "signal source",
    path: CORRELATION,
    key: "correlation-config",
    render: configTab,
    open: async () => { if (!screen.queryByRole("dialog")) fireEvent.click(await screen.findByRole("button", { name: "Edit" })) },
    field: () => inDialog().getByLabelText("Weight"),
    save: () => inDialog().getByRole("button", { name: "Save" }),
    body: (value) => ({ config: correlation(300, Number(value)) }),
    saved: (body) => String(body.config.sources.fastnetmon.weight),
    values: { old: "1", mine: "3", theirs: "2" },
  },
  {
    name: "webhook adapter",
    path: CORRELATION,
    key: "correlation-config",
    render: configTab,
    open: async () => { if (!screen.queryByRole("dialog")) fireEvent.click(await screen.findByRole("button", { name: "Edit adapter" })) },
    field: () => inDialog().getByLabelText("Description"),
    save: () => inDialog().getByRole("button", { name: "Save" }),
    body: (value) => ({ config: correlation(300, 1, value) }),
    saved: (body) => body.config.webhook_adapters[0].description,
    values: { old: "old", mine: "mine", theirs: "theirs" },
  },
]

const type = (editor: Editor, value: string) => fireEvent.change(editor.field(), { target: { value } })

/** Opens an editor and types a change into it. */
async function draftIn(editor: Editor) {
  const app = editor.render()
  await editor.open()
  type(editor, editor.values.mine)

  return app
}

describe.each(editors)("$name", (editor) => {
  const { path, key, values } = editor

  it("keeps a refused draft beside the newer version, then saves an edit of that version", async () => {
    await draftIn(editor)
    documents.set(path, "rev-b", editor.body(values.theirs))
    fireEvent.click(editor.save())
    confirmSaveReview()

    expect(await screen.findByText(CHANGED)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText("Saving is off until you load the newer version.")).toBeInTheDocument())
    expect(editor.save()).toBeDisabled()
    expect(editor.field()).toHaveDisplayValue(values.mine)

    const review = await openReview()
    expect(review.newer).toHaveTextContent(values.theirs)
    expect(review.mine).toHaveTextContent(values.mine)
    expect(screen.queryByRole("button", { name: /keep my draft/i })).not.toBeInTheDocument()

    confirm.mockReturnValueOnce(false)
    fireEvent.click(button("Load the newer version"))
    expect(editor.field()).toHaveDisplayValue(values.mine)

    fireEvent.click(button("Load the newer version"))
    await editor.open()
    expect(editor.field()).toHaveDisplayValue(values.theirs)
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()

    type(editor, values.mine)
    fireEvent.click(editor.save())
    confirmSaveReview()
    await waitFor(() => expect(saves(path)).toHaveLength(2))
    expect(saves(path).map((body) => body.revision)).toEqual(["rev-a", "rev-b"])
    expect(editor.saved(saves(path)[1])).toBe(values.mine)
    await settle()
  })

  it("locks its fields while a save runs", async () => {
    const reply = deferred<Response>()
    controller.route("PUT", path, () => reply.promise)
    await draftIn(editor)
    const field = editor.field()
    const lockedNow = () => field.matches(":disabled, [readonly]")
    expect(lockedNow()).toBe(false)
    fireEvent.click(editor.save())
    confirmSaveReview()
    expect(lockedNow()).toBe(true)
    await waitFor(() => expect(saves(path)).toHaveLength(1))
    expect(lockedNow()).toBe(true)

    if (screen.queryByRole("dialog")) {
      fireEvent.keyDown(field, { key: "Escape" })
      expect(screen.getByRole("dialog")).toBeInTheDocument()
    }

    reply.resolve(failure(500, "disk full"))
    await waitFor(() => expect(lockedNow()).toBe(false))
    expect(field).toHaveDisplayValue(values.mine)
  })

  it("turns Save off when the controller sends no revision", async () => {
    documents.set(path, "", {})
    await draftIn(editor)
    expect(screen.getAllByText("Saving from the dashboard is off.").length).toBeGreaterThan(0)
    expect(editor.save()).toBeDisabled()
  })

  it("keeps the draft when the newer version cannot be read, until a retry reads it", async () => {
    await draftIn(editor)
    controller.route("PUT", path, () => conflict("version_changed"))
    const answer = () => json({ ...editor.body(values.theirs), loaded_at: "2026-12-21T09:00:00Z", events: [], revision: "rev-b" })
    let down = true
    controller.route("GET", path, () => down ? failure(503) : answer())
    fireEvent.click(editor.save())
    confirmSaveReview()

    expect(await screen.findByText("Saving is off until the newer version can be read.")).toBeInTheDocument()
    expect(editor.field()).toHaveDisplayValue(values.mine)
    expect(editor.save()).toBeDisabled()
    expect(screen.queryByText("Review the newer version")).not.toBeInTheDocument()

    down = false
    fireEvent.click(within(screen.queryByRole("dialog") ?? document.body).getByRole("button", { name: "Retry" }))
    expect(await screen.findByText("Review the newer version")).toBeInTheDocument()
    expect(editor.field()).toHaveDisplayValue(values.mine)
  })

  it("follows a revision that comes back", async () => {
    const app = editor.render()
    await editor.open()

    for (const [revision, value] of [["rev-b", values.theirs], ["rev-a", values.old]]) {
      if (screen.queryByRole("dialog")) fireEvent.click(inDialog().getByRole("button", { name: "Cancel" }))
      documents.set(path, revision, editor.body(value))
      await refetch(app, key)
      await editor.open()
      expect(editor.field()).toHaveDisplayValue(value)
    }

    type(editor, values.mine)
    expect(editor.save()).toBeEnabled()
  })

  it("shows what another person saved while the reply was on its way", async () => {
    await draftIn(editor)
    controller.route("PUT", path, () => {
      documents.set(path, "rev-c", editor.body(values.theirs))

      return json({ ...editor.body(values.mine), loaded_at: "2026-12-21T09:00:00Z", events: [], revision: "rev-b" })
    })
    fireEvent.click(editor.save())
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("GET", path)).toHaveLength(2))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await settle()
    await editor.open()
    expect(editor.field()).toHaveDisplayValue(values.theirs)
  })

  it("says that a save landed when the version after it cannot be read", async () => {
    await draftIn(editor)
    const read = "Your change was saved, but the latest version could not be read."
    const saved = () => json({ ...editor.body(values.mine), loaded_at: "2026-12-21T09:00:00Z", events: [], revision: "rev-b" })
    let down = true
    controller.route("PUT", path, saved)
    controller.route("GET", path, () => down ? failure(503) : saved())
    fireEvent.click(editor.save())
    confirmSaveReview()
    expect(await screen.findByText(read)).toBeInTheDocument()
    expect(saves(path)).toHaveLength(1)
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    expect(screen.queryByText(/draft is still here/)).not.toBeInTheDocument()

    down = false
    fireEvent.click(button("Retry"))
    await waitFor(() => expect(screen.queryByText(read)).not.toBeInTheDocument())
  })
})

describe("reads and saves", () => {
  const settings = editors[2]

  it("does not join a read that started before the refusal", async () => {
    const app = await draftIn(settings)
    const old = deferred<Response>()
    controller.route("GET", CORRELATION, () => old.promise)
    act(() => { void app.mutate()("correlation-config") })
    documents.set(CORRELATION, "rev-b", settings.body("222"))
    controller.route("GET", CORRELATION, () => json({ config: correlation(222), loaded_at: "x", revision: "rev-b" }))
    fireEvent.click(settings.save())
    confirmSaveReview()
    expect(await screen.findByText("Review the newer version")).toBeInTheDocument()

    old.resolve(json({ config: correlation(300), loaded_at: "x", revision: "rev-a" }))
    await settle()
    expect(screen.getByText("Review the newer version")).toBeInTheDocument()
  })

  it("reads again when a save's outcome is unknown", async () => {
    await draftIn(settings)
    controller.route("PUT", CORRELATION, () => {
      documents.set(CORRELATION, "rev-b", settings.body("111"))

      return failure(504, "gateway timeout")
    })
    fireEvent.click(settings.save())
    confirmSaveReview()
    expect(await screen.findByText("Review the newer version")).toBeInTheDocument()
    expect(screen.getByText(/the newer version may be your own save/)).toBeInTheDocument()
    expect(settings.save()).toBeDisabled()
  })

  it("does not call a refused save's newer version the operator's own", async () => {
    await draftIn(settings)
    documents.set(CORRELATION, "rev-b", settings.body("222"))
    fireEvent.click(settings.save())
    confirmSaveReview()
    expect(await screen.findByText("Review the newer version")).toBeInTheDocument()
    expect(screen.queryByText(/may be your own save/)).not.toBeInTheDocument()
  })

  it("saves an HMAC adapter's variable name back with a settings change", async () => {
    await draftIn(settings)
    fireEvent.click(settings.save())
    confirmSaveReview()
    await waitFor(() => expect(saves(CORRELATION)).toHaveLength(1))
    expect(saves(CORRELATION)[0].config.webhook_adapters[0].auth.secret_env).toBe("PREFIXD_WEBHOOK_RADWARE_SECRET")
    await settle()
  })

  it("lets one correlation editor at a time change the shared document", async () => {
    await draftIn(settings)

    for (const name of ["Add source", "Edit", "Remove", "Add adapter", "Edit adapter", "Remove adapter"]) {
      expect(button(name)).toBeDisabled()
    }

    fireEvent.click(button("Cancel"))
    expect(button("Add source")).toBeEnabled()
    expect(button("Add adapter")).toBeEnabled()
  })
})

describe("a file edited on disk", () => {
  const alerting = editors[1]

  it.each([["the same", "rev-a"], ["a newer", "rev-b"]])("reloads and clears the refusal with %s revision", async (_which, revision) => {
    await draftIn(alerting)
    controller.route("PUT", ALERTING, () => conflict("file_changed"))
    controller.route("POST", "/v1/config/reload", () => {
      documents.set(ALERTING, revision, {})

      return json({ reloaded: ["alerting"], restart_required: [], timestamp: "x" })
    })
    fireEvent.click(alerting.save())
    confirmSaveReview()
    expect(await screen.findByText("This configuration file was edited on disk.")).toBeInTheDocument()
    expect(alerting.save()).toBeDisabled()

    fireEvent.click(button("Reload configuration"))
    await waitFor(() => expect(screen.queryByText("This configuration file was edited on disk.")).not.toBeInTheDocument())
    expect(alerting.field()).toHaveDisplayValue("#mine")
    expect(screen.queryByText("Review the newer version") !== null).toBe(revision === "rev-b")

    if (revision === "rev-a") expect(alerting.save()).toBeEnabled()
    else expect(alerting.save()).toBeDisabled()
  })

  it("keeps the refusal and the draft when the reload fails", async () => {
    await draftIn(alerting)
    controller.route("PUT", ALERTING, () => conflict("file_changed"))
    controller.route("POST", "/v1/config/reload", () => json({ code: "config_invalid", error: "alerting.yaml is invalid", details: {} }, 422))
    fireEvent.click(alerting.save())
    confirmSaveReview()
    fireEvent.click(await screen.findByRole("button", { name: "Reload configuration" }))
    expect(await screen.findByText(/alerting\.yaml is invalid/)).toBeInTheDocument()
    expect(screen.getByText("This configuration file was edited on disk.")).toBeInTheDocument()
    expect(alerting.field()).toHaveDisplayValue("#mine")

    const reads = controller.calls("GET", ALERTING).length
    fireEvent.click(button("Retry"))
    await waitFor(() => expect(controller.calls("GET", ALERTING)).toHaveLength(reads + 1))
    await settle()
    expect(screen.getByText("This configuration file was edited on disk.")).toBeInTheDocument()
    expect(alerting.save()).toBeDisabled()
  })

  it("keeps Save off until a reload no longer needs a restart", async () => {
    await draftIn(alerting)
    controller.route("PUT", ALERTING, () => conflict("restart_required"))
    fireEvent.click(alerting.save())
    confirmSaveReview()
    expect(await screen.findByText("The controller must be restarted to load this configuration.")).toBeInTheDocument()
    expect(alerting.save()).toBeDisabled()
    const restart = () => screen.queryByText("The controller must be restarted to load this configuration.")

    const readsAgain = async (name: string) => {
      const reads = controller.calls("GET", ALERTING).length
      await waitFor(() => expect(button(name)).toBeEnabled())
      fireEvent.click(button(name))
      await waitFor(() => expect(controller.calls("GET", ALERTING).length).toBeGreaterThan(reads))
      await settle()
    }

    await readsAgain("Check again")
    expect(restart()).toBeInTheDocument()
    expect(alerting.save()).toBeDisabled()

    let waiting = ["alerting.destinations"]
    controller.route("POST", "/v1/config/reload", () => json({ reloaded: [], restart_required: waiting, timestamp: "x" }))
    await readsAgain("Reload configuration")
    expect(restart()).toBeInTheDocument()
    expect(alerting.save()).toBeDisabled()

    // Another section's pending restart does not hold this one.
    waiting = ["bgp.mode"]
    await readsAgain("Reload configuration")
    expect(restart()).not.toBeInTheDocument()
    expect(alerting.save()).toBeEnabled()
    expect(alerting.field()).toHaveDisplayValue("#mine")
  })

  it.each([
    ["clears the refusal", [], false],
    ["keeps it while the section needs a restart", ["alerting.destinations"], true],
  ])("the page's Reload %s when the revision is unchanged", async (_what, waiting, blocked) => {
    await draftIn(alerting)
    controller.route("PUT", ALERTING, () => conflict("file_changed"))
    controller.route("POST", "/v1/config/reload", () => json({ reloaded: [], restart_required: waiting, timestamp: "x" }))
    fireEvent.click(alerting.save())
    confirmSaveReview()
    const refusal = "This configuration file was edited on disk."
    expect(await screen.findByText(refusal)).toBeInTheDocument()
    await waitFor(() => expect(button("Reload configuration")).toBeEnabled())

    fireEvent.click(button("Reload"))
    await waitFor(() => expect(screen.queryByText(refusal)).not.toBeInTheDocument())
    expect(screen.queryByText("The controller must be restarted to load this configuration.") !== null).toBe(blocked)
    expect(alerting.save().hasAttribute("disabled")).toBe(blocked)
    expect(alerting.field()).toHaveDisplayValue("#mine")
  })

  it("rereads every configuration section from the page's Reload", async () => {
    controller.route("POST", "/v1/config/reload", () => json({ reloaded: ["alerting"], restart_required: [], timestamp: "x" }))
    renderApp(<ConfigPage />, { url: "/config?tab=alerting" })
    await screen.findByRole("button", { name: "Edit" })
    documents.set(ALERTING, "rev-b", alerting.body("#reloaded"))
    fireEvent.click(button("Reload"))
    expect(await screen.findByText("#reloaded")).toBeInTheDocument()
  })
})

describe("the draft in the review", () => {
  it("leaves out typed secrets and names the ones to type again", async () => {
    const alerting = editors[1]
    await draftIn(alerting)
    fireEvent.change(screen.getByLabelText("Webhook URL"), { target: { value: "https://hooks.example.net/typed-secret" } })
    documents.set(ALERTING, "rev-b", alerting.body("#theirs"))
    fireEvent.click(alerting.save())
    confirmSaveReview()
    const { mine } = await openReview()
    expect(mine).toHaveTextContent("webhook_url: (typed secret, not shown)")
    expect(mine).not.toHaveTextContent("typed-secret")
    expect(screen.getByText(/Type these again: Slack 1 webhook URL\./)).toBeInTheDocument()
  })

  it("leaves out a secret typed as an HMAC variable name", async () => {
    const webhook = editors[4]
    const app = await draftIn(webhook)
    fireEvent.change(inDialog().getByLabelText("Secret env var"), { target: { value: "PREFIXD_WEBHOOK_X=typed-secret" } })
    documents.set(CORRELATION, "rev-b", webhook.body("theirs"))
    await refetch(app, webhook.key)
    const { mine } = await openReview()
    expect(mine).not.toHaveTextContent("typed-secret")
    expect(screen.getByText(/Type these again: radware secret env var\./)).toBeInTheDocument()
  })

  it("copies unfinished YAML exactly as typed", async () => {
    const copied = vi.fn()
    vi.stubGlobal("isSecureContext", true)
    vi.stubGlobal("navigator", Object.assign(Object.create(navigator), { clipboard: { writeText: copied } }))
    const app = renderApp(<ConfigPage />, { url: "/config?tab=playbooks" })
    fireEvent.click(await screen.findByRole("button", { name: "YAML" }))
    const text = "playbooks:\n  - name: half\n   broken: [\n"
    fireEvent.change(screen.getByLabelText("Playbooks YAML"), { target: { value: text } })
    documents.set(PLAYBOOKS, "rev-b", { playbooks: [playbook("theirs")] })
    await refetch(app, "config-playbooks")
    await openReview()
    fireEvent.click(button("Copy my draft"))
    await waitFor(() => expect(copied).toHaveBeenCalledWith(text))
  })

  it("marks added and removed lines, including moved ones", () => {
    const changes = diffLines("a\nb\nc\nd", "a\nc\nb\nx\nd").filter((line) => line.change).map((line) => `${line.change} ${line.text}`)
    expect(changes).toEqual(["removed b", "added b", "added x"])
  })

  it("shows a long deletion or addition without comparing it", () => {
    const lines = Array.from({ length: 100_000 }, (_, index) => `line ${index}`)
    const [long, short] = [["first", ...lines, "last"].join("\n"), "first\nlast"]
    const matrix = vi.spyOn(globalThis, "Uint32Array")
    expect(diffLines(long, short).filter((line) => line.change === "removed")).toHaveLength(100_000)
    expect(diffLines(short, long).filter((line) => line.change === "added")).toHaveLength(100_000)
    expect(matrix).not.toHaveBeenCalled()
    // 701 rows of 1,429 cells: the extra row and column pass the cap.
    diffLines(["first", ...lines.slice(0, 700), "last"].join("\n"), ["first", ...Array.from({ length: 1428 }, () => "new"), "last"].join("\n"))
    expect(matrix).not.toHaveBeenCalled()
  })

  it("shows a long changed region as replaced instead of comparing every pair of its lines", () => {
    const lines = Array.from({ length: 10_000 }, (_, index) => `line ${index}`)
    const edited = ["first", ...lines.slice(1, -1), "last"]
    const matrix = vi.spyOn(globalThis, "Uint32Array")
    const diff = diffLines(lines.join("\n"), edited.join("\n"))
    expect(matrix).not.toHaveBeenCalled()
    expect(diff.filter((line) => line.change === "removed").map((line) => line.text)).toEqual(lines)
    expect(diff.filter((line) => line.change === "added").map((line) => line.text)).toEqual(edited)
  })
})

describe("removing", () => {
  const lostUpdateCases = [
    {
      name: "source",
      button: "Remove",
      initial: twoSources(300),
      theirs: twoSources(400),
      check: (put: { config: CorrelationConfig }) => {
        expect(put.config.window_seconds).toBe(400)
        expect(put.config.sources).toHaveProperty("alertmanager")
        expect(put.config.sources).not.toHaveProperty("fastnetmon")
      },
    },
    {
      name: "adapter",
      button: "Remove adapter",
      initial: twoAdapters("other-old"),
      theirs: twoAdapters("other-new"),
      check: (put: { config: CorrelationConfig }) => {
        expect(put.config.webhook_adapters).toHaveLength(1)
        expect(put.config.webhook_adapters?.[0]?.name).toBe("other")
        expect(put.config.webhook_adapters?.[0]?.description).toBe("other-new")
      },
    },
  ]

  const removeFirst = (buttonName: string) => {
    fireEvent.click(screen.getAllByRole("button", { name: buttonName })[0])
  }

  it.each(lostUpdateCases)("keeps another admin's save after canceling a $name removal", async ({ button, initial, theirs, check }) => {
    documents.set(CORRELATION, "rev-a", { config: initial })
    const app = configTab()
    await screen.findAllByRole("button", { name: button })
    removeFirst(button)
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    documents.set(CORRELATION, "rev-b", { config: theirs })
    await refetch(app, "correlation-config")
    removeFirst(button)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    await waitFor(() => expect(saves(CORRELATION)).toHaveLength(1))
    const put = saves(CORRELATION)[0]
    expect(put.revision).toBe("rev-b")
    check(put)
  })

  it.each(lostUpdateCases)("keeps another admin's save made while a $name removal confirms", async ({ button, initial, theirs, check }) => {
    documents.set(CORRELATION, "rev-a", { config: initial })
    const app = configTab()
    await screen.findAllByRole("button", { name: button })
    removeFirst(button)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    documents.set(CORRELATION, "rev-b", { config: theirs })
    await refetch(app, "correlation-config")
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    removeFirst(button)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    await waitFor(() => expect(saves(CORRELATION)).toHaveLength(1))
    const put = saves(CORRELATION)[0]
    expect(put.revision).toBe("rev-b")
    check(put)
  })
  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s opens the review directly with its warning, then closes on a new revision", async (name, item) => {
    const app = configTab()
    fireEvent.click(await screen.findByRole("button", { name }))
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })

    const warning = name === "Remove"
      ? `This will remove the signal source "${item}" and its weight configuration.`
      : `This will disable the /v1/signals/webhook/${item} endpoint.`

    expect(dialog).toHaveTextContent(warning)
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
    documents.set(CORRELATION, "rev-b", { config: correlation(300, 2, "changed") })
    await refetch(app, "correlation-config")
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(saves(CORRELATION)).toHaveLength(0)
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s saves against the revision it was opened with", async (name, item) => {
    configTab()
    fireEvent.click(await screen.findByRole("button", { name }))
    documents.set(CORRELATION, "rev-b", { config: correlation(300, 2, "changed") })
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(saves(CORRELATION)[0].revision).toBe("rev-a")
    expect(await screen.findByText(`The configuration changed while you were confirming. Check "${item}" before you remove it.`)).toBeVisible()
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(button(name)).toBeEnabled()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s explains a file_changed conflict and offers Reload", async (name, item) => {
    configTab()
    controller.route("PUT", CORRELATION, () => conflict("file_changed"))
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText("This configuration file was edited on disk.")).toBeVisible()
    expect(screen.getByText("Saving is off until the controller reloads the file. Your draft stays here.")).toBeVisible()
    expect(button("Reload configuration")).toBeVisible()
    expect(screen.queryByText(`The configuration changed while you were confirming. Check "${item}" before you remove it.`)).not.toBeInTheDocument()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s explains a restart_required conflict and offers Reload", async (name) => {
    configTab()
    controller.route("PUT", CORRELATION, () => conflict("restart_required"))
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText("The controller must be restarted to load this configuration.")).toBeVisible()
    expect(screen.getByText("Restart the controller, or put the alerting configuration in alerting.yaml and reload. Your draft stays here.")).toBeVisible()
    expect(button("Reload configuration")).toBeVisible()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s tells the operator when an unknown removal left the version unchanged", async (name, item) => {
    configTab()
    controller.route("PUT", CORRELATION, () => failure(504, "gateway timeout"))
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText(`The controller did not confirm the removal. Check whether "${item}" is still there.`)).toBeVisible()
    expect(screen.queryByText(`The controller did not confirm the removal, but the configuration changed. Check whether "${item}" is still there.`)).not.toBeInTheDocument()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s tells the operator when the removal outcome is unknown", async (name, item) => {
    configTab()
    controller.route("PUT", CORRELATION, () => {
      documents.set(CORRELATION, "rev-b", { config: correlation(300, 2, "changed") })

      return failure(504, "gateway timeout")
    })
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText(`The controller did not confirm the removal, but the configuration changed. Check whether "${item}" is still there.`)).toBeVisible()
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(button(name)).toBeEnabled()
  })

  it.each(lostUpdateCases)("leaves no draft after canceling or superseding a $name removal", async ({ button: removeButton, initial, theirs }) => {
    documents.set(CORRELATION, "rev-a", { config: initial })
    const app = configTab()
    await screen.findAllByRole("button", { name: removeButton })
    removeFirst(removeButton)
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(true)
    expect(confirm).not.toHaveBeenCalled()

    removeFirst(removeButton)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    documents.set(CORRELATION, "rev-b", { config: theirs })
    await refetch(app, "correlation-config")
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(true)
    expect(button("Add source")).toBeEnabled()
    expect(button("Add adapter")).toBeEnabled()
    expect(screen.getAllByRole("button", { name: "Edit" })[0]).toBeEnabled()
  })

  it.each(["Remove", "Remove adapter"])("%s does not open a review without a revision", async (name) => {
    documents.set(CORRELATION, "", { config: correlation(300) })
    configTab()
    await screen.findByText("Saving from the dashboard is off.")
    fireEvent.click(button(name))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(saves(CORRELATION)).toHaveLength(0)
  })
})

it.each(["Edit", "Remove", "Edit adapter", "Remove adapter"])("returns focus to %s when its dialog closes", async (name) => {
  configTab()
  const opener = await screen.findByRole("button", { name })
  opener.focus()
  fireEvent.click(opener)
  fireEvent.click(await screen.findByRole("button", { name: "Cancel" }))
  await waitFor(() => expect(opener).toHaveFocus())
})

it("starts each new adapter empty", async () => {
  configTab()

  for (let attempt = 0; attempt < 2; attempt++) {
    fireEvent.click(await screen.findByRole("button", { name: "Add adapter" }))
    expect(inDialog().getByLabelText("Name")).toHaveDisplayValue("")
    fireEvent.change(inDialog().getByLabelText("Name"), { target: { value: "left-over" } })
    confirm.mockReturnValueOnce(false)
    fireEvent.click(inDialog().getByRole("button", { name: "Cancel" }))
    expect(inDialog().getByLabelText("Name")).toHaveDisplayValue("left-over")
    fireEvent.click(inDialog().getByRole("button", { name: "Cancel" }))
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
  }
})

describe("someone else signing in", () => {
  const settings = editors[2]

  async function draftBehindAuth() {
    renderApp(<RequireAuth><ConfigTab /></RequireAuth>)
    await settings.open()
    type(settings, "111")
  }

  it.each([["person", operatorResponse("admin", "bob")], ["role", operatorResponse("operator")]])("drops the drafts when the %s changes", async (_what, operator) => {
    await draftBehindAuth()
    controller.route("GET", "/v1/auth/me", () => json(operator))
    fireEvent.focus(window)
    await waitFor(() => expect(settings.field()).toHaveDisplayValue("300"))
  })

  it("does not save the draft as the new person", async () => {
    await draftBehindAuth()
    controller.route("GET", "/v1/auth/me", () => json(operatorResponse("admin", "bob")))
    fireEvent.click(settings.save())
    confirmSaveReview()
    await waitFor(() => expect(settings.field()).toHaveDisplayValue("300"))
    expect(saves(CORRELATION)).toHaveLength(0)
  })

  /** Alice's save waits for a slow session check while another check finds Bob. */
  async function overtakenCheck() {
    const slow = deferred<Response>()
    const checks = controller.calls("GET", "/v1/auth/me").length
    controller.route("GET", "/v1/auth/me", () => slow.promise)
    fireEvent.click(settings.save())
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(checks + 1))
    controller.route("GET", "/v1/auth/me", () => json(operatorResponse("admin", "bob")))
    fireEvent.focus(window)
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(checks + 2))
    await settle()

    return async () => {
      slow.resolve(json(operatorResponse("admin")))
      await settle()
    }
  }

  it("does not save when the old person's session check answers last", async () => {
    await draftBehindAuth()
    const answer = await overtakenCheck()
    expect(settings.field()).toHaveDisplayValue("300")
    await answer()
    expect(saves(CORRELATION)).toHaveLength(0)
  })

  it("does not count an overtaken session check as confirmation", async () => {
    await draftIn(settings)
    const answer = await overtakenCheck()
    await answer()
    expect(saves(CORRELATION)).toHaveLength(0)
    expect(await screen.findByText(/session could not be checked, so nothing was saved/)).toBeInTheDocument()
  })

  it("does not save once its editor is gone", async () => {
    const app = await draftIn(settings)
    const slow = deferred<Response>()
    const checks = controller.calls("GET", "/v1/auth/me").length
    controller.route("GET", "/v1/auth/me", () => slow.promise)
    fireEvent.click(settings.save())
    confirmSaveReview()
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(checks + 1))
    app.rerender(<p>Another page</p>)
    slow.resolve(json(operatorResponse("admin")))
    await settle()
    expect(saves(CORRELATION)).toHaveLength(0)
  })

  it("saves nothing and keeps the draft when the session cannot be checked", async () => {
    await draftBehindAuth()
    controller.route("GET", "/v1/auth/me", () => failure(503))
    fireEvent.click(settings.save())
    confirmSaveReview()
    expect(await screen.findByText(/session could not be checked, so nothing was saved/)).toBeInTheDocument()
    expect(saves(CORRELATION)).toHaveLength(0)
    expect(settings.field()).toHaveDisplayValue("111")
    expect(settings.save()).toBeEnabled()
  })

  it("keeps the draft for the same person", async () => {
    await draftBehindAuth()
    const checks = controller.calls("GET", "/v1/auth/me").length
    fireEvent.focus(window)
    await waitFor(() => expect(controller.calls("GET", "/v1/auth/me")).toHaveLength(checks + 1))
    await settle()
    expect(settings.field()).toHaveDisplayValue("111")
  })
})

describe("leaving with unsaved changes", () => {
  /** Lets the page's tabs switch: the app router follows replaceState, the fake router does not. */
  function LiveSearchParams({ url, children }: { url: string; children: ReactNode }) {
    const [params, setParams] = useState(new URL(url, "http://dashboard.test").searchParams)
    useEffect(() => {
      const replace = vi.spyOn(window.history, "replaceState").mockImplementation((_data, _title, next) => {
        setParams(new URL(String(next), "http://dashboard.test").searchParams)
      })

      return () => replace.mockRestore()
    }, [])

    return <SearchParamsContext.Provider value={params}>{children}</SearchParamsContext.Provider>
  }

  it.each([
    ["playbooks", "/config?tab=playbooks", editors[0], "Settings"],
    ["alerting", "/config?tab=alerting", editors[1], "Settings"],
    ["correlation settings", "/correlation?tab=config", editors[2], "Cache"],
  ])("keeps the %s draft while another tab is open", async (_name, url, editor, other) => {
    renderApp(<LiveSearchParams url={url}>{url.startsWith("/config") ? <ConfigPage /> : <CorrelationPage />}</LiveSearchParams>, { url })
    await editor.open()
    type(editor, editor.values.mine)
    const mine = screen.getByRole("tab", { selected: true })
    fireEvent.mouseDown(screen.getByRole("tab", { name: other }), { button: 0 })
    expect(screen.getByRole("tab", { name: other })).toHaveAttribute("aria-selected", "true")
    expect(editor.field()).not.toBeVisible()
    fireEvent.mouseDown(mine, { button: 0 })
    expect(editor.field()).toBeVisible()
    expect(editor.field()).toHaveDisplayValue(editor.values.mine)
  })

  it.each([["Correlation", 0], ["Events", 1]])("the command palette opening %s asks %i times", async (page, times) => {
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
    Element.prototype.scrollIntoView ??= vi.fn()
    window.history.replaceState(null, "", "/correlation?tab=config")
    const { router } = renderApp(<><ConfigTab /><CommandPalette open onOpenChange={vi.fn()} /></>, { url: "/correlation?tab=config" })
    const field = await screen.findByLabelText("Window (seconds)")
    fireEvent.change(field, { target: { value: "111" } })
    confirm.mockReturnValue(false)
    fireEvent.click(screen.getByRole("option", { name: new RegExp(page) }))
    expect(confirm).toHaveBeenCalledTimes(times)
    expect(router.push).toHaveBeenCalledTimes(1 - times)
  })

  it("asks before the dashboard's links, sign-out and closing the tab, until the draft is gone", async () => {
    const followed = vi.fn((event: { preventDefault: () => void }) => event.preventDefault())
    controller.route("POST", "/v1/auth/logout", () => new Response(null, { status: 204 }))
    renderApp(<><UserMenu /><a href="/events" onClick={followed}>Events</a><ConfigTab /></>)
    await editors[2].open()
    type(editors[2], "111")

    confirm.mockReturnValue(false)
    fireEvent.click(screen.getByRole("link", { name: "Events" }))
    expect(followed).not.toHaveBeenCalled()
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(false)

    confirm.mockReturnValue(true)
    fireEvent.click(screen.getByRole("link", { name: "Events" }))
    expect(followed).toHaveBeenCalledTimes(1)
    const asked = confirm.mock.calls.length

    fireEvent.click(button("Cancel"))
    fireEvent.click(screen.getByRole("link", { name: "Events" }))
    expect(followed).toHaveBeenCalledTimes(2)
    expect(confirm).toHaveBeenCalledTimes(asked)
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(true)
  })
})
