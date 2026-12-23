import { useEffect, useState, type ReactNode } from "react"
import { SearchParamsContext } from "next/dist/shared/lib/hooks-client-context.shared-runtime"
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi, type MockInstance } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import type { AlertingDestination, ConfigPlaybook, CorrelationConfig, WebhookAdapter } from "@/lib/api"
import { confirmSaveReview, deferred, failure, type FakeController, json, operatorResponse, renderApp, settle, signIn } from "./fake-controller"
import { editDestination, serveDetectorReads } from "./detectors"
import { itemButton, itemIds, windowWidth } from "./list-page"
import { editPlaybook, findPlaybooks } from "./playbook-editor"

export const PLAYBOOKS = "/v1/config/playbooks"
export const ALERTING = "/v1/config/alerting"
export const CORRELATION = "/v1/config/correlation"
export const CHANGED = "This configuration changed while you were editing."

export const playbook = (name: string): ConfigPlaybook => ({
  name,
  match: { vector: "udp_flood", scope: "prefix" },
  steps: [{ action: "police", rate_bps: 8_000_000, ttl_seconds: 120 }],
})

export const slack = (channel: string): AlertingDestination => ({ type: "slack", webhook_url: "***", channel })

export const adapter = (description: string): WebhookAdapter => ({
  name: "radware",
  description,
  enabled: true,
  auth: { type: "hmac", secret_env: "PREFIXD_WEBHOOK_RADWARE_SECRET", header: "X-Signature-SHA256", algorithm: "sha256" },
  fields: { victim_ip: "$.victim_ip" },
})

export const correlation = (window: number, weight = 1, description = "old"): CorrelationConfig => ({
  enabled: true,
  window_seconds: window,
  min_sources: 2,
  confidence_threshold: 0.5,
  default_weight: 1,
  sources: { fastnetmon: { weight, type: "detector", confidence_mapping: {} } },
  webhook_adapters: [adapter(description)],
})

export const twoSources = (window = 300): CorrelationConfig => ({
  ...correlation(window),
  sources: {
    fastnetmon: { weight: 1, type: "detector", confidence_mapping: {} },
    alertmanager: { weight: 0.8, type: "telemetry", confidence_mapping: {} },
  },
})

export const twoAdapters = (otherDescription: string): CorrelationConfig => ({
  ...correlation(300),
  webhook_adapters: [
    adapter("radware-description"),
    { ...adapter(otherDescription), name: "other" },
  ],
})

export type DocumentPath = typeof PLAYBOOKS | typeof ALERTING | typeof CORRELATION

/** The part of a document a test sets; the rest keeps its running value. */
export interface DocumentBody {
  playbooks?: ConfigPlaybook[]
  destinations?: AlertingDestination[]
  config?: CorrelationConfig
}

export function conflict(reason: string) {
  return json({ code: "conflict_config_revision", error: "configuration changed", details: { reason } }, 409)
}

/** The controller's three documents. A save is refused unless it names the running revision. */
export function createDocuments(controller: FakeController) {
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

export interface DraftState {
  documents: ReturnType<typeof createDocuments>
  confirm: MockInstance<typeof window.confirm>
}

export function installConfigDrafts(controller: FakeController, onSetup: (state: DraftState) => void) {
  beforeEach(() => {
    signIn(controller, "credentials", operatorResponse("admin"))
    controller.route("GET", "/v1/config/settings", () => json({ settings: {}, loaded_at: "2026-12-21T08:00:00Z" }))
    controller.route("GET", "/v1/config/inventory", () => json({ customers: [] }))
    serveDetectorReads(controller)
    onSetup({
      documents: createDocuments(controller),
      confirm: vi.spyOn(window, "confirm").mockReturnValue(true),
    })
  })
}

export interface Editor {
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

export function configDraftTools(controller: FakeController) {
  const button = (name: string | RegExp) => screen.getByRole("button", { name })
  const saves = (path: string) => controller.calls("PUT", path).map((request) => JSON.parse(request.body ?? ""))
  const inDialog = () => within(screen.getByRole("dialog"))
  const type = (editor: Editor, value: string) => fireEvent.change(editor.field(), { target: { value } })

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

  /** Opens an editor and types a change into it. */
  async function draftIn(editor: Editor) {
    const app = editor.render()
    await editor.open()
    type(editor, editor.values.mine)

    return app
  }

  return { button, saves, inDialog, type, refetch, openReview, draftIn }
}

export type DraftTools = ReturnType<typeof configDraftTools>

/** The page of the detectors, wide enough for the details beside the list. */
export function detectorsPage() {
  windowWidth(1440)

  return renderApp(<CorrelationPage />, { url: "/correlation" })
}

/** Opens the details of a detector and presses a button there. */
export async function inDetails(id: string, name: string) {
  await waitFor(() => expect(itemIds()).toContain(id))

  if (itemButton(id).getAttribute("aria-current") !== "true") fireEvent.click(itemButton(id))
  const button = screen.getByRole("button", { name })
  fireEvent.click(button)

  return button
}

export const editors: Editor[] = [
  {
    name: "playbook form",
    path: PLAYBOOKS,
    key: "config-playbooks",
    render: () => renderApp(<ConfigPage />, { url: "/config?tab=playbooks" }),
    open: async () => {
      windowWidth(1440)
      await findPlaybooks()
      editPlaybook(itemIds()[0] ?? "")
    },
    field: () => screen.getByLabelText("Name"),
    save: () => screen.getByRole("button", { name: /Save all|Saving/ }),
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
      windowWidth(1440)
      await editDestination("slack-1")
    },
    field: () => screen.getByLabelText("Channel (legacy only)"),
    save: () => screen.getByRole("button", { name: /Save all|Saving/ }),
    body: (value) => ({ destinations: [slack(value)] }),
    saved: (body) => body.destinations[0].channel,
    values: { old: "#old", mine: "#mine", theirs: "#theirs" },
  },
  {
    name: "correlation settings",
    path: CORRELATION,
    key: "correlation-config",
    render: detectorsPage,
    open: async () => { if (!screen.queryByRole("dialog")) fireEvent.click(await screen.findByRole("button", { name: "Change when detectors agree" })) },
    field: () => screen.getByLabelText("Time (seconds)"),
    save: () => within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }),
    body: (value) => ({ config: correlation(Number(value)) }),
    saved: (body) => String(body.config.window_seconds),
    values: { old: "300", mine: "111", theirs: "222" },
  },
  {
    name: "signal source",
    path: CORRELATION,
    key: "correlation-config",
    render: detectorsPage,
    open: async () => { if (!screen.queryByRole("dialog")) await inDetails("fastnetmon", "Edit") },
    field: () => within(screen.getByRole("dialog")).getByLabelText("Weight"),
    save: () => within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }),
    body: (value) => ({ config: correlation(300, Number(value)) }),
    saved: (body) => String(body.config.sources.fastnetmon.weight),
    values: { old: "1", mine: "3", theirs: "2" },
  },
  {
    name: "webhook adapter",
    path: CORRELATION,
    key: "correlation-config",
    render: detectorsPage,
    open: async () => { if (!screen.queryByRole("dialog")) await inDetails("radware", "Edit webhook") },
    field: () => within(screen.getByRole("dialog")).getByLabelText("Description"),
    save: () => within(screen.getByRole("dialog")).getByRole("button", { name: "Save" }),
    body: (value) => ({ config: correlation(300, 1, value) }),
    saved: (body) => body.config.webhook_adapters[0].description,
    values: { old: "old", mine: "mine", theirs: "theirs" },
  },
]

export function registerDraftEditorSuite(controller: FakeController, subset: Editor[], getState: () => DraftState, tools: DraftTools) {
  const { button, saves, refetch, openReview, type, draftIn, inDialog } = tools

  describe.each(subset)("$name", (editor) => {
    const { path, key, values } = editor

    it("keeps a refused draft beside the newer version, then saves an edit of that version", async () => {
      const { documents, confirm } = getState()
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

      fireEvent.keyDown(field, { key: "Escape" })
      expect(field).toBeVisible()

      reply.resolve(failure(500, "disk full"))
      await waitFor(() => expect(lockedNow()).toBe(false))
      expect(field).toHaveDisplayValue(values.mine)
    })

    it("turns Save off when the controller sends no revision", async () => {
      const { documents } = getState()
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
      const { documents } = getState()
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
      const { documents } = getState()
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
}

/** Lets the page's tabs switch: the app router follows replaceState, the fake router does not. */
export function LiveSearchParams({ url, children }: { url: string; children: ReactNode }) {
  const [params, setParams] = useState(new URL(url, "http://dashboard.test").searchParams)
  useEffect(() => {
    const replace = vi.spyOn(window.history, "replaceState").mockImplementation((_data, _title, next) => {
      setParams(new URL(String(next), "http://dashboard.test").searchParams)
    })

    return () => replace.mockRestore()
  }, [])

  return <SearchParamsContext.Provider value={params}>{children}</SearchParamsContext.Provider>
}
