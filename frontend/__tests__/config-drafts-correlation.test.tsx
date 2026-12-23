import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi, type MockInstance } from "vitest"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import { ConfigTab } from "@/components/dashboard/correlation/config-tab"
import { Search } from "@/components/dashboard/search"
import { RequireAuth } from "@/components/require-auth"
import { UserMenu } from "@/components/user-menu"
import type { CorrelationConfig } from "@/lib/api"
import {
  confirmSaveReview, deferred, failure, inToast, json, operatorResponse, renderApp, settle, useFakeController,
} from "./support/fake-controller"
import type { createDocuments } from "./support/config-drafts"
import {
  CHANGED, CORRELATION, configDraftTools, conflict, correlation, editors, installConfigDrafts,
  LiveSearchParams, registerDraftEditorSuite, twoAdapters, twoSources,
} from "./support/config-drafts"

const controller = useFakeController()
let documents: ReturnType<typeof createDocuments>
let confirm: MockInstance<typeof window.confirm>

installConfigDrafts(controller, (state) => {
  documents = state.documents
  confirm = state.confirm
})

const tools = configDraftTools(controller)
const { button, saves, configTab, inDialog, type, refetch, openReview, draftIn } = tools

registerDraftEditorSuite(controller, editors.slice(2), () => ({ documents, confirm }), tools)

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

describe("the draft in the review", () => {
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
    expect(await screen.findByText(`The configuration changed while you were confirming. Check "${item}" before you remove it.`, inToast)).toBeVisible()
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(button(name)).toBeEnabled()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s explains a file_changed conflict and offers Reload", async (name, item) => {
    configTab()
    controller.route("PUT", CORRELATION, () => conflict("file_changed"))
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText("This configuration file was edited on disk.", inToast)).toBeVisible()
    expect(screen.getByText("Saving is off until the controller reloads the file. Your draft stays here.", inToast)).toBeVisible()
    expect(button("Reload configuration")).toBeVisible()
    expect(screen.queryByText(`The configuration changed while you were confirming. Check "${item}" before you remove it.`)).not.toBeInTheDocument()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s explains a restart_required conflict and offers Reload", async (name) => {
    configTab()
    controller.route("PUT", CORRELATION, () => conflict("restart_required"))
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText("The controller must be restarted to load this configuration.", inToast)).toBeVisible()
    expect(screen.getByText("Restart the controller, or put the alerting configuration in alerting.yaml and reload. Your draft stays here.", inToast)).toBeVisible()
    expect(button("Reload configuration")).toBeVisible()
  })

  it.each([["Remove", "fastnetmon"], ["Remove adapter", "radware"]])("%s tells the operator when an unknown removal left the version unchanged", async (name, item) => {
    configTab()
    controller.route("PUT", CORRELATION, () => failure(504, "gateway timeout"))
    fireEvent.click(await screen.findByRole("button", { name }))
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText(`The controller did not confirm the removal. Check whether "${item}" is still there.`, inToast)).toBeVisible()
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
    expect(await screen.findByText(`The controller did not confirm the removal, but the configuration changed. Check whether "${item}" is still there.`, inToast)).toBeVisible()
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
    expect(await screen.findByText(/session could not be checked, so nothing was saved/, inToast)).toBeInTheDocument()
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
    expect(await screen.findByText(/session could not be checked, so nothing was saved/, inToast)).toBeInTheDocument()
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
  it.each([
    ["correlation settings", "/correlation?tab=config", editors[2], "Cache"],
  ])("keeps the %s draft while another tab is open", async (_name, url, editor, other) => {
    renderApp(<LiveSearchParams url={url}><CorrelationPage /></LiveSearchParams>, { url })
    await editor.open()
    type(editor, editor.values.mine)
    const mine = screen.getByRole("tab", { selected: true })
    fireEvent.click(screen.getByRole("tab", { name: other }))
    expect(screen.getByRole("tab", { name: other })).toHaveAttribute("aria-selected", "true")
    expect(editor.field()).not.toBeVisible()
    fireEvent.click(mine)
    expect(editor.field()).toBeVisible()
    expect(editor.field()).toHaveDisplayValue(editor.values.mine)
  })

  it.each([["Detectors", 0], ["Reports", 1]])("Search opening %s asks %i times", async (page, times) => {
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
    Element.prototype.scrollIntoView ??= vi.fn()
    window.history.replaceState(null, "", "/correlation?tab=config")
    const { router } = renderApp(<><ConfigTab /><Search open onOpenChange={vi.fn()} /></>, { url: "/correlation?tab=config" })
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
    renderApp(<><UserMenu onShortcuts={vi.fn()} /><a href="/events" onClick={followed}>Events</a><ConfigTab /></>)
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
