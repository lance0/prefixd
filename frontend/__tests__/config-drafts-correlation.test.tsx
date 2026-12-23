import { act, fireEvent, screen, waitFor, within } from "@testing-library/react"
import { describe, expect, it, vi, type MockInstance } from "vitest"
import CorrelationPage from "@/app/(dashboard)/correlation/page"
import { Search } from "@/components/dashboard/search"
import { RequireAuth } from "@/components/require-auth"
import { UserMenu } from "@/components/user-menu"
import type { CorrelationConfig } from "@/lib/api"
import {
  confirmSaveReview, deferred, failure, inToast, json, operatorResponse, renderApp, settle, useFakeController,
} from "./support/fake-controller"
import { itemButton, windowWidth } from "./support/list-page"
import type { createDocuments } from "./support/config-drafts"
import {
  CHANGED, CORRELATION, configDraftTools, conflict, correlation, detectorsPage, editors, inDetails, installConfigDrafts,
  registerDraftEditorSuite, twoAdapters, twoSources,
} from "./support/config-drafts"

const controller = useFakeController()
let documents: ReturnType<typeof createDocuments>
let confirm: MockInstance<typeof window.confirm>

installConfigDrafts(controller, (state) => {
  documents = state.documents
  confirm = state.confirm
})

const tools = configDraftTools(controller)
const { button, saves, inDialog, type, refetch, openReview, draftIn } = tools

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

  it("has one form at a time for the shared document", async () => {
    await draftIn(settings)
    expect(screen.queryByRole("button", { name: "Add detector" })).not.toBeInTheDocument()

    fireEvent.click(button("Cancel"))
    expect(button("Add detector")).toBeEnabled()
    fireEvent.click(itemButton("radware"))
    expect(button("Edit webhook")).toBeEnabled()
  })
})

describe("the draft in the review", () => {
  it("leaves out a secret typed as an HMAC variable name", async () => {
    const webhook = editors[4]
    const app = await draftIn(webhook)
    fireEvent.change(inDialog().getByLabelText("Secret variable"), { target: { value: "PREFIXD_WEBHOOK_X=typed-secret" } })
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
      item: "fastnetmon",
      initial: twoSources(300),
      theirs: twoSources(400),
      check: (put: { config: CorrelationConfig }) => {
        expect(put.config.window_seconds).toBe(400)
        expect(put.config.sources).toHaveProperty("alertmanager")
        expect(put.config.sources).not.toHaveProperty("fastnetmon")
      },
    },
    {
      name: "webhook",
      item: "radware",
      initial: twoAdapters("other-old"),
      theirs: twoAdapters("other-new"),
      check: (put: { config: CorrelationConfig }) => {
        expect(put.config.webhook_adapters).toHaveLength(1)
        expect(put.config.webhook_adapters?.[0]?.name).toBe("other")
        expect(put.config.webhook_adapters?.[0]?.description).toBe("other-new")
      },
    },
  ]

  const items = ["fastnetmon", "radware"]
  const remove = (item: string) => inDetails(item, "Remove")

  it.each(lostUpdateCases)("keeps another admin's save after canceling a $name removal", async ({ item, initial, theirs, check }) => {
    documents.set(CORRELATION, "rev-a", { config: initial })
    const app = detectorsPage()
    await remove(item)
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    documents.set(CORRELATION, "rev-b", { config: theirs })
    await refetch(app, "correlation-config")
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    await waitFor(() => expect(saves(CORRELATION)).toHaveLength(1))
    const put = saves(CORRELATION)[0]
    expect(put.revision).toBe("rev-b")
    check(put)
  })

  it.each(lostUpdateCases)("keeps another admin's save made while a $name removal confirms", async ({ item, initial, theirs, check }) => {
    documents.set(CORRELATION, "rev-a", { config: initial })
    const app = detectorsPage()
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    documents.set(CORRELATION, "rev-b", { config: theirs })
    await refetch(app, "correlation-config")
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    await waitFor(() => expect(saves(CORRELATION)).toHaveLength(1))
    const put = saves(CORRELATION)[0]
    expect(put.revision).toBe("rev-b")
    check(put)
  })
  it.each(items)("the removal of %s opens the review directly with its warning, then closes on a new revision", async (item) => {
    const app = detectorsPage()
    await remove(item)
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })

    const warning = item === "fastnetmon"
      ? 'prefixd still takes the reports of "fastnetmon", with the weight for detectors without settings (1).'
      : 'The controller will refuse what "radware" sends to /v1/signals/webhook/radware.'

    expect(dialog).toHaveTextContent(warning)
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
    documents.set(CORRELATION, "rev-b", { config: correlation(300, 2, "changed") })
    await refetch(app, "correlation-config")
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(saves(CORRELATION)).toHaveLength(0)
  })

  it.each(items)("the removal of %s saves against the revision it was opened with", async (item) => {
    detectorsPage()
    await remove(item)
    documents.set(CORRELATION, "rev-b", { config: correlation(300, 2, "changed") })
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(saves(CORRELATION)[0].revision).toBe("rev-a")
    expect(await screen.findByText(`The configuration changed while you were confirming. Check "${item}" before you remove it.`, inToast)).toBeVisible()
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(button("Remove")).toBeEnabled()
  })

  it.each(items)("the removal of %s explains a file_changed conflict and offers Reload", async (item) => {
    detectorsPage()
    controller.route("PUT", CORRELATION, () => conflict("file_changed"))
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText("This configuration file was edited on disk.", inToast)).toBeVisible()
    expect(screen.getByText("Saving is off until the controller reloads the file. Your draft stays here.", inToast)).toBeVisible()
    expect(button("Reload configuration")).toBeVisible()
    expect(screen.queryByText(`The configuration changed while you were confirming. Check "${item}" before you remove it.`)).not.toBeInTheDocument()
  })

  it.each(items)("the removal of %s explains a restart_required conflict and offers Reload", async (item) => {
    detectorsPage()
    controller.route("PUT", CORRELATION, () => conflict("restart_required"))
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText("The controller must be restarted to load this configuration.", inToast)).toBeVisible()
    expect(screen.getByText("Restart the controller, or put the alerting configuration in alerting.yaml and reload. Your draft stays here.", inToast)).toBeVisible()
    expect(button("Reload configuration")).toBeVisible()
  })

  it.each(items)("the removal of %s tells the operator when an unknown removal left the version unchanged", async (item) => {
    detectorsPage()
    controller.route("PUT", CORRELATION, () => failure(504, "gateway timeout"))
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText(`The controller did not confirm the removal. Check whether "${item}" is still there.`, inToast)).toBeVisible()
    expect(screen.queryByText(`The controller did not confirm the removal, but the configuration changed. Check whether "${item}" is still there.`)).not.toBeInTheDocument()
  })

  it.each(items)("the removal of %s tells the operator when the removal outcome is unknown", async (item) => {
    detectorsPage()
    controller.route("PUT", CORRELATION, () => {
      documents.set(CORRELATION, "rev-b", { config: correlation(300, 2, "changed") })

      return failure(504, "gateway timeout")
    })
    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    confirmSaveReview()
    expect(await screen.findByText(`The controller did not confirm the removal, but the configuration changed. Check whether "${item}" is still there.`, inToast)).toBeVisible()
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(button("Remove")).toBeEnabled()
  })

  it.each(lostUpdateCases)("leaves no draft after canceling or superseding a $name removal", async ({ item, initial, theirs }) => {
    documents.set(CORRELATION, "rev-a", { config: initial })
    const app = detectorsPage()
    await remove(item)
    const dialog = await screen.findByRole("dialog", { name: "Review configuration changes" })
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(true)
    expect(confirm).not.toHaveBeenCalled()

    await remove(item)
    await screen.findByRole("dialog", { name: "Review configuration changes" })
    documents.set(CORRELATION, "rev-b", { config: theirs })
    await refetch(app, "correlation-config")
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
    expect(screen.queryByText(CHANGED)).not.toBeInTheDocument()
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(true)
    expect(button("Add detector")).toBeEnabled()
    expect(button("Remove")).toBeEnabled()
  })

  it.each(items)("the removal of %s does not open a review without a revision", async (item) => {
    documents.set(CORRELATION, "", { config: correlation(300) })
    detectorsPage()
    await remove(item)
    expect(await screen.findByText(/Removing from the dashboard is off/, inToast)).toBeVisible()
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    expect(saves(CORRELATION)).toHaveLength(0)
  })
})

it.each([["fastnetmon", "Edit"], ["fastnetmon", "Remove"], ["radware", "Edit webhook"], ["radware", "Remove"]])("returns focus in the details of %s to %s when its dialog closes", async (item, name) => {
  detectorsPage()
  await waitFor(() => expect(itemButton(item)).toBeVisible())
  fireEvent.click(itemButton(item))
  screen.getByRole("button", { name }).focus()
  const opener = await inDetails(item, name)
  fireEvent.click(await screen.findByRole("button", { name: "Cancel" }))
  await waitFor(() => expect(opener).toHaveFocus())
})

it("starts each new webhook empty, and asks before a changed form closes", async () => {
  detectorsPage()

  for (let attempt = 0; attempt < 2; attempt++) {
    fireEvent.click(await screen.findByRole("button", { name: "Add detector" }))
    fireEvent.click(await screen.findByRole("menuitem", { name: /webhook/ }))
    expect(inDialog().getByLabelText("Name")).toHaveDisplayValue("")
    fireEvent.change(inDialog().getByLabelText("Name"), { target: { value: "left-over" } })
    confirm.mockReturnValueOnce(false)
    fireEvent.click(inDialog().getByRole("button", { name: "Cancel" }))
    expect(inDialog().getByLabelText("Name")).toHaveDisplayValue("left-over")
    fireEvent.click(inDialog().getByRole("button", { name: "Cancel" }))
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  }
})

describe("someone else signing in", () => {
  const settings = editors[2]

  async function draftBehindAuth() {
    windowWidth(1440)
    renderApp(<RequireAuth><CorrelationPage /></RequireAuth>, { url: "/correlation" })
    await settings.open()
    type(settings, "111")
  }

  it.each([["person", operatorResponse("admin", "bob")], ["role", operatorResponse("operator")]])("drops the drafts when the %s changes", async (_what, operator) => {
    await draftBehindAuth()
    controller.route("GET", "/v1/auth/me", () => json(operator))
    fireEvent.focus(window)
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
  })

  it("does not save the draft as the new person", async () => {
    await draftBehindAuth()
    controller.route("GET", "/v1/auth/me", () => json(operatorResponse("admin", "bob")))
    fireEvent.click(settings.save())
    confirmSaveReview()
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument())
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
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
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
  it.each([["Detectors", 0], ["Reports", 1]])("Search opening %s asks %i times", async (page, times) => {
    vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} })
    Element.prototype.scrollIntoView ??= vi.fn()
    window.history.replaceState(null, "", "/correlation")
    const { router, rerender } = renderApp(<CorrelationPage />, { url: "/correlation" })
    await editors[2].open()
    type(editors[2], "111")
    rerender(<><CorrelationPage /><Search open onOpenChange={vi.fn()} /></>)
    confirm.mockReturnValue(false)
    fireEvent.click(await screen.findByRole("option", { name: new RegExp(page), hidden: true }))
    expect(confirm).toHaveBeenCalledTimes(times)
    expect(router.push).toHaveBeenCalledTimes(1 - times)
  })

  it("asks before the dashboard's links, sign-out and closing the tab, until the draft is gone", async () => {
    const followed = vi.fn((event: { preventDefault: () => void }) => event.preventDefault())
    controller.route("POST", "/v1/auth/logout", () => new Response(null, { status: 204 }))
    renderApp(<><UserMenu onShortcuts={vi.fn()} /><a href="/events" onClick={followed}>Events</a><CorrelationPage /></>)
    await editors[2].open()
    type(editors[2], "111")

    confirm.mockReturnValue(false)
    fireEvent.click(screen.getByRole("link", { name: "Events", hidden: true }))
    expect(followed).not.toHaveBeenCalled()
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(false)

    confirm.mockReturnValue(true)
    fireEvent.click(screen.getByRole("link", { name: "Events", hidden: true }))
    expect(followed).toHaveBeenCalledTimes(1)

    fireEvent.click(button("Cancel"))
    const asked = confirm.mock.calls.length
    fireEvent.click(screen.getByRole("link", { name: "Events", hidden: true }))
    expect(followed).toHaveBeenCalledTimes(2)
    expect(confirm).toHaveBeenCalledTimes(asked)
    expect(fireEvent(window, new Event("beforeunload", { cancelable: true }))).toBe(true)
  })
})
