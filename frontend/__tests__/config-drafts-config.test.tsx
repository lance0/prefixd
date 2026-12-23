import { fireEvent, screen, waitFor } from "@testing-library/react"
import { describe, expect, it, vi, type MockInstance } from "vitest"
import ConfigPage from "@/app/(dashboard)/config/page"
import { diffLines } from "@/lib/config-revision"
import { confirmSaveReview, json, renderApp, settle, useFakeController } from "./support/fake-controller"
import type { createDocuments } from "./support/config-drafts"
import {
  ALERTING, PLAYBOOKS, configDraftTools, conflict, editors, installConfigDrafts, LiveSearchParams,
  playbook, registerDraftEditorSuite,
} from "./support/config-drafts"

const controller = useFakeController()
let documents: ReturnType<typeof createDocuments>
let confirm: MockInstance<typeof window.confirm>

installConfigDrafts(controller, (state) => {
  documents = state.documents
  confirm = state.confirm
})

const tools = configDraftTools(controller)
const { button, refetch, openReview, type, draftIn } = tools

registerDraftEditorSuite(controller, editors.slice(0, 2), () => ({ documents, confirm }), tools)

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

describe("leaving with unsaved changes", () => {
  it.each([
    ["playbooks", "/config?tab=playbooks", editors[0], "Alerting"],
    ["alerting", "/config?tab=alerting", editors[1], "Playbooks"],
  ])("keeps the %s draft while another tab is open", async (_name, url, editor, other) => {
    renderApp(<LiveSearchParams url={url}><ConfigPage /></LiveSearchParams>, { url })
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
})
