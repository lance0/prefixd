import { act, fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { toast, Toaster } from "@/components/ui/toast"

const shown = () => [...document.querySelectorAll<HTMLElement>("[data-slot='toast']")]

const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

beforeEach(() => { vi.useFakeTimers() })

afterEach(() => { vi.useRealTimers() })

describe("messages", () => {
  it("take away news after 5 seconds, and keep a failure or an unknown outcome until it is dismissed", async () => {
    render(<Toaster />)
    act(() => {
      toast.success("Rule created")
      toast.warning("The controller did not answer")
      toast.error("Copy failed")
    })
    await advance(60_000)
    expect(shown().map((item) => item.dataset.type ?? "").toSorted()).toEqual(["error", "warning"])
    expect(screen.getAllByRole("alert").map((alert) => alert.textContent).toSorted()).toEqual(["Copy failed", "The controller did not answer"])

    fireEvent.click(within(shown().find((item) => item.dataset.type === "error")!).getByRole("button", { name: "Dismiss" }))
    await advance(1_000)
    expect(shown().map((item) => item.dataset.type)).toEqual(["warning"])
  })

  it("show one message about a subject at a time", async () => {
    render(<Toaster />)
    act(() => toast.error("Save refused", { subject: "alerting" }))
    act(() => toast.success("Saved", { subject: "alerting" }))
    expect(shown()).toHaveLength(1)
    expect(shown()[0]).toHaveTextContent("Saved")
    await advance(6_000)
    expect(shown()).toHaveLength(0)
  })

  it("run an action and go away, unless the action reports on the same thing again", async () => {
    const reload = vi.fn()
    const retry = vi.fn()
    render(<Toaster />)
    act(() => {
      toast.warning("Edited on disk", { action: { label: "Reload", onClick: reload } })
      toast.error("Sign-out did not finish", { action: { label: "Retry", onClick: retry, stays: true } })
    })
    fireEvent.click(screen.getByRole("button", { name: "Reload" }))
    fireEvent.click(screen.getByRole("button", { name: "Retry" }))
    await advance(1_000)
    expect(reload).toHaveBeenCalledOnce()
    expect(retry).toHaveBeenCalledOnce()
    expect(shown().map((item) => item.dataset.type)).toEqual(["error"])
  })

  it("are not dialogs, so nothing takes them for one", () => {
    render(<Toaster />)
    act(() => toast.error("Copy failed"))
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument()
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument()
    expect(screen.getByRole("group", { name: "Copy failed" })).toBeInTheDocument()
  })
})
