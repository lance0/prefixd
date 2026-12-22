import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { expect, it, vi } from "vitest"
import { ConfirmRemoval } from "@/components/dashboard/confirm-removal"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { useKeyboardShortcuts } from "@/hooks/use-keyboard-shortcuts"
import { deferred, renderApp } from "./support/fake-controller"

it("starts on Cancel and blocks dismissal until removal settles", async () => {
  const removal = deferred<void>()
  const confirm = vi.fn(() => removal.promise)
  render(
    <Dialog>
      <ConfirmRemoval trigger={<Button>Remove</Button>} title="Remove entry?" action="Confirm" onConfirm={confirm}>Permanent</ConfirmRemoval>
    </Dialog>,
  )
  const trigger = screen.getByRole("button", { name: "Remove" })
  fireEvent.click(trigger)
  const dialog = await screen.findByRole("alertdialog", { name: "Remove entry?" })
  await waitFor(() => expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus())
  const submit = screen.getByRole("button", { name: "Confirm" })
  fireEvent.click(submit)
  fireEvent.click(submit)
  fireEvent.keyDown(dialog, { key: "Escape" })
  const backdrop = document.querySelector('[data-slot="alert-dialog-overlay"]')
  expect(backdrop).toBeVisible()
  fireEvent.pointerDown(backdrop!, { button: 0, pointerType: "mouse" })
  fireEvent.mouseDown(backdrop!)
  fireEvent.click(backdrop!)
  expect(confirm).toHaveBeenCalledTimes(1)
  expect(screen.getByRole("alertdialog")).toBe(dialog)
  expect(submit).toBeDisabled()
  await act(async () => removal.resolve())
  await waitFor(() => expect(trigger).toHaveFocus())
})

it.each(["menu", "nested dialog"])("blocks global shortcuts in a %s and restores them after closing", async (layer) => {
  const help = vi.fn()

  function Page() {
    useKeyboardShortcuts({ onToggleHelp: help })

    return layer === "menu" ? (
      <DropdownMenu defaultOpen>
        <DropdownMenuTrigger>Menu</DropdownMenuTrigger>
        <DropdownMenuContent><DropdownMenuItem>Account</DropdownMenuItem></DropdownMenuContent>
      </DropdownMenu>
    ) : (
      <Dialog defaultOpen>
        <DialogContent>
          <DialogTitle>Outer</DialogTitle>
          <Dialog defaultOpen><DialogContent><DialogTitle>Inner</DialogTitle></DialogContent></Dialog>
        </DialogContent>
      </Dialog>
    )
  }

  renderApp(<Page />, { withoutAuth: true })
  const inner = layer === "menu" ? await screen.findByRole("menu") : await screen.findByRole("dialog", { name: "Inner" })
  fireEvent.keyDown(window, { key: "?" })
  expect(help).not.toHaveBeenCalled()
  fireEvent.keyDown(inner, { key: "Escape" })
  await waitFor(() => expect(inner).not.toBeInTheDocument())

  if (layer === "nested dialog") {
    const outer = screen.getByRole("dialog", { name: "Outer" })
    fireEvent.keyDown(window, { key: "?" })
    expect(help).not.toHaveBeenCalled()
    fireEvent.keyDown(outer, { key: "Escape" })
    await waitFor(() => expect(outer).not.toBeInTheDocument())
  }

  fireEvent.keyDown(window, { key: "?" })
  expect(help).toHaveBeenCalledTimes(1)
})

it("submits named controls only when required fields are filled, omitting disabled values", () => {
  const submit = vi.fn()
  render(
    <form onSubmit={(event) => {
      event.preventDefault()
      submit(Object.fromEntries(new FormData(event.currentTarget)))
    }}>
      <Label htmlFor="name">Name</Label><Input id="name" name="name" required />
      <NativeSelect name="role" aria-label="Role" required defaultValue="">
        <NativeSelectOption value="">Choose</NativeSelectOption>
        <NativeSelectOption value="viewer">Viewer</NativeSelectOption>
      </NativeSelect>
      <Checkbox name="notify" aria-label="Notify" required />
      <Input name="ignored" aria-label="Ignored" disabled defaultValue="old" />
      <Button type="submit">Save</Button>
    </form>,
  )
  const save = screen.getByRole("button", { name: "Save" })
  const name = screen.getByRole("textbox", { name: "Name" })
  const role = screen.getByRole("combobox", { name: "Role" })
  expect(name).toBeRequired()
  expect(role).toBeRequired()
  expect(screen.getByRole("textbox", { name: "Ignored" })).toBeDisabled()
  fireEvent.change(name, { target: { value: "alice" } })
  fireEvent.change(role, { target: { value: "viewer" } })
  fireEvent.click(save)
  expect(submit).not.toHaveBeenCalled()
  fireEvent.click(screen.getByRole("checkbox", { name: "Notify" }))
  fireEvent.click(save)
  expect(submit).toHaveBeenCalledExactlyOnceWith({ name: "alice", role: "viewer", notify: "on" })
})
