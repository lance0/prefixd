import { fireEvent, screen } from "@testing-library/react"
import { vi } from "vitest"

/** Answers the width queries as a window of `width` pixels does. */
export function windowWidth(width: number) {
  vi.stubGlobal("matchMedia", (media: string) => {
    const [, bound, pixels] = /(min|max)-width: (\d+)px/.exec(media) ?? []

    return { media, matches: bound === "min" ? width >= Number(pixels) : bound === "max" && width <= Number(pixels), addEventListener() {}, removeEventListener() {} }
  })
}

/** The button that opens the details of an item. */
export function itemButton(id: string): HTMLElement {
  const found = document.querySelector<HTMLElement>(`[data-item="${id}"]`)

  if (!found) throw new Error(`no item ${id}`)

  return found
}

/** The items of the list, in order. */
export const itemIds = () => [...document.querySelectorAll<HTMLElement>("[data-item]")].map(({ dataset }) => dataset.item)

/** Chooses a form in the "Add by hand" menu of the Rules page, and answers with the menu's button. */
export async function addByHand(name: RegExp): Promise<HTMLElement> {
  const menu = await screen.findByRole("button", { name: "Add by hand" })
  fireEvent.click(menu)
  fireEvent.click(await screen.findByRole("menuitem", { name }))

  return menu
}

/** Types into a search or a filter, and does not wait for the pause. */
export function typeAndEnter(name: string, value: string) {
  const input = screen.getByRole("searchbox", { name })
  fireEvent.change(input, { target: { value } })
  fireEvent.keyDown(input, { key: "Enter" })

  return input
}
