import { fireEvent, within } from "@testing-library/react"

export async function choose(select: HTMLElement, name: string) {
  const option = await within(select).findByRole<HTMLOptionElement>("option", { name })
  fireEvent.change(select, { target: { value: option.value } })
}
