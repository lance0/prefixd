import { cleanup, render, screen } from "@testing-library/react"
import { afterEach, describe, expect, it } from "vitest"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Select, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Textarea } from "@/components/ui/textarea"
import { contrast, token, type Theme } from "./support/theme-tokens"

afterEach(cleanup)

describe("form control boundaries", () => {
  it.each<Theme>(["light", "dark"])("reach 3:1 against page, card, muted and dialog surfaces in %s", (theme) => {
    for (const surface of ["background", "card", "muted", "popover"]) {
      expect(contrast(token(theme, "input-border"), token(theme, surface)), `${theme} input-border on ${surface}`).toBeGreaterThanOrEqual(3)
    }
  })

  it("is the boundary token every shared control uses", () => {
    render(
      <>
        <Input aria-label="input" />
        <Textarea aria-label="textarea" />
        <Checkbox aria-label="checkbox" />
        <Select>
          <SelectTrigger aria-label="select"><SelectValue /></SelectTrigger>
        </Select>
      </>,
    )

    for (const name of ["input", "textarea", "checkbox", "select"]) {
      const control = screen.getByLabelText(name)
      expect(control).toHaveClass("border-input-border")
      expect(control.className).not.toMatch(/(^|\s)border-input(\s|$)/)
    }
  })
})
