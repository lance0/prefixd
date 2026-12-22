import { describe, expect, it } from "vitest"
import { blend, contrast, token, type Theme } from "./support/theme-tokens"

const THEMES: Theme[] = ["light", "dark"]
const SURFACES = ["background", "card", "muted", "popover", "sidebar"]

it("reads oklch as the browser paints it", () => {
  expect(contrast(token("light", "background"), token("dark", "background"))).toBeCloseTo(19.8, 1)
  expect(token("light", "background").map(Math.round)).toEqual([255, 255, 255])
  expect(token("dark", "background").map(Math.round)).toEqual([10, 10, 10])
})

describe.each(THEMES)("the %s colors", (theme) => {
  const on = (text: string, surface: string) => contrast(token(theme, text), token(theme, surface))

  it.each(["foreground", "muted-foreground", "success", "warning", "destructive"])("%s reads as text on every surface", (text) => {
    for (const surface of [...SURFACES, "accent"]) expect(on(text, surface), `${text} on ${surface}`).toBeGreaterThanOrEqual(4.5)
  })

  it("status text stays readable on its own tint", () => {
    for (const name of ["success", "warning", "destructive"]) {
      for (const surface of ["background", "card"]) {
        const tint = blend(token(theme, name), token(theme, surface), 0.1)
        expect(contrast(token(theme, name), tint), `${name} on its tint over ${surface}`).toBeGreaterThanOrEqual(4.5)
      }
    }
  })

  it("the lines of the chart stand out from the card and the page", () => {
    for (const name of ["brand", "series-1", "series-2", "series-3", "series-4"]) {
      for (const surface of ["background", "card"]) expect(on(name, surface), `${name} on ${surface}`).toBeGreaterThanOrEqual(3)
    }
  })

  it("the filled buttons keep their label readable", () => {
    for (const name of ["primary", "destructive", "warning", "success"]) {
      expect(on(`${name}-foreground`, name), name).toBeGreaterThanOrEqual(4.5)
    }
  })
})
