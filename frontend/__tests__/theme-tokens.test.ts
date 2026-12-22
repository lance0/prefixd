import { describe, expect, it } from "vitest"
import { blend, contrast, token, type Theme } from "./support/theme-tokens"

const THEMES: Theme[] = ["light", "dark"]
const SURFACES = ["page", "raised", "popover"]

describe.each(THEMES)("the %s colors", (theme) => {
  const on = (text: string, surface: string) => contrast(token(theme, text), token(theme, surface))

  it.each(["ink", "muted-foreground", "held", "wait", "act"])("%s reads as text on every surface", (text) => {
    for (const surface of SURFACES) expect(on(text, surface), `${text} on ${surface}`).toBeGreaterThanOrEqual(4.5)
  })

  it("control borders, dashed lines and chart bars stand out from every surface", () => {
    for (const surface of SURFACES) expect(on("edge", surface), `edge on ${surface}`).toBeGreaterThanOrEqual(3)
  })

  it("the filled buttons keep their label readable", () => {
    expect(on("primary-foreground", "primary")).toBeGreaterThanOrEqual(4.5)
    expect(on("destructive-foreground", "destructive")).toBeGreaterThanOrEqual(4.5)
  })

  it.each([
    ["background", "page"], ["card", "page"], ["muted", "raised"], ["accent", "raised"], ["secondary", "raised"],
    ["foreground", "ink"], ["primary", "ink"], ["ring", "ink"], ["input", "edge"], ["border", "track"], ["destructive", "act"],
    ["card-foreground", "ink"], ["popover-foreground", "ink"], ["accent-foreground", "ink"], ["secondary-foreground", "ink"],
    ["popover", theme === "light" ? "page" : "raised"],
  ])("--%s takes the value of --%s", (name, source) => {
    expect(token(theme, name)).toEqual(token(theme, source))
  })

  it("pages that have not moved yet keep their status text readable on its own tint", () => {
    for (const name of ["success", "warning", "info", "destructive"]) {
      for (const surface of ["card", "muted"]) {
        const tint = blend(token(theme, name), token(theme, surface), 0.1)
        expect(contrast(token(theme, name), tint), `${name} on its tint over ${surface}`).toBeGreaterThanOrEqual(4.5)
      }
    }
  })
})

it("has the contrast that the design was checked with", () => {
  const ratios = (surface: string, names: string[]) =>
    names.map((name) => THEMES.map((theme) => contrast(token(theme, name), token(theme, surface)).toFixed(1)).join(" / "))

  expect(ratios("page", ["ink", "muted-foreground", "held", "wait", "act", "edge"])).toEqual([
    "16.8 / 14.3", "6.4 / 7.6", "5.0 / 6.5", "6.3 / 8.4", "6.5 / 7.5", "3.5 / 4.1",
  ])
})
