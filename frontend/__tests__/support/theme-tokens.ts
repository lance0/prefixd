import { readFileSync } from "node:fs"
import path from "node:path"

// jsdom neither runs Tailwind nor resolves custom properties, so these read the
// real theme tokens from globals.css and compute WCAG contrast directly.
const css = readFileSync(path.resolve(__dirname, "../../app/globals.css"), "utf8")

export type Theme = "light" | "dark"

type Rgb = [number, number, number]

function declarations(selector: string): Map<string, string> {
  const block = css.match(new RegExp(`^${selector.replace(".", "\\.")} \\{([^}]*)\\}`, "m"))?.[1] ?? ""

  return new Map(Array.from(block.matchAll(/--([\w-]+):\s*([^;]+);/g), ([, name, value]) => [name, value.trim()]))
}

const light = declarations(":root")
const themes = { light, dark: new Map([...light, ...declarations(".dark")]) }

function resolve(theme: Theme, value: string): Rgb {
  const hex = value.match(/^#([\da-f]{2})([\da-f]{2})([\da-f]{2})$/i)

  if (hex) return [parseInt(hex[1], 16), parseInt(hex[2], 16), parseInt(hex[3], 16)]
  const reference = value.match(/^var\(--([\w-]+)\)$/)

  if (reference) return token(theme, reference[1])
  const mix = value.match(/^color-mix\(in srgb, (var\([^)]+\)) (\d+)%, (var\([^)]+\))\)$/)

  if (mix) return blend(resolve(theme, mix[1]), resolve(theme, mix[3]), Number(mix[2]) / 100)

  throw new Error(`cannot read the color ${value}`)
}

export function blend(over: Rgb, under: Rgb, share: number): Rgb {
  const channel = (index: 0 | 1 | 2) => over[index] * share + under[index] * (1 - share)

  return [channel(0), channel(1), channel(2)]
}

/** The color a token has in a theme, following var() and color-mix(). An unknown token throws. */
export function token(theme: Theme, name: string): Rgb {
  const value = themes[theme].get(name)

  if (value === undefined) throw new Error(`globals.css has no --${name} in the ${theme} theme`)

  return resolve(theme, value)
}

function luminance(color: Rgb): number {
  const [red, green, blue] = color.map((value) => {
    const channel = value / 255

    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
  })

  return 0.2126 * red + 0.7152 * green + 0.0722 * blue
}

export function contrast(a: Rgb, b: Rgb): number {
  const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x)

  return (high + 0.05) / (low + 0.05)
}
