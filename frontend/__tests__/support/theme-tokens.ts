import { readFileSync } from "node:fs"
import path from "node:path"

// jsdom neither runs Tailwind nor resolves custom properties, so these read the
// real theme tokens from globals.css and compute WCAG contrast directly.
const css = readFileSync(path.resolve(__dirname, "../../app/globals.css"), "utf8")

export type Theme = "light" | "dark"

type Rgb = [number, number, number]

function declarations(selector: string): Map<string, string> {
  const block = css.match(new RegExp(`^${selector.replace(".", String.raw`\.`)} \\{([^}]*)\\}`, "m"))?.[1] ?? ""

  return new Map(Array.from(block.matchAll(/--([\w-]+):\s*([^;]+);/g), ([, name, value]) => [name, value.trim()]))
}

const light = declarations(":root")
const themes = { light, dark: new Map([...light, ...declarations(".dark")]) }

function resolve(theme: Theme, value: string): Rgb {
  const hex = value.match(/^#([\da-f]{2})([\da-f]{2})([\da-f]{2})$/i)

  if (hex) return [Number.parseInt(hex[1], 16), Number.parseInt(hex[2], 16), Number.parseInt(hex[3], 16)]
  const reference = value.match(/^var\(--([\w-]+)\)$/)

  if (reference) return token(theme, reference[1])
  const oklch = value.match(/^oklch\(([\d.]+) ([\d.]+) ([\d.]+)\)$/)

  if (oklch) return fromOklch(Number(oklch[1]), Number(oklch[2]), Number(oklch[3]))

  throw new Error(`cannot read the color ${value}`)
}

/** Through OKLab and linear sRGB, as a browser paints it. */
function fromOklch(lightness: number, chroma: number, hue: number): Rgb {
  const a = chroma * Math.cos((hue * Math.PI) / 180)
  const b = chroma * Math.sin((hue * Math.PI) / 180)
  const long = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3
  const medium = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3
  const short = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3

  const channel = (linear: number) => {
    const value = Math.min(1, Math.max(0, linear))

    return 255 * (value <= 0.0031308 ? value * 12.92 : 1.055 * value ** (1 / 2.4) - 0.055)
  }

  return [
    channel(4.0767416621 * long - 3.3077115913 * medium + 0.2309699292 * short),
    channel(-1.2684380046 * long + 2.6097574011 * medium - 0.3413193965 * short),
    channel(-0.0041960863 * long - 0.7034186147 * medium + 1.707614701 * short),
  ]
}

export function blend(over: Rgb, under: Rgb, share: number): Rgb {
  const channel = (index: 0 | 1 | 2) => over[index] * share + under[index] * (1 - share)

  return [channel(0), channel(1), channel(2)]
}

/** The color a token has in a theme, following var(). An unknown token throws. */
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
