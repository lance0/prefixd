/**
 * Measures the running dashboard in a browser and fails on layout defects.
 *
 *   bun scripts/check-layout.ts [path[@rows] ...]
 *
 * Without paths it visits every route in app/, including the sign-in page.
 * `@rows` is the fewest list rows that the page must show; ROWS has the routes
 * that always need some, so a list that failed to load cannot pass unmeasured.
 * Required environment: PREFIXD_LAYOUT_URL (literal loopback HTTP origin),
 * PREFIXD_LAYOUT_USERNAME, PREFIXD_LAYOUT_PASSWORD. Uses the installed Chrome.
 * It signs in, reads pages and opens menus and dialogs; it submits nothing.
 *
 * On every page and width: sideways overflow, the shared left edge, the column
 * grid, text that crosses other text in a row, targets under 24 px, type under
 * 14 px, more than one filled button, and menus and dialogs that do not fit.
 * On every page with rows it then shifts one cell on purpose, and fails if that
 * cell is not reported.
 */
import assert from "node:assert/strict"
import { readdirSync } from "node:fs"
import { resolve } from "node:path"
import { chromium, type APIRequestContext, type Page } from "playwright"
import type { MitigationsResponse, SignalGroupsResponse } from "../lib/api"

const WIDTHS = [320, 390, 768, 1024, 1180, 1440, 1920]
const timeout = 15_000

/** Add a route here when its list moves to the shared row. */
const ROWS: Record<string, number> = {}

function required(name: string): string {
  const value = process.env[`PREFIXD_LAYOUT_${name}`]
  assert(value, `PREFIXD_LAYOUT_${name} is required`)

  return value
}

const url = new URL(required("URL"))

assert(url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname), "PREFIXD_LAYOUT_URL must be a loopback HTTP origin")

const { origin } = url

const api = `${origin}/api/prefixd/v1`

/** Every page in app/, so a new route is measured without being listed here. */
function appRoutes(): string[] {
  const app = resolve(import.meta.dirname, "../app")

  return readdirSync(app, { recursive: true, encoding: "utf8" }).flatMap((file) =>
    /(^|\/)page\.tsx$/.test(file) ? [`/${file.replace(/\/?page\.tsx$/, "").replace(/\([^)]*\)\/?/g, "")}`] : [],
  ).sort()
}

async function withId(request: APIRequestContext, route: string): Promise<string> {
  if (!route.includes("[id]")) return route
  const path = route.startsWith("/mitigations/") ? "/mitigations?limit=1" : "/signal-groups?limit=1"
  const response = await request.get(`${api}${path}`)
  assert(response.ok(), `reading an id for ${route} failed with ${response.status()}`)
  // SAFETY: these are the two list endpoints; the id is asserted below.
  const body = await response.json() as Partial<MitigationsResponse & SignalGroupsResponse>
  const id = body.mitigations?.[0]?.mitigation_id ?? body.groups?.[0]?.group_id
  assert(id, `${route} was not measured: the controller has no row to open`)

  return route.replace("[id]", id)
}

/** Runs in the page. Returns the defects and how many rows were measured. */
function measure(width: number) {
  const defects = new Set<string>()
  const all = (selector: string) => [...document.querySelectorAll<HTMLElement>(selector)]
  const shown = (element: HTMLElement) => element.checkVisibility({ visibilityProperty: true }) && !element.closest(".sr-only") && getComputedStyle(element).clipPath === "none"
  const name = (element: HTMLElement) => `"${(element.textContent.trim() || element.getAttribute("aria-label") || element.tagName).replace(/\s+/g, " ").slice(0, 30)}"`
  const viewport = document.documentElement.clientWidth
  const edge = width <= 760 ? 16 : Math.max(24, (viewport - 1120) / 2)

  if (document.documentElement.scrollWidth > viewport) defects.add(`scrolls sideways: ${document.documentElement.scrollWidth} px`)

  const title = all("h1").filter(shown)

  if (title.length !== 1) defects.add(`${title.length} page titles`)

  for (const selector of ["h1", "[data-slot=brand]", "[data-slot=section-nav] a", "[data-slot=group] h2"]) {
    const first = all(selector).find((element) => shown(element) && !element.closest("[role=dialog]"))
    const left = first?.getBoundingClientRect().left

    if (left !== undefined && Math.abs(left - edge) > 1) defects.add(`${selector} starts at ${left.toFixed(1)}, not ${edge}`)
  }

  const rows = all("[data-slot=row]").filter(shown)

  for (const row of rows) {
    const { left } = row.getBoundingClientRect()

    if (Math.abs(left - edge) > 1) defects.add(`row ${name(row)} starts at ${left.toFixed(1)}, not ${edge}`)
  }

  // Twelve columns of 71.33 px with 24 px between them. Below this width they shrink.
  if (width >= 1168) {
    for (const cell of all("[data-slot=row] > [role=cell], [data-slot=columns] > [role=columnheader], [data-slot=detail] > section")) {
      // The last column is aligned to the right edge instead.
      if (!shown(cell) || cell.matches("[data-cell=time], [data-cell=action]")) continue
      const column = (cell.getBoundingClientRect().left - edge) / (1144 / 12)

      if (Math.abs(column - Math.round(column)) * (1144 / 12) > 1.1) defects.add(`off the grid: ${name(cell)} at column ${column.toFixed(2)}`)
    }
  }

  for (const row of rows) {
    const boxes = [...row.querySelectorAll<HTMLElement>(":scope > [role=cell]")].flatMap((cell) => {
      if (!shown(cell) || !cell.textContent.trim()) return []
      const range = document.createRange()
      range.selectNodeContents(cell)
      const text = range.getBoundingClientRect()
      const right = getComputedStyle(cell).overflow === "hidden" ? Math.min(text.right, cell.getBoundingClientRect().right) : text.right

      return [{ cell, left: text.left, right, top: text.top, bottom: text.bottom }]
    })

    boxes.forEach((a, index) => {
      for (const b of boxes.slice(index + 1)) {
        if (a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1) {
          defects.add(`crossed text: ${name(a.cell)} and ${name(b.cell)}`)
        }
      }
    })
  }

  for (const target of all("button, summary, nav a, [data-slot=row] a, select, input:not([type=hidden]), [role=button]")) {
    // A label is part of its control, and a stretched ::after covers the positioned parent.
    const control = target.closest("label") ?? target
    const stretched = getComputedStyle(control, "::after").position === "absolute" ? control.offsetParent : null
    const { height } = (stretched ?? control).getBoundingClientRect()

    if (shown(target) && height < 24) defects.add(`small target ${name(target)}: ${height.toFixed(0)} px high`)
  }

  // The filled button is the only control painted in the text color.
  const probe = document.createElement("i")
  probe.style.color = "var(--ink)"
  document.body.append(probe)
  const ink = getComputedStyle(probe).color
  probe.remove()

  const filled = all("button, a").filter((element) => shown(element) && !element.closest("[role=dialog], [role=alertdialog]") && getComputedStyle(element).backgroundColor === ink)

  if (filled.length > 1) defects.add(`${filled.length} filled buttons: ${filled.map(name).join(", ")}`)

  for (const element of all("body *")) {
    const ownText = [...element.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.textContent?.trim())
    const size = parseFloat(getComputedStyle(element).fontSize)

    if (ownText && size < 14 && shown(element) && !element.matches("script, style, noscript, #recharts_measurement_span")) defects.add(`small type ${name(element)}: ${size} px`)
  }

  return { defects: [...defects], rows: rows.length }
}

/** Opens every menu and dialog that announces itself, and measures its popup. */
async function measurePopups(page: Page): Promise<string[]> {
  const defects: string[] = []
  const popup = page.locator("[role=menu], [role=dialog], [role=alertdialog]").filter({ visible: true })
  const triggers = page.locator(":is(button, [role=button])[aria-haspopup]:not([aria-haspopup=listbox]):not(:disabled)").filter({ visible: true })

  for (let index = 0, count = await triggers.count(); index < count; index += 1) {
    const trigger = triggers.nth(index)
    const label = (await trigger.innerText()).trim() || await trigger.getAttribute("aria-label") || `trigger ${index}`
    await trigger.click()

    try {
      await popup.first().waitFor({ timeout: 3_000 })
      popups += 1
      // Let the 120 ms fade finish, so a transform does not move the box.
      await page.waitForTimeout(200)
      const box = await popup.last().boundingBox()
      const { width, height } = page.viewportSize()!
      const wide = await popup.last().evaluate((element) => element.scrollWidth > element.clientWidth)

      if (wide) defects.push(`popup of "${label}" scrolls sideways`)

      if (!box || box.x < 0 || box.y < 0 || box.x + box.width > width + 1 || box.y + box.height > height + 1) defects.push(`popup of "${label}" does not fit: ${JSON.stringify(box)}`)
    } catch {
      defects.push(`"${label}" opened no popup`)
    }

    await page.keyboard.press("Escape")
    await popup.first().waitFor({ state: "hidden", timeout: 3_000 }).catch(() => defects.push(`popup of "${label}" stays open after Escape`))
  }

  return defects
}

async function open(page: Page, path: string, rows: number) {
  await page.goto(`${origin}${path}`)
  await page.locator("h1").first().waitFor({ timeout }).catch(() => {})
  // Too few rows are reported after the measurement.

  if (rows > 0) await page.locator("[data-slot=row]").nth(rows - 1).waitFor({ timeout }).catch(() => {})
  // Live pages poll forever, so there is no idle network to wait for.
  await page.waitForTimeout(1_000)
}

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })
let failures = 0
let popups = 0
let shifted = 0

/** Moves one cell that is on the grid. Returns whether exactly that cell is then reported. */
async function shiftIsSeen(page: Page, width: number, before: string[]): Promise<boolean> {
  const cell = page.locator("[data-slot=row]").filter({ visible: true }).first().locator(":scope > [role=cell]").nth(1)
  await cell.evaluate((element) => {
    element.textContent = "shifted on purpose"
    // The reduced-motion rule gives everything a tiny transition; without it the shift is there at once.
    element.style.cssText += "translate: 12px; transition: none !important"
  })
  const { defects } = await page.evaluate(measure, width)

  return !before.some((defect) => defect.includes("shifted on purpose")) && defects.some((defect) => defect.startsWith('off the grid: "shifted on purpose"'))
}

function report(path: string, width: number, defects: string[]) {
  if (defects.length === 0) return
  failures += 1
  console.log(`${path} at ${width} px`)

  for (const defect of defects.slice(0, 8)) console.log(`  ${defect}`)

  if (defects.length > 8) console.log(`  and ${defects.length - 8} more`)
}

try {
  const anonymous = await browser.newContext({ reducedMotion: "reduce" })
  const signedIn = await browser.newContext({ reducedMotion: "reduce" })

  const login = await signedIn.request.post(`${api}/auth/login`, {
    headers: { Origin: origin },
    data: { username: required("USERNAME"), password: required("PASSWORD") },
  })

  assert(login.ok(), `sign-in failed with ${login.status()}`)
  const wanted = process.argv.slice(2)
  const routes = wanted.length > 0 ? wanted : appRoutes().map((route) => `${route}@${ROWS[route] ?? 0}`)

  const pages = await Promise.all(routes.map(async (route) => {
    const [path, least = "0"] = route.split("@")

    return { path: await withId(signedIn.request, path), least: Number(least) }
  }))

  for (const { path, least } of pages) {
    const page = await (path === "/login" ? anonymous : signedIn).newPage()

    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 })
      await open(page, path, least)
      const { defects, rows } = await page.evaluate(measure, width)

      if (rows < least) defects.push(`${rows} list rows, expected at least ${least}`)
      defects.push(...await measurePopups(page))

      if (width === WIDTHS.at(-1) && rows > 0) {
        shifted += 1

        if (!await shiftIsSeen(page, width, defects)) defects.push("the check did not notice a cell that was shifted on purpose")
      }

      report(path, width, defects)
    }

    await page.close()
  }

  console.log(`${pages.length} pages at ${WIDTHS.length} widths and ${popups} menus and dialogs, ${failures} with defects`)

  if (shifted === 0) console.log("No page had a list row, so the row checks measured nothing.")
} finally {
  await browser.close()
}

process.exitCode = failures === 0 ? 0 : 1
