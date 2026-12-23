/**
 * Measures the running dashboard in a browser and fails on layout defects.
 *
 *   bun scripts/check-layout.ts [path ...]
 *
 * Without paths it visits every route in app/, including the sign-in page.
 * Required environment: PREFIXD_LAYOUT_URL (literal loopback HTTP origin),
 * PREFIXD_LAYOUT_USERNAME, PREFIXD_LAYOUT_PASSWORD. Uses the installed Chrome.
 * It signs in, reads pages and opens menus and dialogs; it submits nothing.
 *
 * On every page and width: sideways overflow, exactly one page title, targets
 * under 24 px, and menus and dialogs that do not fit or stay open.
 */
import assert from "node:assert/strict"
import { readdirSync } from "node:fs"
import { resolve } from "node:path"
import { chromium, type APIRequestContext, type Page } from "playwright"
import type { MitigationsResponse, SignalGroupsResponse } from "../lib/api"

const WIDTHS = [320, 390, 768, 1024, 1180, 1440, 1920]
const timeout = 15_000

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
    /(^|\/)page\.tsx$/.test(file) ? [`/${file.replace(/\/?page\.tsx$/, "").replaceAll(/\([^)]*\)\/?/g, "")}`] : [],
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

/** Runs in the page. */
function measure(): string[] {
  const defects = new Set<string>()
  const all = (selector: string) => [...document.querySelectorAll<HTMLElement>(selector)]
  const shown = (element: HTMLElement) => element.checkVisibility({ visibilityProperty: true }) && !element.closest(".sr-only") && getComputedStyle(element).clipPath === "none"
  const name = (element: HTMLElement) => `"${(element.textContent.trim() || element.getAttribute("aria-label") || element.tagName).replaceAll(/\s+/g, " ").slice(0, 30)}"`
  const { scrollWidth, clientWidth } = document.documentElement

  if (scrollWidth > clientWidth) defects.add(`scrolls sideways: ${scrollWidth - clientWidth} px`)

  const titles = all("h1").filter(shown).length

  if (titles !== 1) defects.add(`${titles} page titles`)

  for (const target of all("button, summary, nav a, select, input:not([type=hidden]), [role=button]")) {
    // A label is part of its control, and so is an ::after that reaches further than the control.
    const control = target.closest("label") ?? target
    const after = getComputedStyle(control, "::after")
    const own = control.getBoundingClientRect().height
    const height = after.position === "absolute" && after.content !== "none" ? Math.max(own, Number.parseFloat(after.height)) : own

    // A small box beside its own label is hit through the label.
    if (shown(target) && height < 24 && !document.querySelector(`label[for="${CSS.escape(target.id)}"]`)) defects.add(`small target ${name(target)}: ${height.toFixed(0)} px high`)
  }

  return [...defects]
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
      // Measured where it comes to rest: a transform moves the box, and a busy machine starts it late.
      await popup.last().evaluate(async (element) => {
        const end = performance.now() + 3_000

        do await new Promise(requestAnimationFrame)
        while (performance.now() < end && (element.hasAttribute("data-starting-style") || element.getAnimations().length > 0))
      })
      const box = await popup.last().boundingBox()
      const { width, height } = page.viewportSize() ?? { width: 0, height: 0 }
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

async function open(page: Page, path: string) {
  await page.goto(`${origin}${path}`)
  await page.locator("h1").first().waitFor({ timeout }).catch(() => {})
  // Live pages poll forever, so there is no idle network to wait for.
  await page.waitForTimeout(1_000)
}

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })
let failures = 0
let popups = 0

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
  const paths = await Promise.all((wanted.length > 0 ? wanted : appRoutes()).map((route) => withId(signedIn.request, route)))

  for (const path of paths) {
    const page = await (path === "/login" ? anonymous : signedIn).newPage()

    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 })
      await open(page, path)
      report(path, width, [...await page.evaluate(measure), ...await measurePopups(page)])
    }

    await page.close()
  }

  console.log(`${paths.length} pages at ${WIDTHS.length} widths and ${popups} menus and dialogs, ${failures} with defects`)
} finally {
  await browser.close()
}

process.exitCode = failures === 0 ? 0 : 1
