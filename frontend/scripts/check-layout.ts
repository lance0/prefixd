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
 *
 * With --accessibility: axe, tab order, and on a phone with text at 200%
 * sideways scrolling and text that does not grow.
 */
import assert from "node:assert/strict"
import { readdirSync } from "node:fs"
import { resolve } from "node:path"
import { chromium, type APIRequestContext, type BrowserContext, type Page } from "playwright"
import type { EventsResponse, MitigationsResponse, SignalGroupsResponse } from "../lib/api"
import { ALL_PAGES, LIVE } from "../lib/navigation"

const WIDTHS = [320, 390, 768, 1024, 1180, 1440, 1920]
const timeout = 15_000
const AXE = resolve(import.meta.dirname, "../node_modules/axe-core/axe.min.js")
interface A11yPage {
  path: string
  heading?: string
  view?: "Overview" | "Live"
  rule?: boolean
}

/** The browser smoke test sends its reports. */
const OUTGOING_ENTRY = "/outgoing-attacks?id=203.0.113.30+cust_example"

const A11Y_PAGES: A11yPage[] = [
  { path: "/login", heading: "Sign in" },
  { path: "/?view=overview", view: "Overview" },
  { path: "/?view=live", view: "Live" },
  { path: "/mitigations", heading: "Rules" },
  { path: "/mitigations/[id]", rule: true },
  { path: "/events", heading: "Reports" },
  { path: "/scrubbers", heading: "Scrubbers" },
  { path: "/audit-log", heading: "Changes" },
  { path: "/outgoing-attacks", heading: "Outgoing attacks" },
  { path: OUTGOING_ENTRY },
]
const A11Y_WIDTHS = [1440, 390]
const THEMES = ["light", "dark"] as const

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

async function open(page: Page, path: string, requireLoaded = false) {
  await page.goto(`${origin}${path}`)
  await page.locator("h1").first().waitFor({ timeout }).catch(() => {})

  if (path === "/login") await page.locator("main form").waitFor({ timeout }).catch(() => {})

  // Live pages poll forever, so there is no idle network to wait for. Wait for the loaded state instead.
  const loaded = page.waitForFunction(
    () => !document.querySelector('[data-slot="skeleton"], [role="status"][aria-label^="Loading"]'),
    null,
    { timeout },
  )
  if (requireLoaded) await loaded
  // The plain layout run may still measure boxes while a page has not settled; accessibility must not scan a skeleton.
  else await loaded.catch(() => {})
}

async function assertPage(page: Page, spec: A11yPage, rule?: { victim_ip: string }) {
  await page.locator("h1").first().waitFor({ timeout })

  if (spec.heading) await page.getByRole("heading", { level: 1, name: spec.heading, exact: true }).waitFor({ timeout })
  if (spec.view) await page.locator('nav[aria-label="View"] a[aria-current="page"]').filter({ hasText: spec.view }).waitFor({ timeout })
  if (spec.rule) await page.locator("main h1").filter({ hasText: rule?.victim_ip ?? "" }).waitFor({ timeout })
}

interface AxeViolation {
  id: string
  impact: string | null
  help: string
  description: string
  nodes: { target: unknown; html: string; failureSummary?: string }[]
}

declare global {
  interface Window {
    axe?: { run: (context: Document, options: object) => Promise<{ violations: AxeViolation[] }> }
  }
}

async function axeViolations(page: Page): Promise<AxeViolation[]> {
  await page.addScriptTag({ path: AXE })

  return page.evaluate(async () => {
    const runner = window.axe
    if (!runner) throw new Error("axe was not loaded")
    const { violations } = await runner.run(document, { resultTypes: ["violations"] })

    return violations.flatMap(({ id, impact, help, description, nodes }) => impact !== "serious" && impact !== "critical" ? [] : [{
      id, impact, help, description,
      nodes: nodes.map(({ target, html, failureSummary }) => ({
        target: Array.isArray(target) ? target.map((part) => Array.isArray(part) ? part.join(" ") : String(part)).join(" ") : String(target),
        html,
        failureSummary: failureSummary ?? "",
      })),
    }])
  })
}

async function axeDefects(page: Page): Promise<string[]> {
  const defects: string[] = []

  for (const violation of await axeViolations(page)) {
    for (const node of violation.nodes) {
      const wrong = (node.failureSummary ?? "").replaceAll(/\s+/g, " ").trim() || violation.help
      defects.push(`axe rule ${violation.id} (${violation.impact}): ${node.target} — ${wrong} [${node.html.slice(0, 120)}]`)
    }
  }

  return defects
}

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })
let failures = 0
let popups = 0

function report(path: string, width: number, defects: string[], suffix = "") {
  if (defects.length === 0) return
  failures += 1
  console.log(`${path} at ${width} px${suffix}`)

  for (const defect of defects.slice(0, 8)) console.log(`  ${defect}`)

  if (defects.length > 8) console.log(`  and ${defects.length - 8} more`)
}

async function signIn(context: BrowserContext) {
  const response = await context.request.post(`${origin}/api/prefixd/v1/auth/login`, {
    headers: { Origin: origin },
    data: { username: required("USERNAME"), password: required("PASSWORD") },
  })

  assert(response.ok(), `sign-in failed with ${response.status()}`)
}

async function runLayout() {
  const anonymous = await browser.newContext({ reducedMotion: "reduce" })
  const signedIn = await browser.newContext({ reducedMotion: "reduce" })
  await signIn(signedIn)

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
  await anonymous.close()
  await signedIn.close()
}

interface ActiveInfo {
  inRegion: boolean
  desc: string
  label: string
  visible: boolean
  outlined: boolean
  uncovered: boolean
}

async function activeInfo(page: Page): Promise<ActiveInfo | null> {
  return page.evaluate(() => {
    const element = document.activeElement

    if (!(element instanceof HTMLElement)) return null

    const root = document.querySelector('[role="region"][aria-label="Active rules"]')
    const inRegion = root !== null && root.contains(element)
    const rect = element.getBoundingClientRect()
    const label = (element.getAttribute("aria-label") ?? element.textContent ?? "").replaceAll(/\s+/g, " ").trim().slice(0, 80)
    const desc = [element.tagName, element.getAttribute("aria-label") ?? "", (element.textContent ?? "").replaceAll(/\s+/g, " ").trim(), element.getAttribute("href") ?? "", element.getAttribute("type") ?? ""].join("|")
    const visible = inRegion && element.checkVisibility({ visibilityProperty: true }) && element.closest(".sr-only") === null && element.closest("[inert]") === null && rect.width > 0 && rect.height > 0
      && rect.bottom > 0 && rect.right > 0 && rect.top < window.innerHeight && rect.left < window.innerWidth
    const style = getComputedStyle(element)
    const outlined = element.matches(":focus-visible") && ((style.outlineStyle !== "none" && Number.parseFloat(style.outlineWidth) > 0) || style.boxShadow !== "none")
    const x = Math.min(window.innerWidth - 1, Math.max(0, rect.left + rect.width / 2))
    const y = Math.min(window.innerHeight - 1, Math.max(0, rect.top + rect.height / 2))
    const hit = document.elementFromPoint(x, y)
    const uncovered = hit === null || hit === element || element.contains(hit) || hit.contains(element)

    return { inRegion, desc, label, visible, outlined, uncovered }
  })
}

async function tabWalk(page: Page, key: "Tab" | "Shift+Tab", expected: string[], defects: string[], direction: string) {
  const seen: string[] = []
  let started = false
  let left = false

  for (let step = 0; step < 250; step += 1) {
    await page.keyboard.press(key)
    const active = await activeInfo(page)

    if (!active) {
      defects.push(`${direction}: focus disappeared after step ${step + 1}`)
      break
    }

    if (active.inRegion) {
      started = true
      const quiet: string[] = []

      if (!active.visible) quiet.push("invisible")
      if (!active.outlined) quiet.push("no focus indicator")
      if (!active.uncovered) quiet.push("covered")
      if (quiet.length > 0) defects.push(`${direction}: focus stop ${active.label || active.desc} is ${quiet.join(", ")}`)
      seen.push(active.desc)
    } else if (started) {
      left = true
      break
    }
  }

  if (!started) defects.push(`${direction}: never reached the Rules list`)
  else if (!left) defects.push(`${direction}: focus stayed trapped in the Rules list`)
  else if (JSON.stringify(seen) !== JSON.stringify(expected)) defects.push(`${direction}: order ${JSON.stringify(seen.slice(0, 12))} != ${JSON.stringify(expected.slice(0, 12))}`)
}

async function checkTabOrder(page: Page, width: number) {
  await page.setViewportSize({ width, height: 900 })
  await open(page, "/mitigations", true)
  const region = page.locator('[role="region"][aria-label="Active rules"]')
  await region.locator("table").waitFor({ timeout })
  const order = await region.evaluate((root) => {
    const selector = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'
    const visible = (element: Element): element is HTMLElement => {
      const box = element.getBoundingClientRect()

      return element instanceof HTMLElement && element.checkVisibility({ visibilityProperty: true }) && element.closest(".sr-only") === null && element.closest("[inert]") === null && box.width > 0 && box.height > 0
    }
    const describe = (element: HTMLElement) => [element.tagName, element.getAttribute("aria-label") ?? "", (element.textContent ?? "").replaceAll(/\s+/g, " ").trim(), element.getAttribute("href") ?? "", element.getAttribute("type") ?? ""].join("|")
    const items = [...root.querySelectorAll(selector)].flatMap((element, index) => {
      if (!visible(element)) return []
      const box = element.getBoundingClientRect()
      const row = element.closest("tr")
      const top = row ? row.getBoundingClientRect().top : box.top

      return [{ index, desc: describe(element), top, left: box.left }]
    })
    const dom = items.map(({ desc }) => desc)
    const visual = [...items].sort((a, b) => Math.abs(a.top - b.top) < 2 ? a.left - b.left : a.top - b.top).map(({ desc }) => desc)

    return { dom, visual }
  })
  const defects: string[] = []

  if (order.dom.length === 0) defects.push("the Rules list has no focusable elements")
  if (JSON.stringify(order.dom) !== JSON.stringify(order.visual)) defects.push(`reading order differs from DOM order: visual ${JSON.stringify(order.visual.slice(0, 8))} vs DOM ${JSON.stringify(order.dom.slice(0, 8))}`)

  await tabWalk(page, "Tab", order.dom, defects, "Tab")
  await tabWalk(page, "Shift+Tab", [...order.dom].reverse(), defects, "Shift+Tab")
  report("/mitigations (tab order)", width, defects)
}

/** Text at 200% on a phone. The page stands in for the browser setting, so rem in media queries keeps its size. */
async function checkLargeText(signedIn: BrowserContext, ruleId: string): Promise<number> {
  const response = await signedIn.request.get(`${api}/events?limit=1`)
  assert(response.ok(), `reading a report failed with ${response.status()}`)
  // SAFETY: this is the list of reports. Without one its details are not measured.
  const [newest] = (await response.json() as EventsResponse).events
  const groups = await signedIn.request.get(`${api}/signal-groups?limit=1`)
  assert(groups.ok(), `reading an attack failed with ${groups.status()}`)
  // SAFETY: the isolated withdrawal fixture has rules but no detector reports or groups.
  const [group] = (await groups.json() as SignalGroupsResponse).groups
  const paths = [...ALL_PAGES.map(({ href }) => href), LIVE.href, `/mitigations?id=${ruleId}`, `/mitigations/${ruleId}`, OUTGOING_ENTRY]

  if (newest) paths.push(`/events?id=${newest.event_id}`)
  if (group) paths.push(`/correlation/groups/${group.group_id}`)
  const page = await signedIn.newPage()
  await page.setViewportSize({ width: 390, height: 844 })

  for (const path of paths) {
    await open(page, path, true)

    if (path.includes("?id=")) await page.getByRole("dialog").waitFor({ timeout })
    if (path.startsWith("/mitigations/") || path.startsWith("/correlation/groups/")) await page.locator("main dt").first().waitFor({ timeout })
    // Every size would go through a transition of its own, one element after the other.
    await page.addStyleTag({ content: "* { transition: none !important }" })
    report(path, 390, await page.evaluate(() => {
      const root = document.documentElement
      const sizeOf = (element: Element) => getComputedStyle(element).fontSize
      const nameOf = (element: Element) => `"${(element.textContent.trim() || element.getAttribute("aria-label") || element.tagName).slice(0, 30)}"`
      const texts = [...document.querySelectorAll("body *")].filter((element) => element.checkVisibility({ visibilityProperty: true })
        && (element.matches("input, select, textarea") || [...element.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.textContent?.trim())))
      const before = new Map(texts.map((element) => [element, sizeOf(element)]))
      root.style.fontSize = "200%"
      const small = texts.filter((element) => sizeOf(element) === before.get(element))
      const wide = [root, ...document.querySelectorAll("body *")].filter((element) => element.scrollWidth > element.clientWidth + 1
        && (element === root || /auto|scroll/.test(getComputedStyle(element).overflowX)) && element.checkVisibility())

      return [
        ...texts.length === 0 ? ["no text was measured"] : [],
        ...wide.map((element) => `scrolls sideways: ${element.scrollWidth - element.clientWidth} px in ${element.getAttribute("aria-label") ?? element.tagName}`),
        ...small.map((element) => `text stays ${sizeOf(element)}: ${nameOf(element)}`),
      ]
    }), " with text at 200%")
  }

  await page.close()

  return paths.length
}

async function runAccessibility() {
  const signedIn = await browser.newContext({ reducedMotion: "reduce" })
  await signIn(signedIn)
  const anonymous = await browser.newContext({ reducedMotion: "reduce" })
  const rulePath = await withId(signedIn.request, "/mitigations/[id]")
  const ruleId = rulePath.split("/").pop()
  assert(ruleId, "the rule path has no id")
  const ruleResponse = await signedIn.request.get(`${api}/mitigations/${ruleId}`)
  assert(ruleResponse.ok(), `reading the rule for the accessibility checks failed with ${ruleResponse.status()}`)
  const rule = await ruleResponse.json() as { victim_ip: string }

  for (const theme of THEMES) {
    for (const [name, base, anonymousPages] of [["signed in", signedIn, false], ["anonymous", anonymous, true]] as const) {
      const context = await browser.newContext({
        reducedMotion: "reduce",
        storageState: name === "signed in" ? await base.storageState() : undefined,
      })
      await context.addInitScript((wanted) => { window.localStorage.setItem("theme", wanted) }, theme)

      for (const width of A11Y_WIDTHS) {
        for (const pageSpec of A11Y_PAGES) {
          if ((pageSpec.path === "/login") !== anonymousPages) continue
          const page = await context.newPage()
          await page.setViewportSize({ width, height: 900 })
          const path = pageSpec.path === "/mitigations/[id]" ? `/mitigations/${ruleId}` : pageSpec.path
          await open(page, path, true)
          await assertPage(page, pageSpec, rule)
          await page.waitForFunction((wanted) => document.documentElement.classList.contains(wanted), theme)
          report(path, width, await axeDefects(page), ` (${theme}, reduced motion)`)
          await page.close()
        }
      }

      await context.close()
    }
  }

  const tabContext = await browser.newContext({ reducedMotion: "reduce", storageState: await signedIn.storageState() })
  const tabPage = await tabContext.newPage()

  for (const width of A11Y_WIDTHS) await checkTabOrder(tabPage, width)

  await tabContext.close()
  const large = await checkLargeText(signedIn, ruleId)
  await signedIn.close()
  await anonymous.close()
  console.log(`accessibility: ${A11Y_PAGES.length} pages in light and dark at ${A11Y_WIDTHS.length} widths, tab order at ${A11Y_WIDTHS.length} widths, ${large} pages with text at 200%, ${failures} failures`)
}

try {
  if (process.argv.includes("--accessibility")) await runAccessibility()
  else await runLayout()
} finally {
  await browser.close()
}

process.exitCode = failures === 0 ? 0 : 1
