/**
 * Run from frontend with Bun: bun scripts/smoke-automation.ts
 * Required environment: PREFIXD_SMOKE_URL (origin), PREFIXD_SMOKE_USERNAME (an operator),
 * PREFIXD_SMOKE_ADMIN (an admin), PREFIXD_SMOKE_PASSWORD (of both).
 * Uses installed system Chrome. The caller owns the stack, whose automation is on. An admin pauses and
 * resumes it by keyboard alone; an operator finds no button and is refused by the controller.
 */
import assert from "node:assert/strict"
import { chromium } from "playwright"
import type { AuditResponse, AutomationStatus } from "../lib/api"

const timeout = 15_000
const { PREFIXD_SMOKE_URL: origin, PREFIXD_SMOKE_USERNAME: operator, PREFIXD_SMOKE_ADMIN: admin, PREFIXD_SMOKE_PASSWORD: password } = process.env
assert(origin && operator && admin && password, "PREFIXD_SMOKE_URL, PREFIXD_SMOKE_USERNAME, PREFIXD_SMOKE_ADMIN and PREFIXD_SMOKE_PASSWORD are required")
const api = `${origin}/api/prefixd/v1`

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })

async function open(username: string) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, reducedMotion: "reduce", serviceWorkers: "block" })
  context.setDefaultTimeout(timeout)
  const login = await context.request.post(`${api}/auth/login`, { data: { username, password } })
  assert.equal(login.status(), 200, "login failed")
  const page = await context.newPage()
  await page.goto(`${origin}/admin`)
  const line = page.getByRole("region", { name: "This controller" }).locator("dl > div").filter({ hasText: "Automation" })
  await line.waitFor()

  async function read<T>(path: string): Promise<T> {
    const response = await context.request.get(`${api}${path}`)
    assert.equal(response.status(), 200, `GET ${path} failed`)

    // SAFETY: T is the documented response type; callers assert every field they rely on.
    return response.json() as Promise<T>
  }

  return { context, page, line, read, strip: page.getByLabel("Controller warning") }
}

try {
  const own = await open(admin)

  for (const { kind, other, state, says } of [
    { kind: "Pause", other: "Resume", state: "paused", says: "Only people make rules now." },
    { kind: "Resume", other: "Pause", state: "active", says: "Reports of the detectors can make rules." },
  ]) {
    const { page, line, read, strip } = own
    const reason = `browser smoke: ${kind.toLowerCase()}`
    await line.getByRole("button", { name: `${kind} automation` }).focus()
    await page.keyboard.press("Enter")
    const dialog = page.getByRole("alertdialog", { name: `${kind} automation at browser-smoke?` })
    await dialog.getByLabel(`Reason to ${kind.toLowerCase()}`).and(page.locator(":focus")).waitFor()

    if (kind === "Resume") await dialog.getByRole("list", { name: "Since the pause" }).getByText("reports held back").waitFor()
    const submit = dialog.getByRole("button", { name: `${kind} automation` })
    assert(await submit.isDisabled(), "a reason must be required")
    await page.keyboard.type(reason)
    await page.keyboard.press("Tab")
    await page.keyboard.press("Tab")
    await submit.and(page.locator(":focus")).waitFor()
    await page.keyboard.press("Enter")
    await dialog.waitFor({ state: "hidden" })
    await line.getByText(says).waitFor()
    await line.getByRole("button", { name: `${other} automation` }).and(page.locator(":focus")).waitFor()
    assert.equal((await read<AutomationStatus>("/automation")).state, state)

    const { entries } = await read<AuditResponse>("/audit?limit=200")
    const saved = entries.filter(({ action }) => action === `${kind.toLowerCase()}_automation`)
    assert.deepEqual(saved.map(({ actor_id: actor, details }) => [actor, details.reason]), [[admin, reason]], "one audit entry with the reason")

    if (state !== "paused") continue
    const toControl = strip.getByRole("link", { name: "Settings > System" })
    assert.equal(await toControl.count(), 0, "the page with the button must not link to itself")
    await page.goto(origin)
    await toControl.click()
    await line.getByRole("button", { name: `${other} automation` }).waitFor()

    const theirs = await open(operator)
    await theirs.line.getByText(says).waitFor()
    await theirs.strip.getByText("An admin can resume it.").waitFor()
    assert.equal(await theirs.page.getByRole("button", { name: /(pause|resume) automation/i }).count(), 0, "an operator must have no button")

    for (const path of ["pause", "resume"]) {
      const refused = await theirs.context.request.post(`${api}/automation/${path}`, { data: { reason: "not allowed" } })
      assert.equal(refused.status(), 403, `an operator must not ${path}`)
    }

    assert.equal((await theirs.read<AutomationStatus>("/automation")).state, "paused")
    await theirs.context.close()
  }

  // Another warning may stay, for example about the rules of an earlier step until the next export check.
  await own.strip.getByText("Automation is paused.").waitFor({ state: "detached" })
} finally {
  await browser.close()
}
