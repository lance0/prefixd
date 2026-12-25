/**
 * Run from frontend with Bun: bun scripts/smoke-wall.ts <open|closed>
 * Required environment: PREFIXD_SMOKE_URL (origin), PREFIXD_SMOKE_USERNAME, PREFIXD_SMOKE_PASSWORD.
 * Uses installed system Chrome and changes nothing. The caller owns the stack: without a rule, and with
 * one attack without a rule whose detector was last heard two hours ago, which is `open` or `closed`.
 */
import assert from "node:assert/strict"
import { chromium } from "playwright"

const timeout = 15_000
const isOpen = process.argv[2] === "open"
const { PREFIXD_SMOKE_URL: origin, PREFIXD_SMOKE_USERNAME: username, PREFIXD_SMOKE_PASSWORD: password } = process.env
assert(isOpen || process.argv[2] === "closed", "say open or closed")
assert(origin && username && password, "PREFIXD_SMOKE_URL, PREFIXD_SMOKE_USERNAME and PREFIXD_SMOKE_PASSWORD are required")

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })

try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: "block" })
  context.setDefaultTimeout(timeout)
  const login = await context.request.post(`${origin}/api/prefixd/v1/auth/login`, { data: { username, password } })
  assert.equal(login.status(), 200, "login failed")
  const page = await context.newPage()
  const title = isOpen ? "An attack is reported on 1 address. It has no rule." : "No attacks reported."

  for (const view of ["/?view=live&wall=1", "/?view=overview", "/?view=live"]) {
    await page.goto(`${origin}${view}`)
    await page.getByRole("heading", { level: 1, name: title, exact: true }).waitFor().catch(async () => {
      assert.fail(`${view} says: ${await page.locator("main").innerText()}`)
    })
  }

  await page.goto(`${origin}/?view=live&wall=1`)
  await page.getByText(isOpen ? "Not a customer address" : "All quiet").waitFor()
  assert.equal(await page.getByText("All quiet").count(), isOpen ? 0 : 1)

  await page.goto(`${origin}/correlation/groups`)
  await page.getByText("No attack is listed").waitFor()
  const withoutRule = page.getByRole("link", { name: "1 report of an open attack has no rule of its own." })
  if (isOpen) await withoutRule.waitFor()
  assert.equal(await withoutRule.count(), isOpen ? 1 : 0)
} finally {
  await browser.close()
}
