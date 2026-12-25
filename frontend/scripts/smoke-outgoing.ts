/**
 * Run from frontend with Bun: bun scripts/smoke-outgoing.ts
 * Required environment: PREFIXD_SMOKE_URL (origin), PREFIXD_SMOKE_USERNAME (a viewer), PREFIXD_SMOKE_PASSWORD.
 * Uses installed system Chrome. The caller owns the stack, where 203.0.113.30 of a customer sent two attacks on
 * two days and an IPv6 address without a customer sent one. By keyboard alone a viewer opens the first one, reads the
 * text, saves the CSV and gets back to the list. On a phone the list and the details must fit.
 */
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { chromium, type Page } from "playwright"

const timeout = 15_000
const ADDRESS = "203.0.113.30"
const OTHER = "2001:db8:1234:5678:9abc:def0:1234:5678"
const { PREFIXD_SMOKE_URL: origin, PREFIXD_SMOKE_USERNAME: username, PREFIXD_SMOKE_PASSWORD: password } = process.env
assert(origin && username && password, "PREFIXD_SMOKE_URL, PREFIXD_SMOKE_USERNAME and PREFIXD_SMOKE_PASSWORD are required")

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })

async function open(width: number, height: number) {
  const context = await browser.newContext({ viewport: { width, height }, reducedMotion: "reduce", serviceWorkers: "block" })
  context.setDefaultTimeout(timeout)
  const login = await context.request.post(`${origin}/api/prefixd/v1/auth/login`, { data: { username, password } })
  assert.equal(login.status(), 200, "login failed")

  return context.newPage()
}

const itemOf = (page: Page, address: string) => page.getByRole("listitem").filter({ hasText: address })
const focused = (page: Page) => page.locator(":focus")

try {
  const page = await open(1440, 900)
  await page.goto(`${origin}/events`)
  await page.getByRole("navigation", { name: "History" }).getByRole("link", { name: "Outgoing attacks" }).focus()
  await page.keyboard.press("Enter")
  await page.getByRole("heading", { level: 1, name: "Outgoing attacks" }).waitFor()
  await itemOf(page, ADDRESS).getByText("Attacks: 2 attacks on 2 days").waitFor()
  await itemOf(page, OTHER).getByText("No customer recorded").filter({ visible: true }).last().waitFor()
  assert.deepEqual(await page.locator("[data-item]").allTextContents(), [`${ADDRESS}, Example Customer, 2 attacks on 2 days`, `${OTHER}, No customer recorded, 1 attack`], "the order of the controller")

  await page.keyboard.press("j")
  const details = page.getByRole("complementary", { name: "Details" })
  await details.getByText("Example Customer · 2 attacks on 2 days").waitFor()
  const button = details.getByRole("button", { name: "Text for the customer" })
  await button.focus()
  await page.keyboard.press("Enter")
  const dialog = page.getByRole("dialog", { name: "Text for the customer" })
  const text = await dialog.locator("pre").innerText()
  assert.match(text, new RegExp(`the address ${ADDRESS.replaceAll(".", String.raw`\.`)} sent what looks like attack traffic to other networks 2 times, on 2 different days`))
  assert.doesNotMatch(text, /Example Customer|fastnetmon|browser-smoke|2001:db8/)
  await page.keyboard.press("Escape")
  await dialog.waitFor({ state: "hidden" })
  await button.and(focused(page)).waitFor()

  await page.keyboard.press("Tab")
  await details.getByRole("button", { name: "CSV" }).and(focused(page)).waitFor()
  const [download] = await Promise.all([page.waitForEvent("download"), page.keyboard.press("Enter")])
  assert.equal(download.suggestedFilename(), `outgoing-${ADDRESS}.csv`)
  const lines = (await readFile(await download.path(), "utf8")).split("\n")
  assert.equal(lines.length, 3)
  for (const line of lines.slice(1)) assert.match(line, /^"203\.0\.113\.30","[^"]+Z","[^"]+Z","[^"]+Z","[^"]+Z","udp_flood","100000000","200000","1"$/)

  await page.keyboard.press("Escape")
  await details.waitFor({ state: "hidden" })
  await itemOf(page, ADDRESS).getByRole("button").and(focused(page)).waitFor()

  const phone = await open(390, 844)
  await phone.goto(`${origin}/outgoing-attacks`)
  await itemOf(phone, ADDRESS).getByText("Attacks: 2 attacks on 2 days").waitFor()
  await itemOf(phone, OTHER).locator("time").waitFor()
  const fits = () => phone.evaluate(() => [...document.querySelectorAll("html, [data-panel] .overflow-y-auto")].every((element) => element.scrollWidth <= element.clientWidth))
  assert(await fits(), "the list must not scroll sideways")
  await itemOf(phone, OTHER).getByRole("button").click()
  await phone.getByRole("dialog").getByText("Times in UTC").waitFor()
  assert(await fits(), "the details must not scroll sideways")

  // The dialog stands above the sheet: Escape closes only the dialog.
  const opener = phone.getByRole("button", { name: "Text for the customer" })
  await opener.click()
  const above = phone.getByRole("dialog", { name: "Text for the customer" })
  await above.waitFor()
  await phone.keyboard.press("Escape")
  await above.waitFor({ state: "hidden" })
  await opener.and(focused(phone)).waitFor()

  await phone.setViewportSize({ width: 320, height: 844 })
  await phone.evaluate(() => { document.documentElement.style.fontSize = "200%" })
  const reach = await opener.evaluate((element) => element.getBoundingClientRect().right - (element.parentElement ?? element).getBoundingClientRect().right)
  assert(reach <= 1, "the button must stay in the details with text at 200%")
  await phone.goto(`${origin}/outgoing-attacks`)
  await phone.getByRole("combobox", { name: "History" }).waitFor()
} finally {
  await browser.close()
}
