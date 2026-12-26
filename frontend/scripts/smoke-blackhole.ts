/**
 * Run from frontend with Bun: bun scripts/smoke-blackhole.ts
 * Required environment: PREFIXD_SMOKE_URL (origin), PREFIXD_SMOKE_USERNAME (an admin), PREFIXD_SMOKE_PASSWORD.
 * Uses installed system Chrome. The caller owns the stack, where transit-a has an IPv4 test and transit-b has none, and
 * no session leads to either. By keyboard alone an Admin creates a blackhole at transit-b and reads its state. On a phone
 * with large text they add transit-a and a later end, while somebody else changes the rule.
 */
import assert from "node:assert/strict"
import { chromium, type Page } from "playwright"

const timeout = 15_000
const ADDRESS = "203.0.113.20"
const { PREFIXD_SMOKE_URL: origin, PREFIXD_SMOKE_USERNAME: username, PREFIXD_SMOKE_PASSWORD: password } = process.env
assert(origin && username && password, "PREFIXD_SMOKE_URL, PREFIXD_SMOKE_USERNAME and PREFIXD_SMOKE_PASSWORD are required")
const api = `${origin}/api/prefixd/v1`

const browser = await chromium.launch({ channel: "chrome", headless: true, timeout })

async function open(width: number, height: number) {
  const context = await browser.newContext({ viewport: { width, height }, reducedMotion: "reduce", serviceWorkers: "block" })
  context.setDefaultTimeout(timeout)
  const login = await context.request.post(`${api}/auth/login`, { data: { username, password } })
  assert.equal(login.status(), 200, "login failed")

  return context.newPage()
}

interface Rule { updated_at: string; expires_at: string; upstreams: { name: string; selected: boolean; state: string }[] }

async function read(page: Page, id: string): Promise<Rule> {
  const answer = await page.request.get(`${api}/mitigations/${id}`)
  assert.equal(answer.status(), 200)

  return await answer.json() as Rule
}

/** Tab until the control has the focus, so that nothing needs a mouse. */
async function tabTo(page: Page, name: RegExp) {
  for (let step = 0; step < 40; step++) {
    const label = await page.evaluate(() => {
      const element = document.activeElement
      const named = element instanceof HTMLElement ? element.closest("label") ?? (element.id ? document.querySelector(`label[for="${CSS.escape(element.id)}"]`) : null) ?? element : null

      return named?.textContent ?? ""
    })
    if (name.test(label)) return
    await page.keyboard.press("Tab")
  }
  assert.fail(`no control ${name} can be reached with Tab`)
}

const sent: string[] = []

try {
  const page = await open(1440, 900)
  const config = await page.request.get(`${api}/config/settings`)
  assert.equal(config.status(), 200)
  const { settings } = await config.json() as { settings: { blackhole: { warning?: string } } }
  page.on("request", (request) => { if (request.method() === "POST" && request.url().includes("/v1/mitigations")) sent.push(request.url().replace(/.*\/v1/, "")) })
  await page.goto(`${origin}/mitigations`)
  await page.getByRole("button", { name: "Add by hand" }).focus()
  await page.keyboard.press("Enter")
  await page.getByRole("menuitem", { name: /^Blackhole an address/ }).focus()
  await page.keyboard.press("Enter")
  const dialog = page.getByRole("dialog")
  await dialog.getByRole("group", { name: "Transit providers" }).waitFor()
  await page.keyboard.type(ADDRESS)
  await tabTo(page, /^transit-b was never tested with IPv4/)
  await page.keyboard.press("Space")
  await tabTo(page, /^10 minutes/)
  await page.keyboard.press("Space")
  await tabTo(page, /^Reason/)
  await page.keyboard.type("browser check")
  await page.keyboard.press("Enter")

  await dialog.getByText(new RegExp(`^${ADDRESS.replaceAll(".", String.raw`\.`)} will be unreachable from everywhere for traffic through transit-b, until .+ \\(10 minutes\\)\\.$`)).waitFor()
  if (settings.blackhole.warning) {
    await dialog.getByText(settings.blackhole.warning, { exact: true }).waitFor()
  } else {
    assert.doesNotMatch(await dialog.innerText(), /global routing table/)
  }
  assert.equal(sent.length, 0, "nothing is sent before the confirmation")
  await tabTo(page, /^Use transit-b without a test/)
  await page.keyboard.press("Space")
  await tabTo(page, /^Type the address again/)
  await page.keyboard.type(ADDRESS)
  await page.keyboard.press("Enter")
  await page.waitForURL(/\/mitigations\/[0-9a-f-]{36}$/)
  const id = page.url().split("/").at(-1) ?? ""
  assert.deepEqual(sent, ["/mitigations"], "one request creates it")

  const state = page.getByRole("region", { name: "Transit providers" })
  await state.getByText("Unknown").waitFor()
  await state.getByText("Not selected").waitFor()
  assert.doesNotMatch(await state.innerText(), /dropped|blocked|active/i)
  assert.deepEqual((await read(page, id)).upstreams.map(({ name, selected }) => [name, selected]), [["transit-a", false], ["transit-b", true]])

  const phone = await open(390, 844)
  await phone.goto(`${origin}/mitigations/${id}`)
  await phone.getByRole("button", { name: "Change", exact: true }).click()
  const change = phone.getByRole("dialog")
  await change.getByRole("checkbox", { name: /^transit-a/ }).click()
  await change.getByRole("radio", { name: "30 minutes" }).check()
  await change.getByLabel("Reason").fill("still full")
  // With text at 200% the dialog still fits a narrow phone.
  await phone.setViewportSize({ width: 320, height: 700 })
  await phone.evaluate(() => { document.documentElement.style.fontSize = "200%" })
  const fits = () => change.evaluate((element) => element.scrollWidth <= element.clientWidth)
  assert(await fits(), "the first step must not scroll sideways")
  await change.getByRole("button", { name: "Continue" }).click()
  await change.getByText(/through transit-b and transit-a/).waitFor()
  assert(await fits(), "the confirmation must not scroll sideways")

  // Somebody else is faster.
  const first = await read(phone, id)
  const other = await phone.request.post(`${api}/mitigations/${id}/upstreams`, { data: { upstreams: [], ttl_seconds: 1200, expected_updated_at: first.updated_at, reason: "faster" } })
  assert.equal(other.status(), 200)
  await change.getByRole("button", { name: "Save change" }).click()
  await change.getByText(/^The rule was changed since you opened this\. Nothing of yours was saved\./).waitFor()
  const between = await read(phone, id)
  assert.equal(between.upstreams.find(({ name }) => name === "transit-a")?.selected, false, "a refused change must not be sent again by itself")
  assert.equal(await change.getByLabel("Reason").inputValue(), "still full")
  await change.getByRole("button", { name: "Continue" }).click()
  let changes = 0
  phone.on("request", (request) => { if (request.method() === "POST" && request.url().endsWith("/upstreams")) changes++ })
  // Both clicks of a double click before the button can show that it is disabled.
  await change.getByRole("button", { name: "Save change" }).evaluate((button: HTMLButtonElement) => { button.click(); button.click() })
  await change.waitFor({ state: "hidden" })
  assert.equal(changes, 1, "a double click must send one request")
  const saved = await read(phone, id)
  assert.deepEqual(saved.upstreams.map(({ name, selected }) => [name, selected]), [["transit-a", true], ["transit-b", true]])
  assert(Date.parse(saved.expires_at) > Date.parse(between.expires_at), "the end is later")

  await page.goto(`${origin}/mitigations`)
  await page.getByText("2 providers: unknown").filter({ visible: true }).waitFor()

  // The attack can go on where the detector does not see it.
  for (const path of ["/", "/?view=live", "/?view=live&wall=1"]) {
    await page.goto(`${origin}${path}`)
    await page.getByText(`${ADDRESS} has a blackhole at transit providers. The attack can still go on.`).waitFor()
  }

  const over = await page.request.post(`${api}/mitigations/${id}/withdraw`, { data: { reason: "browser check over" } })
  assert.equal(over.status(), 200)
  await page.goto(`${origin}/mitigations/${id}`)
  await page.getByText(/^prefixd confirms a withdrawal only at its own speaker\./).waitFor()
  assert.equal(await page.getByRole("button", { name: "Change", exact: true }).count(), 0)
} finally {
  await browser.close()
}
