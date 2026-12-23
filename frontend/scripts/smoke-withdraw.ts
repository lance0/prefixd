/**
 * Run from frontend with Bun: bun scripts/smoke-withdraw.ts
 * Required environment: PREFIXD_SMOKE_URL (literal loopback HTTP origin),
 * PREFIXD_SMOKE_USERNAME, PREFIXD_SMOKE_PASSWORD, PREFIXD_SMOKE_MITIGATION_ID,
 * PREFIXD_SMOKE_KEYBOARD_MITIGATION_ID, PREFIXD_SMOKE_OUTPUT_DIR (new directory),
 * PREFIXD_SMOKE_UI_SOURCE (UI revision and whether candidate-local or published).
 * Uses installed system Chrome. The caller owns the isolated stack, account,
 * active fixtures, and cleanup. This withdraws the first fixture once and
 * exercises search, extend and withdrawal of the second by keyboard alone; it
 * never creates or retries a mitigation.
 */
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { createHash, randomUUID } from "node:crypto"
import { mkdir, readFile, writeFile } from "node:fs/promises"
import { resolve } from "node:path"
import { chromium, type Browser, type BrowserContext, type Page } from "playwright"
import type { AuditDetails, AuditResponse, Mitigation } from "../lib/api"

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const timeout = 15_000
let stage = "validate inputs"
let outputDir: string | undefined
let browser: Browser | undefined
let context: BrowserContext | undefined
let page: Page | undefined
let releaseResponse = () => {}

/** The run record written to receipt.json, filled in as each stage completes. */
interface SmokeReceipt {
  started_at: string
  origin?: string
  mitigation_id?: string
  ui_source_supplied_by_caller?: string
  script_revision?: string
  script_sha256?: string
  reason?: string
  browser_version?: string
  anonymous_audit_status?: number
  operator?: { username: string; role: string }
  withdraw_http_status?: number
  pending_dialog_verified?: boolean
  operation_id?: string
  keyboard_rule_opened?: boolean
  keyboard_escape_returned_row?: boolean
  keyboard_extend_audit_id?: string
  keyboard_withdraw_audit_id?: string
  status?: "passed" | "failed"
  failed_stage?: string
  error_name?: string
  assertion_code?: string
  assertion_message?: string
  finished_at?: string
}

const receipt: SmokeReceipt = { started_at: new Date().toISOString() }

function required(name: string): string {
  const value = process.env[`PREFIXD_SMOKE_${name}`]
  assert(value, `PREFIXD_SMOKE_${name} is required`)

  return value
}

async function save<T>(name: string, value: T) {
  assert(outputDir)
  await writeFile(resolve(outputDir, name), JSON.stringify(value, null, 2) + "\n", { mode: 0o600 })
}

async function run() {
  const suppliedUrl = required("URL")
  // Require the literal form: URL normalization must not admit remote hostnames.
  assert(/^http:\/\/(127\.0\.0\.1|\[::1\])(?::[0-9]+)?\/?$/.test(suppliedUrl))
  const origin = new URL(suppliedUrl).origin
  const username = required("USERNAME")
  const password = required("PASSWORD")
  const mitigationId = required("MITIGATION_ID").toLowerCase()
  assert(uuid.test(mitigationId), "mitigation ID must be a UUID")
  const keyboardMitigationId = required("KEYBOARD_MITIGATION_ID").toLowerCase()
  assert(uuid.test(keyboardMitigationId), "keyboard mitigation ID must be a UUID")
  assert.notEqual(keyboardMitigationId, mitigationId, "fixtures must differ")
  const requestedDir = resolve(required("OUTPUT_DIR"))
  const uiSource = required("UI_SOURCE")
  await mkdir(requestedDir, { mode: 0o700 }) // Fail if receipts already exist.
  outputDir = requestedDir
  Object.assign(receipt, {
    origin, mitigation_id: mitigationId, ui_source_supplied_by_caller: uiSource,
    script_revision: execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
    script_sha256: createHash("sha256").update(await readFile(new URL(import.meta.url))).digest("hex"),
  })
  const api = `${origin}/api/prefixd/v1`
  const detailPath = `/mitigations/${mitigationId}`
  const withdrawUrl = `${api}${detailPath}/withdraw`
  const reason = `browser-smoke-${randomUUID()}`
  receipt.reason = reason

  stage = "launch Chrome"
  browser = await chromium.launch({ channel: "chrome", headless: true, timeout })
  receipt.browser_version = browser.version()
  context = await browser.newContext({ viewport: { width: 1440, height: 1080 }, serviceWorkers: "block" })
  context.setDefaultTimeout(timeout)
  context.setDefaultNavigationTimeout(timeout)
  page = await context.newPage()
  const ui: Page = page
  const request = context.request

  async function read<T>(path: string): Promise<T> {
    const response = await request.get(`${api}${path}`, { timeout, maxRedirects: 0 })
    assert.equal(response.status(), 200, `GET ${path} failed`)

    // SAFETY: T is the documented response type; callers assert every field they rely on.
    return response.json() as Promise<T>
  }

  async function activeFixture() {
    const mitigation = await read<Mitigation>(detailPath)
    assert.equal(mitigation.mitigation_id, mitigationId)
    assert.equal(mitigation.status, "active")
    assert(Date.parse(mitigation.expires_at) > Date.now(), "fixture already expired")

    return mitigation
  }

  stage = "prove credentials boundary"
  assert.equal((await read<{ auth_mode: string }>("/health")).auth_mode, "credentials")
  const anonymousAudit = await request.get(`${api}/audit`, { timeout, maxRedirects: 0 })
  assert.equal(anonymousAudit.status(), 401)
  await page.goto(`${origin}${detailPath}`)
  await page.waitForURL((url) => url.origin === origin && url.pathname === "/login")
  receipt.anonymous_audit_status = anonymousAudit.status()

  stage = "log in through browser"
  await page.getByLabel("Username", { exact: true }).fill(username)
  await page.getByLabel("Password", { exact: true }).fill(password)

  const [login] = await Promise.all([
    page.waitForResponse((response) => response.url() === `${api}/auth/login` && response.request().method() === "POST"),
    page.getByRole("button", { name: "Sign in", exact: true }).click(),
  ])

  assert.equal(login.status(), 200)
  await page.waitForURL((url) => url.origin === origin && url.pathname === "/")
  const operator = await read<{ username: string; role: string }>("/auth/me")
  assert.equal(operator.username, username)
  assert(["admin", "operator"].includes(operator.role), "fixture account cannot withdraw")
  receipt.operator = { username: operator.username, role: operator.role }
  await page.getByRole("main").waitFor()
  await page.screenshot({ path: resolve(outputDir, "overview.png"), fullPage: true })

  stage = "verify active fixture"
  const fixture = await activeFixture()
  await page.goto(`${origin}${detailPath}`)
  const main = page.getByRole("main")
  await main.locator(`a[href="/ip-history?ip=${encodeURIComponent(fixture.victim_ip)}"]`).waitFor()
  await main.getByText("Ends", { exact: true }).first().waitFor()
  const withdraw = main.getByRole("button", { name: "Withdraw", exact: true })
  assert(await withdraw.isEnabled())
  await save("active.json", {
    mitigation_id: fixture.mitigation_id, status: fixture.status,
    victim_ip: fixture.victim_ip, expires_at: fixture.expires_at,
  })
  await page.screenshot({ path: resolve(outputDir, "active.png"), fullPage: true })
  await withdraw.click()
  const dialog = page.getByRole("alertdialog", { name: `Withdraw the rule for ${fixture.victim_ip}?`, exact: true })
  await dialog.waitFor()
  await dialog.getByLabel("Withdrawal reason", { exact: true }).fill(reason)
  await activeFixture()

  // Forward the real request once. Hold its real response until the pending UI
  // has been observed, then deliver it unchanged. No fabricated response body.
  stage = "withdraw and verify pending dialog"
  const release = new Promise<void>((resolve) => { releaseResponse = resolve })
  const arrived = Promise.withResolvers<void>()

  // Attach a handler immediately so a network failure cannot become unhandled.
  void arrived.promise.catch(() => {})
  await page.route(withdrawUrl, async (route) => {
    try {
      assert.equal(route.request().method(), "POST")
      const response = await route.fetch({ timeout, maxRedirects: 0, maxRetries: 0 })
      receipt.withdraw_http_status = response.status()
      arrived.resolve()
      await release
      await route.fulfill({ response })
    } catch (error) {
      arrived.reject(error)
      await route.abort().catch(() => {})
    }
  }, { times: 1 })
  const responsePromise = page.waitForResponse((response) => response.url() === withdrawUrl && response.request().method() === "POST")
  void responsePromise.catch(() => {})
  await dialog.getByRole("button", { name: "Withdraw rule", exact: true }).click()
  await arrived.promise
  // Base UI keeps the popup visible with data-closed during its exit animation.
  const openDialog = dialog.and(page.locator("[data-open]:not([data-closed])"))
  assert(await openDialog.isVisible(), "pending dialog must remain open")
  const pending = dialog.getByRole("button", { name: "Withdrawing…", exact: true })
  await pending.waitFor()
  assert(await pending.isDisabled(), "pending confirmation must be disabled")
  assert(await dialog.getByRole("button", { name: "Keep rule", exact: true }).isDisabled())
  await page.screenshot({ path: resolve(outputDir, "pending.png"), fullPage: true })
  receipt.pending_dialog_verified = true
  releaseResponse()
  const response = await responsePromise
  assert.equal(response.status(), 200, "withdrawal did not complete")
  // SAFETY: only mitigation_id and status are read, and both are asserted below.
  const result = await response.json() as Mitigation
  assert.equal(result.mitigation_id, mitigationId)
  assert.equal(result.status, "withdrawn")
  await dialog.waitFor({ state: "hidden" })
  await main.getByText(/^This rule has ended/).waitFor()
  await page.screenshot({ path: resolve(outputDir, "withdrawn.png"), fullPage: true })

  stage = "verify persisted withdrawal and audit"
  const persisted = await read<Mitigation>(detailPath)
  assert.equal(persisted.mitigation_id, mitigationId)
  assert.equal(persisted.status, "withdrawn")
  const audit = await read<AuditResponse>("/audit?limit=200")
  const matches = audit.entries.filter((entry) => entry.action === "withdraw" && entry.target_type === "mitigation" && entry.target_id === mitigationId)
  assert.equal(matches.length, 1, "expected one persisted withdrawal audit row")
  const entry = matches[0]
  assert.equal(entry.actor_type, "operator")
  assert.equal(entry.actor_id, username)
  assert.equal(entry.details.reason, `${username}: ${reason}`)
  assert.ok(entry.details.operation_id, "a requested withdrawal must have an operation ID")
  assert.match(entry.details.operation_id, uuid)
  await save("audit.json", {
    audit_id: entry.audit_id, timestamp: entry.timestamp, actor_type: entry.actor_type,
    actor_id: entry.actor_id, action: entry.action, target_type: entry.target_type,
    target_id: entry.target_id,
    details: { reason: entry.details.reason, operation_id: entry.details.operation_id },
  })

  stage = "verify rendered audit row"
  await page.goto(`${origin}/audit-log`)
  await main.getByRole("searchbox", { name: "Search changes" }).fill(mitigationId)
  await page.waitForURL((url) => url.searchParams.get("q") === mitigationId)
  await main.getByText(/^(Only this one|All \d+ changes that match)\.$/).waitFor()
  const row = main.locator("tbody tr").filter({ has: page.getByRole("button", { name: /^Rule withdrawn\b/ }) })
  await row.waitFor()
  assert.equal(await row.count(), 1)
  await row.getByText(username, { exact: true }).filter({ visible: true }).waitFor()
  await row.getByRole("button", { name: /^Rule withdrawn\b/ }).click()
  const panel = page.getByRole("complementary", { name: "Details" })
  await panel.locator(`a[href="${detailPath}"]`).waitFor()
  const details = panel.locator("pre")
  await details.waitFor()
  // SAFETY: the audit log renders entry.details as JSON; both fields read are asserted below.
  const rendered = JSON.parse(await details.innerText()) as AuditDetails
  assert.equal(rendered.reason, entry.details.reason)
  assert.equal(rendered.operation_id, entry.details.operation_id)
  await page.screenshot({ path: resolve(outputDir, "audit.png"), fullPage: true })
  receipt.operation_id = entry.details.operation_id

  async function focused() {
    return ui.evaluate(() => {
      const element = document.activeElement

      if (!(element instanceof HTMLElement)) return null

      const box = element.getBoundingClientRect()
      const style = getComputedStyle(element)
      const label = (element.getAttribute("aria-label") ?? element.textContent ?? "").replaceAll(/\s+/g, " ").trim().slice(0, 120)
      const visible = element.checkVisibility({ visibilityProperty: true }) && box.width > 0 && box.height > 0
        && box.bottom > 0 && box.right > 0 && box.top < window.innerHeight && box.left < window.innerWidth
      const outlined = element.matches(":focus-visible")
        && ((style.outlineStyle !== "none" && Number.parseFloat(style.outlineWidth) > 0) || style.boxShadow !== "none")
      const x = Math.min(window.innerWidth - 1, Math.max(0, box.left + box.width / 2))
      const y = Math.min(window.innerHeight - 1, Math.max(0, box.top + box.height / 2))
      const hit = document.elementFromPoint(x, y)
      const uncovered = hit === null || hit === element || element.contains(hit) || hit.contains(element)
      const inDialog = element.closest('[role="dialog"], [role="alertdialog"]') !== null

      return { tag: element.tagName, id: element.id, dataItem: element.getAttribute("data-item"), label, visible, outlined, uncovered, inDialog }
    })
  }

  async function assertFocus(reason: string) {
    const focus = await focused()
    assert(focus, `${reason}: focus is on the document, not a control`)
    assert(focus.visible, `${reason}: ${focus.tag} "${focus.label}" is not visible in the window`)
    assert(focus.uncovered, `${reason}: ${focus.tag} "${focus.label}" is covered`)
    assert(focus.outlined, `${reason}: no visible focus indicator on ${focus.tag} "${focus.label}"`)

    return focus
  }

  async function tabUntil(reason: string, matches: (focus: NonNullable<Awaited<ReturnType<typeof focused>>>) => boolean, key: "Tab" | "Shift+Tab" = "Tab") {
    for (let step = 0; step < 120; step += 1) {
      await ui.keyboard.press(key)
      const focus = await assertFocus(`${reason} (after ${step + 1} ${key})`)
      if (matches(focus)) return focus
    }

    throw new Error(`${reason}: target control was not reached by ${key}`)
  }

  stage = "keyboard search closes back to the Rules row"
  const keyboardMitigation = await read<Mitigation>(`/mitigations/${keyboardMitigationId}`)
  await ui.keyboard.press("g")
  await ui.keyboard.press("m")
  await ui.waitForURL((url) => url.origin === origin && url.pathname === "/mitigations")
  await ui.locator('[role="region"][aria-label="Active rules"] table').waitFor()
  const rowFocus = await tabUntil("a Rules row", (focus) => focus.tag === "BUTTON" && focus.dataItem === keyboardMitigationId)
  assert(rowFocus.label.includes(keyboardMitigation.victim_ip))
  await ui.keyboard.press("Control+k")
  const escapeSearch = ui.getByRole("dialog", { name: "Search", exact: true })
  await escapeSearch.waitFor()
  await ui.waitForFunction(() => document.activeElement !== null && document.activeElement.closest('[role="dialog"]') !== null)
  await assertFocus("search opened on the Rules row")
  await ui.keyboard.press("Escape")
  await escapeSearch.waitFor({ state: "hidden" })
  await ui.waitForFunction((id) => document.activeElement?.getAttribute("data-item") === id, keyboardMitigationId)
  const returnedFocus = await assertFocus("after closing search with Escape")
  assert.equal(returnedFocus.dataItem, keyboardMitigationId)
  assert(returnedFocus.label.includes(keyboardMitigation.victim_ip), "focus did not return to the Rules row")
  receipt.keyboard_escape_returned_row = true

  stage = "keyboard search and open rule"
  assert.equal(keyboardMitigation.mitigation_id, keyboardMitigationId)
  assert.equal(keyboardMitigation.status, "active")
  await ui.keyboard.press("Control+k")
  const searchDialog = ui.getByRole("dialog", { name: "Search", exact: true })
  await searchDialog.waitFor()
  await ui.waitForFunction(() => document.activeElement !== null && document.activeElement.closest('[role="dialog"]') !== null)
  const searchFocus = await assertFocus("search opened")
  assert.equal(searchFocus.tag, "INPUT")
  assert.equal(searchFocus.inDialog, true)
  await ui.keyboard.type(keyboardMitigation.mitigation_id.slice(0, 13))
  const ruleOption = searchDialog.getByRole("option").filter({ hasText: keyboardMitigation.victim_ip })
  await ruleOption.first().waitFor()
  const highlightedRule = searchDialog.locator('[role="option"][data-highlighted]').filter({ hasText: keyboardMitigation.victim_ip })

  for (let step = 0; step < 12 && await highlightedRule.count() === 0; step += 1) await ui.keyboard.press("ArrowDown")
  assert(await highlightedRule.count() > 0, "the rule was not highlighted in search")
  await ui.keyboard.press("Enter")
  await ui.waitForURL((url) => url.origin === origin && url.pathname === `/mitigations/${keyboardMitigationId}`)
  await ui.locator("main h1").filter({ hasText: keyboardMitigation.victim_ip }).waitFor()
  await ui.waitForFunction(() => document.activeElement !== null && document.activeElement !== document.body && document.activeElement.closest('[role="dialog"]') === null)
  const openedFocus = await assertFocus("after opening the rule from search")
  assert(openedFocus.label.includes("Search"), "focus did not return to the search button")
  receipt.keyboard_rule_opened = true

  stage = "keyboard extend rule"
  const extendReason = `browser-keyboard-extend-${randomUUID()}`
  const beforeExtend = await read<Mitigation>(`/mitigations/${keyboardMitigationId}`)
  assert.equal(beforeExtend.status, "active")
  await tabUntil("extend trigger", (focus) => focus.tag === "BUTTON" && focus.label.includes("Extend lifetime"))
  await ui.keyboard.press("Enter")
  const extendDialog = ui.getByRole("dialog", { name: "Extend lifetime", exact: true })
  await extendDialog.waitFor()
  await ui.waitForFunction(() => document.activeElement !== null && document.activeElement.closest('[role="dialog"]') !== null)
  await assertFocus("extend dialog opened")
  const ttlFocus = await tabUntil("extend lifetime field", (focus) => focus.tag === "INPUT" && focus.id === "extension-ttl")
  assert.equal(ttlFocus.inDialog, true)
  await ui.keyboard.press("Control+a")
  await ui.keyboard.type("1200")
  const reasonFocus = await tabUntil("extension reason field", (focus) => focus.tag === "TEXTAREA" && focus.id === "extension-reason")
  assert.equal(reasonFocus.inDialog, true)
  await ui.keyboard.type(extendReason)
  await tabUntil("extend submit", (focus) => focus.tag === "BUTTON" && focus.label === "Extend")
  const extendResponsePromise = ui.waitForResponse((response) => response.url() === `${api}/mitigations/${keyboardMitigationId}/extend` && response.request().method() === "POST")
  await ui.keyboard.press("Enter")
  const extendResponse = await extendResponsePromise
  assert.equal(extendResponse.status(), 200, "extension did not complete")
  const extendResult = await extendResponse.json() as { extended: boolean; previous_expires_at: string; mitigation: Mitigation }
  assert.equal(extendResult.extended, true)
  await extendDialog.waitFor({ state: "hidden" })
  await ui.waitForFunction(() => document.activeElement?.textContent?.includes("Extend lifetime") === true)
  const afterExtendFocus = await assertFocus("after extend dialog closed")
  assert(afterExtendFocus.label.includes("Extend lifetime"), "focus did not return to the Extend lifetime button")
  const extended = await read<Mitigation>(`/mitigations/${keyboardMitigationId}`)
  assert.equal(extended.status, "active")
  assert(Date.parse(extended.expires_at) > Date.parse(beforeExtend.expires_at), "extension did not move the end later")
  assert.equal(Date.parse(extended.expires_at), Date.parse(extendResult.mitigation.expires_at))
  assert.equal(Date.parse(extended.expires_at) - Date.parse(extended.updated_at), 1200_000, "saved rule expiry is not 1200 s after its update")
  const afterExtendAudit = await read<AuditResponse>("/audit?limit=200")
  const extendEntries = afterExtendAudit.entries.filter((item) => item.action === "extend" && item.target_type === "mitigation" && item.target_id === keyboardMitigationId)
  assert.equal(extendEntries.length, 1, "expected one persisted extension audit row")
  assert.equal(extendEntries[0].actor_type, "operator")
  assert.equal(extendEntries[0].actor_id, username)
  assert.equal(extendEntries[0].details.reason, extendReason)
  assert.equal(extendEntries[0].details.ttl_seconds, 1200)
  receipt.keyboard_extend_audit_id = extendEntries[0].audit_id

  stage = "keyboard withdraw rule"
  const withdrawByKeyboardReason = `browser-keyboard-withdraw-${randomUUID()}`
  const withdrawFocus = await tabUntil("withdraw trigger", (focus) => focus.tag === "BUTTON" && focus.label.startsWith("Withdraw"), "Shift+Tab")
  assert.equal(withdrawFocus.inDialog, false)
  await ui.keyboard.press("Enter")
  const withdrawDialog = ui.getByRole("alertdialog", { name: `Withdraw the rule for ${keyboardMitigation.victim_ip}?`, exact: true })
  await withdrawDialog.waitFor()
  await ui.waitForFunction(() => document.activeElement !== null && document.activeElement.closest('[role="alertdialog"]') !== null)
  const withdrawInitial = await assertFocus("withdraw dialog opened")
  assert.equal(withdrawInitial.tag, "INPUT")
  await ui.keyboard.type(withdrawByKeyboardReason)
  await tabUntil("withdraw confirm", (focus) => focus.tag === "BUTTON" && focus.label === "Withdraw rule")
  const withdrawResponsePromise = ui.waitForResponse((response) => response.url() === `${api}/mitigations/${keyboardMitigationId}/withdraw` && response.request().method() === "POST")
  await ui.keyboard.press("Enter")
  const withdrawResponse = await withdrawResponsePromise
  assert.equal(withdrawResponse.status(), 200, "keyboard withdrawal did not complete")
  await withdrawDialog.waitFor({ state: "hidden" })
  await ui.getByRole("main").getByText(/^This rule has ended/).waitFor()
  await ui.waitForFunction(() => document.activeElement !== null && document.activeElement !== document.body)
  const afterWithdrawFocus = await assertFocus("after withdraw dialog closed")
  assert(afterWithdrawFocus.label.includes(keyboardMitigation.victim_ip), "focus did not return to the rule heading")
  const withdrawnByKeyboard = await read<Mitigation>(`/mitigations/${keyboardMitigationId}`)
  assert.equal(withdrawnByKeyboard.status, "withdrawn")
  const afterWithdrawAudit = await read<AuditResponse>("/audit?limit=200")
  const withdrawEntries = afterWithdrawAudit.entries.filter((item) => item.action === "withdraw" && item.target_type === "mitigation" && item.target_id === keyboardMitigationId)
  assert.equal(withdrawEntries.length, 1, "expected one persisted keyboard withdrawal audit row")
  assert.equal(withdrawEntries[0].actor_id, username)
  assert.equal(withdrawEntries[0].details.reason, `${username}: ${withdrawByKeyboardReason}`)
  receipt.keyboard_withdraw_audit_id = withdrawEntries[0].audit_id
}

let deadline: ReturnType<typeof setTimeout> | undefined

try {
  await Promise.race([
    run(),
    new Promise<never>((_, reject) => {
      deadline = setTimeout(() => reject(new Error("smoke deadline exceeded")), 120_000)
    }),
  ])
  receipt.status = "passed"
} catch (error) {
  // Do not print Playwright errors: request bodies or filled passwords can be
  // included in diagnostics. Keep a safe stage and mask password screenshots.
  receipt.status = "failed"
  receipt.failed_stage = stage
  receipt.error_name = error instanceof Error ? error.name : "UnknownError"

  if (error instanceof assert.AssertionError) {
    receipt.assertion_code = error.code
    receipt.assertion_message = error.generatedMessage ? "Assertion failed" : error.message
  }

  if (page && outputDir) {
    await page.screenshot({
      path: resolve(outputDir, "failure.png"), fullPage: true, timeout: 5_000,
      mask: [page.locator('input[type="password"]')],
    }).catch(() => {})
  }

  console.error(`Withdrawal browser smoke failed at: ${stage}`)
  process.exitCode = 1
} finally {
  if (deadline) clearTimeout(deadline)
  releaseResponse()
  // Closing also interrupts outstanding operations after the overall deadline.
  await context?.close().catch(() => {})
  await browser?.close().catch(() => {})
  receipt.finished_at = new Date().toISOString()

  if (outputDir) await save("receipt.json", receipt)
}

if (receipt.status === "passed") console.log("Withdrawal browser smoke passed")
