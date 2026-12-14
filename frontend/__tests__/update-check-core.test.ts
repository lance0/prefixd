import { afterEach, describe, expect, it, vi } from "vitest"
import type { JsonValue } from "@/lib/api"
import {
  RELEASE_API_URL,
  UPGRADE_GUIDE_RAW_URL,
  UPGRADE_GUIDE_URL,
  UPDATE_REQUEST_TIMEOUT_MS,
  UPDATE_RESPONSE_MAX_BYTES,
  checkForUpdates,
  compareVersions,
  parseVersion,
  planUpgradeRoute,
} from "@/lib/update-check"

interface FetchCall {
  url: string
  init: RequestInit | undefined
}

function stubFetch(handler: (url: string, init: RequestInit | undefined) => Response | Promise<Response>): FetchCall[] {
  const calls: FetchCall[] = []

  vi.stubGlobal("fetch", (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)

    calls.push({ url, init })

    return Promise.resolve(handler(url, init))
  })

  return calls
}

function jsonResponse(value: JsonValue): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } })
}

function releaseResponse(fields: { tag_name: string; draft?: boolean; prerelease?: boolean }): Response {
  return jsonResponse({ tag_name: fields.tag_name, draft: fields.draft ?? false, prerelease: fields.prerelease ?? false })
}

const GUIDE = [
  "# Upgrading prefixd",
  "",
  "### v0.29.0 → 0.29.1",
  "",
  "Patch notes.",
  "",
  "### v0.28.0 → 0.29.1",
  "",
  "Direct notes.",
].join("\n")

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe("version parsing and comparison", () => {
  it.each(["0.0.0", "0.29.1", "4294967295.4294967295.4294967295"])("accepts canonical %s", (value) => {
    expect(parseVersion(value)).not.toBeNull()
  })

  it.each(["v0.29.1", "0.29", "01.29.1", "0.029.1", "0.29.01", "4294967296.0.0", "0.29.1-rc1", "0.29.1\n"])("rejects non-canonical %j", (value) => {
    expect(parseVersion(value)).toBeNull()
  })

  it("compares components numerically rather than lexically", () => {
    const older = parseVersion("0.29.9")
    const newer = parseVersion("0.29.10")

    if (older === null || newer === null) throw new Error("fixture versions must parse")

    expect(compareVersions(older, newer)).toBe(-1)
    expect(compareVersions(newer, older)).toBe(1)
    expect(compareVersions(newer, newer)).toBe(0)
  })
})

describe("upgrade guide headings", () => {
  it("reads only exact version headings outside fenced code", () => {
    const markdown = [
      "```",
      "### v0.1.0 → 0.2.0",
      "```",
      "~~~",
      "### v0.2.0 → 0.3.0",
      "~~~",
      "### v0.3.0 → 0.4.0",
      "### v0.4.0 -> 0.5.0",
      "### v0.5.0 → v0.6.0",
      "### v0.6.0 → 0.7.0 ",
      "### v0.7.0 → 0.7.1",
      "### v0.8.0 → 0.7.0",
      "## v0.7.1 → 0.7.2",
    ].join("\n")

    for (const [from, to] of [["0.1.0", "0.2.0"], ["0.2.0", "0.3.0"], ["0.4.0", "0.5.0"], ["0.5.0", "0.6.0"], ["0.6.0", "0.7.0"], ["0.7.1", "0.7.2"]]) {
      expect(planUpgradeRoute(from, to, markdown).manualReview).toBe(true)
    }

    expect(planUpgradeRoute("0.3.0", "0.4.0", markdown).manualReview).toBe(false)
    expect(planUpgradeRoute("0.7.0", "0.7.1", markdown).manualReview).toBe(false)
  })

  it("never uses a superseded step, even as an intermediate hop", () => {
    const guide = "### v0.28.0 → 0.29.0\n\nSkip 0.29.0. Use the direct upgrade.\n\n### v0.29.0 → 0.29.1"

    expect(planUpgradeRoute("0.28.0", "0.29.0", guide).manualReview).toBe(true)
    expect(planUpgradeRoute("0.28.0", "0.29.1", guide).manualReview).toBe(true)
    expect(planUpgradeRoute("0.29.0", "0.29.1", guide).manualReview).toBe(false)
  })

  it("prefers the direct documented hop", () => {
    expect(planUpgradeRoute("0.28.0", "0.29.1", GUIDE)).toEqual({
      href: `${UPGRADE_GUIDE_URL}#v0280--0291`,
      firstHop: { from: "0.28.0", to: "0.29.1" },
      moreSteps: false,
      manualReview: false,
    })
  })

  it("starts a multi-step chain with its first documented hop", () => {
    const markdown = ["### v0.29.0 → 0.29.1", "### v0.28.0 → 0.29.0"].join("\n")

    expect(planUpgradeRoute("0.28.0", "0.29.1", markdown)).toEqual({
      href: `${UPGRADE_GUIDE_URL}#v0280--0290`,
      firstHop: { from: "0.28.0", to: "0.29.0" },
      moreSteps: true,
      manualReview: false,
    })
  })

  it("takes the largest first hop that still reaches the latest release", () => {
    const markdown = [
      "### v0.29.0 → 0.29.1",
      "### v0.28.5 → 0.29.1",
      "### v0.28.0 → 0.29.0",
      "### v0.27.0 → 0.28.0",
      "### v0.27.0 → 0.28.5",
    ].join("\n")

    expect(planUpgradeRoute("0.27.0", "0.29.1", markdown)).toEqual({
      href: `${UPGRADE_GUIDE_URL}#v0270--0285`,
      firstHop: { from: "0.27.0", to: "0.28.5" },
      moreSteps: true,
      manualReview: false,
    })
  })

  it("falls back to manual review when no documented path reaches the latest release", () => {
    expect(planUpgradeRoute("0.20.0", "0.29.1", GUIDE)).toEqual({
      href: UPGRADE_GUIDE_URL,
      firstHop: null,
      moreSteps: false,
      manualReview: true,
    })
  })
})

describe("on-demand release check", () => {
  it("reports a newer release with fixed links and the documented first step", async () => {
    const calls = stubFetch((url) => url === RELEASE_API_URL
      ? jsonResponse({
          tag_name: "v0.29.1",
          draft: false,
          prerelease: false,
          html_url: "https://example.invalid/not-trusted",
        })
      : new Response(GUIDE, { status: 200 }))

    const result = await checkForUpdates("0.28.0")

    expect(result).toMatchObject({
      state: "update_available",
      current: "0.28.0",
      latest: "0.29.1",
      releaseNotesUrl: "https://github.com/lance0/prefixd/releases/tag/v0.29.1",
      route: {
        href: `${UPGRADE_GUIDE_URL}#v0280--0291`,
        firstHop: { from: "0.28.0", to: "0.29.1" },
        moreSteps: false,
        manualReview: false,
      },
    })
    expect(calls.map((call) => call.url)).toEqual([RELEASE_API_URL, UPGRADE_GUIDE_RAW_URL])

    for (const call of calls) {
      expect(call.init).toMatchObject({ credentials: "omit", redirect: "error", referrerPolicy: "no-referrer" })
      expect(call.init?.headers).toBeUndefined()
    }
  })

  it("reports the same version without fetching the guide", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))

    const result = await checkForUpdates("0.29.1")

    expect(result).toEqual({
      state: "same_version",
      current: "0.29.1",
      latest: "0.29.1",
      releaseNotesUrl: "https://github.com/lance0/prefixd/releases/tag/v0.29.1",
    })
    expect(calls).toHaveLength(1)
  })

  it("reports a newer controller as ahead without suggesting a downgrade", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))

    const result = await checkForUpdates("0.30.0")

    expect(result).toEqual({
      state: "ahead",
      current: "0.30.0",
      latest: "0.29.1",
      releaseNotesUrl: "https://github.com/lance0/prefixd/releases/tag/v0.29.1",
    })
    expect(calls).toHaveLength(1)
  })

  it("fails invalid controller versions without any request", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))

    const result = await checkForUpdates("dev")

    expect(result.state).toBe("invalid")
    expect(calls).toHaveLength(0)
  })

  it.each([
    ["draft release", { tag_name: "v0.29.1", draft: true, prerelease: false }],
    ["prerelease", { tag_name: "v0.29.1", draft: false, prerelease: true }],
    ["tag without v", { tag_name: "0.29.1", draft: false, prerelease: false }],
    ["non-release tag", { tag_name: "v0.29", draft: false, prerelease: false }],
  ])("rejects a %s", async (_label, payload) => {
    const calls = stubFetch(() => jsonResponse(payload))

    const result = await checkForUpdates("0.29.0")

    expect(result.state).toBe("invalid")
    expect(calls).toHaveLength(1)
  })

  it("rejects malformed release JSON", async () => {
    const calls = stubFetch(() => new Response("not json", { status: 200 }))

    const result = await checkForUpdates("0.29.0")

    expect(result.state).toBe("invalid")

    if (result.state === "invalid") expect(result.message).toMatch(/published stable release/)
    expect(calls).toHaveLength(1)
  })

  it.each([403, 429, 500])("reports HTTP %i without retrying", async (status) => {
    const calls = stubFetch(() => new Response("", { status }))

    const result = await checkForUpdates("0.29.0")

    expect(result.state).toBe("unavailable")

    if (result.state === "unavailable") {
      expect(result.message).toContain(status === 429 ? "rate-limited" : `HTTP ${status}`)
    }

    expect(calls).toHaveLength(1)
  })

  it("reports a refused or failed connection", async () => {
    const calls = stubFetch(() => {
      throw new TypeError("Failed to fetch")
    })

    const result = await checkForUpdates("0.29.0")

    expect(result.state).toBe("unavailable")

    if (result.state === "unavailable") expect(result.message).toMatch(/Could not reach GitHub/)
    expect(calls).toHaveLength(1)
  })

  it("keeps the release result when only the guide cannot be read", async () => {
    const calls = stubFetch((url) => url === RELEASE_API_URL
      ? releaseResponse({ tag_name: "v0.29.1" })
      : new Response("", { status: 500 }))

    const result = await checkForUpdates("0.28.0")

    expect(result).toMatchObject({
      state: "update_available",
      latest: "0.29.1",
      route: { href: UPGRADE_GUIDE_URL, firstHop: null, manualReview: true },
    })
    expect(calls).toHaveLength(2)
  })

  it.each([RELEASE_API_URL, UPGRADE_GUIDE_RAW_URL])("aborts an unfinished malformed response from %s", async (target) => {
    const caller = new AbortController()

    const calls = stubFetch((url) => {
      if (url !== target) return releaseResponse({ tag_name: "v0.29.1" })

      return new Response(new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(Uint8Array.of(0xff))
        },
      }))
    })

    const result = await checkForUpdates("0.28.0", caller.signal)

    if (target === RELEASE_API_URL) {
      expect(result).toMatchObject({ state: "unavailable", message: expect.stringContaining("read its response") })
    } else {
      expect(result).toMatchObject({ state: "update_available", latest: "0.29.1", route: { manualReview: true } })
    }

    expect(calls.find((call) => call.url === target)?.init?.signal?.aborted).toBe(true)
    expect(caller.signal.aborted).toBe(false)
  })

  it("rejects a response larger than 1 MiB", async () => {
    const oversized = new Uint8Array(UPDATE_RESPONSE_MAX_BYTES + 1)

    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(oversized)
        controller.close()
      },
    })

    const calls = stubFetch(() => new Response(body, { status: 200 }))

    const result = await checkForUpdates("0.29.0")

    expect(result.state).toBe("unavailable")

    if (result.state === "unavailable") expect(result.message).toMatch(/1 MiB/)
    expect(calls).toHaveLength(1)
  })

  it("bounds the request to 10 seconds", async () => {
    vi.useFakeTimers()

    const calls = stubFetch((_url, init) => {
      const pending = Promise.withResolvers<Response>()

      init?.signal?.addEventListener("abort", () => pending.reject(new DOMException("aborted", "AbortError")), { once: true })

      return pending.promise
    })

    const pending = checkForUpdates("0.29.0")

    await vi.advanceTimersByTimeAsync(UPDATE_REQUEST_TIMEOUT_MS)

    const result = await pending

    expect(result.state).toBe("unavailable")

    if (result.state === "unavailable") expect(result.message).toMatch(/timed out/)
    expect(calls).toHaveLength(1)
  })

  it("does not start a request when already cancelled", async () => {
    const calls = stubFetch(() => releaseResponse({ tag_name: "v0.29.1" }))
    const controller = new AbortController()

    controller.abort()

    await expect(checkForUpdates("0.29.0", controller.signal)).rejects.toMatchObject({ name: "AbortError" })
    expect(calls).toHaveLength(0)
  })
})
