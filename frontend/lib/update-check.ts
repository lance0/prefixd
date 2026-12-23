import { isRecord, isText, type JsonValue } from "./api"

/** Public, credential-free endpoints. Response data never replaces these addresses. */
export const RELEASE_API_URL = "https://api.github.com/repos/lance0/prefixd/releases/latest"
export const UPGRADE_GUIDE_RAW_URL = "https://raw.githubusercontent.com/lance0/prefixd/main/docs/how-to/upgrading.md"
export const UPGRADE_GUIDE_URL = "https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md"

/** Each public request is bounded to 10 seconds and a 1 MiB response. */
export const UPDATE_REQUEST_TIMEOUT_MS = 10_000
export const UPDATE_RESPONSE_MAX_BYTES = 1024 * 1024

const MAX_VERSION_COMPONENT = 4_294_967_295
const VERSION_PATTERN = /^(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})\.(0|[1-9]\d{0,9})$/
const STEP_PATTERN = /^### v([\d.]+) → ([\d.]+)$/
const OPENING_FENCE_PATTERN = /^(`{3,}|~{3,})/
const CLOSING_FENCE_PATTERN = /^(`{3,}|~{3,})[ \t]*$/

export interface Version {
  major: number
  minor: number
  patch: number
}

export interface UpgradeHop {
  from: string
  to: string
}

export interface UpgradeGuideRoute {
  href: string
  firstHop: UpgradeHop | null
  moreSteps: boolean
  manualReview: boolean
}

export type UpdateCheckResult =
  | {
      state: "update_available"
      current: string
      latest: string
      releaseNotesUrl: string
      route: UpgradeGuideRoute
    }
  | { state: "same_version"; current: string; latest: string; releaseNotesUrl: string }
  | { state: "ahead"; current: string; latest: string; releaseNotesUrl: string }
  | { state: "invalid"; current: string; message: string }
  | { state: "unavailable"; current: string; message: string }

/** Accepts only canonical decimal MAJOR.MINOR.PATCH, without a prefix or leading zeros. */
export function parseVersion(value: string): Version | null {
  const match = VERSION_PATTERN.exec(value)

  if (match === null || match[0] !== value) return null

  const major = Number(match[1])
  const minor = Number(match[2])
  const patch = Number(match[3])

  if (major > MAX_VERSION_COMPONENT || minor > MAX_VERSION_COMPONENT || patch > MAX_VERSION_COMPONENT) return null

  return { major, minor, patch }
}

export function compareVersions(left: Version, right: Version): number {
  return Math.sign(left.major - right.major || left.minor - right.minor || left.patch - right.patch)
}

/**
 * Reads only exact `### vX.Y.Z → X.Y.Z` headings outside fenced code blocks.
 * Older headings with a different arrow or a `v` on the target are deliberately ignored.
 */
function parseUpgradeSteps(markdown: string) {
  const steps: { from: string; to: string; source: Version; target: Version }[] = []
  let fence: { marker: string; length: number } | null = null

  const lines = markdown.split(/\r?\n/)

  for (const [index, line] of lines.entries()) {
    if (fence !== null) {
      const closing = CLOSING_FENCE_PATTERN.exec(line.trimStart())

      if (closing !== null && closing[1].startsWith(fence.marker) && closing[1].length >= fence.length) fence = null
      continue
    }

    const opening = OPENING_FENCE_PATTERN.exec(line.trimStart())

    if (opening !== null) {
      fence = { marker: opening[1][0], length: opening[1].length }
      continue
    }

    const match = STEP_PATTERN.exec(line)

    if (match === null || match[0] !== line) continue

    // The guide retains old anchors but starts withdrawn procedures with "Skip ".
    let next = index + 1

    while (next < lines.length && !lines[next].trim()) next++

    if (lines[next]?.trimStart().startsWith("Skip ")) continue

    const [, from, to] = match
    const source = parseVersion(from)
    const target = parseVersion(to)

    if (source && target && compareVersions(source, target) < 0) steps.push({ from, to, source, target })
  }

  return steps
}

/**
 * Prefers a direct documented hop to the latest release, otherwise the largest first hop
 * on a documented increasing chain that reaches it. An unreadable or undiscovered route
 * falls back to the general guide with an explicit manual-review flag.
 */
export function planUpgradeRoute(current: string, latest: string, markdown: string | null): UpgradeGuideRoute {
  const fallback: UpgradeGuideRoute = {
    href: UPGRADE_GUIDE_URL,
    firstHop: null,
    moreSteps: false,
    manualReview: true,
  }

  if (markdown === null || parseVersion(current) === null || parseVersion(latest) === null) return fallback

  const steps = parseUpgradeSteps(markdown)

  // The largest reachable destination for a source comes first. Process its
  // onward steps before deciding whether that destination reaches latest.
  steps.sort((a, b) => compareVersions(b.source, a.source) || compareVersions(b.target, a.target))
  const reachable = new Set([latest])

  for (const { from, to } of steps) {
    if (!reachable.has(to)) continue

    if (from === current) {
      return {
        href: `${UPGRADE_GUIDE_URL}#v${from.replaceAll(".", "")}--${to.replaceAll(".", "")}`,
        firstHop: { from, to },
        moreSteps: to !== latest,
        manualReview: false,
      }
    }

    reachable.add(from)
  }

  return fallback
}

/** Checks the published stable release once; it never retries or runs in the background. */
export async function checkForUpdates(currentVersion: string, signal?: AbortSignal): Promise<UpdateCheckResult> {
  const current = parseVersion(currentVersion)

  if (current === null) {
    return {
      state: "invalid",
      current: currentVersion,
      message: `The controller reported "${currentVersion}", which is not a MAJOR.MINOR.PATCH release version.`,
    }
  }

  signal?.throwIfAborted()

  let releaseText: string

  try {
    releaseText = await fetchBoundedText(RELEASE_API_URL, signal)
  } catch (error) {
    if (signal?.aborted) throw error

    const message = error instanceof UpdateCheckError
      ? error.message
      : "Could not reach GitHub. Redirects are refused and no retry was made."

    return { state: "unavailable", current: currentVersion, message }
  }

  const latest = decodeLatestRelease(releaseText)

  if (latest === null) {
    return { state: "invalid", current: currentVersion, message: "GitHub did not return a published stable release." }
  }

  const latestText = `${latest.major}.${latest.minor}.${latest.patch}`
  const order = compareVersions(current, latest)
  const notesUrl = `https://github.com/lance0/prefixd/releases/tag/v${latestText}`

  if (order === 0) return { state: "same_version", current: currentVersion, latest: latestText, releaseNotesUrl: notesUrl }

  if (order > 0) return { state: "ahead", current: currentVersion, latest: latestText, releaseNotesUrl: notesUrl }

  signal?.throwIfAborted()

  let guide: string | null

  try {
    guide = await fetchBoundedText(UPGRADE_GUIDE_RAW_URL, signal)
  } catch (error) {
    if (signal?.aborted) throw error
    guide = null
  }

  return {
    state: "update_available",
    current: currentVersion,
    latest: latestText,
    releaseNotesUrl: notesUrl,
    route: planUpgradeRoute(currentVersion, latestText, guide),
  }
}

function decodeLatestRelease(text: string): Version | null {
  let value: JsonValue

  try {
    // SAFETY: JSON.parse returns a JSON value; each field is checked below.
    value = JSON.parse(text) as JsonValue
  } catch {
    return null
  }

  if (!isRecord(value)) return null

  const tagName = value.tag_name

  if (!isText(tagName) || value.draft !== false || value.prerelease !== false || !tagName.startsWith("v")) return null

  return parseVersion(tagName.slice(1))
}

class UpdateCheckError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "UpdateCheckError"
  }
}

async function fetchBoundedText(url: string, signal?: AbortSignal): Promise<string> {
  const deadline = new AbortController()
  const timer = setTimeout(() => deadline.abort(), UPDATE_REQUEST_TIMEOUT_MS)

  try {
    const response = await fetch(url, {
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: signal ? AbortSignal.any([signal, deadline.signal]) : deadline.signal,
    })

    if (response.status !== 200) {
      throw new UpdateCheckError(response.status === 429
        ? "GitHub rate-limited the request. Try again later."
        : `GitHub returned HTTP ${response.status}.`)
    }

    return await readBoundedText(response)
  } catch (error) {
    if (signal?.aborted || error instanceof UpdateCheckError) throw error

    if (deadline.signal.aborted) throw new UpdateCheckError("The update check timed out after 10 seconds.")

    throw new UpdateCheckError("Could not reach GitHub or read its response.")
  } finally {
    clearTimeout(timer)
    // A failed decode can release the reader before the response ends.
    deadline.abort()
  }
}

async function readBoundedText(response: Response): Promise<string> {
  if (response.body === null) return ""

  const reader = response.body.getReader()
  const decoder = new TextDecoder("utf-8", { fatal: true })
  let text = ""
  let bytes = 0

  try {
    for (;;) {
      const { done, value } = await reader.read()

      if (done) break

      bytes += value.byteLength

      if (bytes > UPDATE_RESPONSE_MAX_BYTES) {
        throw new UpdateCheckError("GitHub's response exceeded the 1 MiB limit.")
      }

      text += decoder.decode(value, { stream: true })
    }
  } finally {
    reader.releaseLock()
  }

  return text + decoder.decode()
}
