import { NextResponse, type NextRequest } from "next/server"

export const dynamic = "force-dynamic"

// Backend URL - only accessed server-side, so no NEXT_PUBLIC_ needed
const PREFIXD_API = process.env.PREFIXD_API || "http://prefixd:8080"

// Response-header bounds derived from controller limits and browser deadlines (frontend/lib/api.ts):
// - Reads (GET/HEAD): 25 s per attempt (above the 10 s OIDC issuer deadline,
//   5 s health detail timeout, 3 s speaker read deadline and 5 s DB pool wait;
//   two attempts stay inside the 60 s browser deadline).
// - Ordinary writes: 65 s (above the 60 s browser deadline and 30 s body limit).
// - Alert destination test: 75 s (above the 66 s Opsgenie server bound and 70 s browser deadline).
// - Bulk withdrawal: 300 s (above the 290 s browser cap for up to 100 targets).
// Each timer is cleared once response headers arrive; after that only the
// client's deadline or disconnect ends the response stream.
const READ_TIMEOUT_MS = 25_000
const WRITE_TIMEOUT_MS = 65_000
const ALERT_TEST_TIMEOUT_MS = 75_000
const BULK_WITHDRAW_TIMEOUT_MS = 300_000

const WRITE_UNKNOWN_OUTCOME_MESSAGE =
  "The controller did not answer. The outcome is unknown; refresh before retrying."

// Next.js hands over already percent-decoded segments, so path separators that
// arrived encoded (e.g. the `%2F` in a CIDR: /v1/safelist/8.9.8.9%2F32) would
// otherwise be re-sent as real separators and 404 in the backend router.
function upstreamPath(path: string[], search = ""): string {
  return "/" + path.map(encodeURIComponent).join("/") + search
}

// The browser visits these directly, so it needs their redirects and cookies.
const SSO_ROUTES = new Set(["/v1/auth/oidc/login", "/v1/auth/oidc/callback"])

const KNOWN_ERRORS = [
  "ECONNREFUSED", "ECONNRESET", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH", "ENOTFOUND", "EPIPE", "ETIMEDOUT",
  "ERR_INVALID_URL", "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_SOCKET",
]

function isReadMethod(method: string): boolean {
  return method === "GET" || method === "HEAD"
}

function requestTimeoutMs(method: string, pathname: string): number {
  if (isReadMethod(method)) return READ_TIMEOUT_MS

  if (method === "POST" && pathname === "/v1/mitigations/withdraw") return BULK_WITHDRAW_TIMEOUT_MS

  if (method === "POST" && pathname === "/v1/config/alerting/test") return ALERT_TEST_TIMEOUT_MS

  return WRITE_TIMEOUT_MS
}

function isTimeoutError(error: unknown, timeoutSignal: AbortSignal | undefined): boolean {
  if (timeoutSignal?.aborted) return true

  return error instanceof Error && error.name === "TimeoutError"
}

/** A known code from the error or its cause. The error itself can hold the request URL, with an SSO callback's code and state. */
function errorCode(error: Error & { code?: string }, timedOut: boolean): string {
  if (timedOut) return "PROXY_TIMEOUT"

  const cause: Partial<Error & { code: string }> = error.cause instanceof Error ? error.cause : {}

  return KNOWN_ERRORS.find((code) => code === error.code || code === cause.code) ?? "unknown"
}

async function proxyRequest(request: NextRequest, path: string) {
  // Forward headers, excluding host
  const headers = new Headers()
  request.headers.forEach((value, key) => {
    if (key.toLowerCase() !== "host") {
      headers.set(key, value)
    }
  })

  const read = isReadMethod(request.method)
  let timeoutSignal: AbortSignal | undefined

  try {
    // Validate the same normalized URL fetch uses: decoded dot segments can
    // otherwise turn an apparent /v1/ path into /metrics on the private API.
    const url = new URL(`${PREFIXD_API}${path}`)

    if (!url.pathname.startsWith("/v1/")) {
      return NextResponse.json({ error: "Not found" }, { status: 404 })
    }

    const timeoutMs = requestTimeoutMs(request.method, url.pathname)
    const redirect = SSO_ROUTES.has(url.pathname) ? "manual" : "follow"
    // Only idempotent reads retry; OIDC callbacks consume a one-time code and writes never retry.
    const maxAttempts = read && url.pathname !== "/v1/auth/oidc/callback" ? 2 : 1
    let response: Response

    for (let attempt = 1; ; attempt++) {
      if (request.signal.aborted) {
        return new NextResponse(null, { status: 499 })
      }

      const timeoutController = new AbortController()
      timeoutSignal = timeoutController.signal
      const timer = setTimeout(() => {
        timeoutController.abort(new DOMException("The operation timed out.", "TimeoutError"))
      }, timeoutMs)
      const signal = AbortSignal.any([request.signal, timeoutController.signal])

      try {
        response = await fetch(url, {
          redirect,
          method: request.method,
          headers,
          body: request.body,
          signal,
          // Bypass pooled keep-alive sockets on retry so a stale connection is not reused.
          ...(attempt > 1 ? { keepalive: false } : null),
          // @ts-expect-error duplex is required for streaming body
          duplex: "half",
        })
        break
      } catch (error) {
        if (request.signal.aborted || attempt >= maxAttempts) {
          throw error
        }
      } finally {
        clearTimeout(timer)
      }
    }

    // Forward response headers
    const responseHeaders = new Headers()
    response.headers.forEach((value, key) => {
      // Don't forward these headers
      if (!["content-encoding", "transfer-encoding"].includes(key.toLowerCase())) {
        // Each Set-Cookie arrives on its own, and set() would keep only the last.
        responseHeaders.append(key, value)
      }
    })

    return new NextResponse(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders,
    })
  } catch (error) {
    if (request.signal.aborted) {
      return new NextResponse(null, { status: 499 })
    }

    const timedOut = isTimeoutError(error, timeoutSignal)
    console.error(
      "Proxy request failed:",
      error instanceof Error ? errorCode(error, timedOut) : timedOut ? "PROXY_TIMEOUT" : "unknown"
    )

    // A fixed location: nothing from the request is copied into it.
    if (SSO_ROUTES.has(path.split("?")[0])) {
      return new NextResponse(null, {
        status: 303,
        headers: { location: "/login?sso_error=internal_error", "cache-control": "no-store" },
      })
    }

    if (timedOut) {
      return NextResponse.json(
        { error: read ? "Controller did not answer in time" : WRITE_UNKNOWN_OUTCOME_MESSAGE },
        { status: 504 }
      )
    }

    // The proxy's own code, so clients can tell it from a controller-sent 502.
    return NextResponse.json(
      {
        error: read ? "Failed to connect to backend" : WRITE_UNKNOWN_OUTCOME_MESSAGE,
        code: "upstream_unreachable",
      },
      { status: 502 }
    )
  }
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  const { path } = await params

  return proxyRequest(request, upstreamPath(path, request.nextUrl.search || ""))
}

export async function HEAD(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  const { path } = await params

  return proxyRequest(request, upstreamPath(path, request.nextUrl.search || ""))
}

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  const { path } = await params

  return proxyRequest(request, upstreamPath(path))
}

export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  const { path } = await params

  return proxyRequest(request, upstreamPath(path))
}

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  const { path } = await params

  return proxyRequest(request, upstreamPath(path))
}
