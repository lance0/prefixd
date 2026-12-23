import type { NextRequest} from "next/server";
import { NextResponse } from "next/server"

export const dynamic = "force-dynamic"

// Backend URL - only accessed server-side, so no NEXT_PUBLIC_ needed
const PREFIXD_API = process.env.PREFIXD_API || "http://prefixd:8080"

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

/** A known code from the error or its cause. The error itself can hold the request URL, with an SSO callback's code and state. */
function errorCode(error: Error & { code?: string }): string {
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

  try {
    // Validate the same normalized URL fetch uses: decoded dot segments can
    // otherwise turn an apparent /v1/ path into /metrics on the private API.
    const url = new URL(`${PREFIXD_API}${path}`)

    if (!url.pathname.startsWith("/v1/")) {
      return NextResponse.json({ error: "Not found" }, { status: 404 })
    }

    const response = await fetch(url, {
      redirect: SSO_ROUTES.has(url.pathname) ? "manual" : "follow",
      method: request.method,
      headers,
      body: request.body,
      // @ts-expect-error duplex is required for streaming body
      duplex: "half",
    })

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
    console.error("Proxy request failed:", error instanceof Error ? errorCode(error) : "unknown")

    // A fixed location: nothing from the request is copied into it.
    if (SSO_ROUTES.has(path.split("?")[0])) {
      return new NextResponse(null, {
        status: 303,
        headers: { location: "/login?sso_error=internal_error", "cache-control": "no-store" },
      })
    }

    // The proxy's own code, so clients can tell it from a controller-sent 502.
    return NextResponse.json(
      { error: "Failed to connect to backend", code: "upstream_unreachable" },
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
