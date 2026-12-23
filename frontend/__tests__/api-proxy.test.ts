// @vitest-environment node

import { NextRequest } from "next/server"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import type * as ProxyRoutes from "@/app/api/prefixd/[...path]/route"

let routes: typeof ProxyRoutes
const fetchMock = vi.fn<typeof fetch>()

beforeEach(async () => {
  vi.resetModules()
  vi.stubEnv("PREFIXD_API", "http://prefixd:8080")
  fetchMock.mockReset()
  fetchMock.mockResolvedValue(new Response("upstream response"))
  vi.stubGlobal("fetch", fetchMock)
  routes = await import("@/app/api/prefixd/[...path]/route")
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe("dashboard API proxy boundary", () => {
  it.each(["GET", "POST", "PUT", "DELETE"] as const)(
    "rejects non-API and normalized metrics paths before %s fetch",
    async (method) => {
      for (const path of [
        [],
        ["metrics"],
        ["openapi.json"],
        ["v10", "health"],
        ["v1", "..", "metrics"],
        ["v1", ".", "..", "metrics"],
        ["v1", "health", "..", "..", "metrics"],
        ["v1", "..", "metrics", ""],
      ]) {
        const response = await routes[method](
          new NextRequest("http://dashboard/api/prefixd/metrics", { method }),
          { params: Promise.resolve({ path }) },
        )

        expect(response.status, JSON.stringify(path)).toBe(404)
        expect(fetchMock).not.toHaveBeenCalled()
      }
    },
  )

  it.each([
    { requestPath: "/api/prefixd/%6detrics", path: ["metrics"] },
    { requestPath: "/api/prefixd/v1/%2e%2e/metrics", path: ["v1", "..", "metrics"] },
    { requestPath: "/api/prefixd/v1/.%2e/metrics", path: ["v1", "..", "metrics"] },
  ])("rejects decoded metrics alias $requestPath", async ({ requestPath, path }) => {
    const response = await routes.GET(
      new NextRequest(`http://dashboard${requestPath}`),
      { params: Promise.resolve({ path }) },
    )

    expect(response.status).toBe(404)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it.each([
    ["login", "", "https://sso.example.org/authorize?state=abc", "sid=pending"],
    ["callback", "?state=abc&code=a%2Bb", "/", "sid=authenticated"],
  ])("returns the OIDC %s redirect and cookie to the browser", async (route, query, location, session) => {
    const path = ["v1", "auth", "oidc", route]
    const target = "/" + path.join("/") + query
    const cookie = session + "; Path=/; HttpOnly; Secure; SameSite=Lax"

    fetchMock.mockResolvedValue(new Response(null, {
      status: 303, headers: { location, "set-cookie": cookie },
    }))

    const response = await routes.GET(new NextRequest("https://dashboard/api/prefixd" + target), {
      params: Promise.resolve({ path }),
    })

    const [url, options] = fetchMock.mock.calls[0]
    expect(url.toString()).toBe("http://prefixd:8080" + target)
    expect(options?.redirect).toBe("manual")
    expect(response.status).toBe(303)
    expect(response.headers.get("location")).toBe(location)
    expect(response.headers.get("set-cookie")).toBe(cookie)
  })

  it("forwards the checked normalized API URL and GET query", async () => {
    await routes.GET(
      new NextRequest("http://dashboard/api/prefixd/v1/health?detail=1&pop=iad1"),
      { params: Promise.resolve({ path: ["v1", "unused", "..", "health"] }) },
    )
    const [url, options] = fetchMock.mock.calls[0]
    expect(new URL(url.toString()).href).toBe("http://prefixd:8080/v1/health?detail=1&pop=iad1")
    expect(options?.method).toBe("GET")
  })

  it.each(["GET", "POST", "PUT", "DELETE"] as const)(
    "preserves encoded CIDR segments and %s request/response forwarding",
    async (method) => {
      fetchMock.mockResolvedValue(new Response("backend result", {
        status: 202,
        headers: {
          "set-cookie": "session=opaque; HttpOnly",
          "x-request-id": "request-control",
          "content-encoding": "gzip",
          "transfer-encoding": "chunked",
        },
      }))
      const body = method === "GET" ? undefined : JSON.stringify({ reason: "operator request" })

      const request = new NextRequest("http://dashboard/api/prefixd/v1/safelist/203.0.113.9%2F32", {
        method,
        headers: { host: "dashboard", authorization: "Bearer opaque", "content-type": "application/json" },
        body,
      })

      const response = await routes[method](request, {
        params: Promise.resolve({ path: ["v1", "safelist", "203.0.113.9/32"] }),
      })

      const [url, options] = fetchMock.mock.calls[0]
      expect(url.toString()).toBe("http://prefixd:8080/v1/safelist/203.0.113.9%2F32")
      expect(options?.method).toBe(method)
      expect(options?.body).toBe(request.body)
      expect(new Headers(options?.headers).get("authorization")).toBe("Bearer opaque")
      expect(new Headers(options?.headers).has("host")).toBe(false)
      expect(response.status).toBe(202)
      expect(await response.text()).toBe("backend result")
      expect(response.headers.get("set-cookie")).toBe("session=opaque; HttpOnly")
      expect(response.headers.get("x-request-id")).toBe("request-control")
      expect(response.headers.has("content-encoding")).toBe(false)
      expect(response.headers.has("transfer-encoding")).toBe(false)
    },
  )

  it("leaves double-encoded dot segments as unknown API paths for the backend", async () => {
    fetchMock.mockResolvedValue(new Response("not found", { status: 404 }))

    const response = await routes.GET(
      new NextRequest("http://dashboard/api/prefixd/v1/%252e%252e/metrics"),
      { params: Promise.resolve({ path: ["v1", "%2e%2e", "metrics"] }) },
    )

    expect(fetchMock.mock.calls[0][0].toString()).toBe("http://prefixd:8080/v1/%252e%252e/metrics")
    expect(response.status).toBe(404)
  })

  it("forwards every Set-Cookie header", async () => {
    const cookies = [
      "id=session; Path=/; HttpOnly; Secure; SameSite=Lax",
      "__Host-prefixd-oidc=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
    ]

    const headers = new Headers({ location: "/" })

    for (const cookie of cookies) headers.append("set-cookie", cookie)
    fetchMock.mockResolvedValue(new Response(null, { status: 303, headers }))

    const response = await routes.GET(
      new NextRequest("https://dashboard/api/prefixd/v1/auth/oidc/callback?state=a&code=b"),
      { params: Promise.resolve({ path: ["v1", "auth", "oidc", "callback"] }) },
    )

    expect(response.status).toBe(303)
    expect(response.headers.getSetCookie()).toEqual(cookies)
  })

  describe("when the controller cannot be reached", () => {
    const QUERY = "?state=seed-state-1&code=seed-code-2"
    const COOKIE = "__Host-prefixd-oidc=seed-cookie-3"

    const failures = {
      refused: () => Object.assign(new TypeError(`fetch failed ${QUERY}`), { cause: Object.assign(new Error(QUERY), { code: "ECONNREFUSED" }) }),
      unknown: () => Object.assign(new Error(QUERY), { code: "seed-code-2" }),
    }

    async function request(path: string[]) {
      const target = `/${path.join("/")}${QUERY}`
      const logged = vi.spyOn(console, "error").mockImplementation(() => {})

      try {
        const response = await routes.GET(
          new NextRequest(`https://dashboard/api/prefixd${target}`, { headers: { cookie: COOKIE } }),
          { params: Promise.resolve({ path }) },
        )

        return { response, body: await response.text(), log: logged.mock.calls }
      } finally {
        logged.mockRestore()
      }
    }

    it.each([
      ["login", "refused", "ECONNREFUSED"],
      ["callback", "refused", "ECONNREFUSED"],
      ["callback", "unknown", "unknown"],
    ] as const)("redirects the SSO %s route after a %s failure without any request value", async (route, kind, code) => {
      fetchMock.mockRejectedValue(failures[kind]())
      const { response, body, log } = await request(["v1", "auth", "oidc", route])

      expect(response.status).toBe(303)
      expect([...response.headers]).toEqual([
        ["cache-control", "no-store"],
        ["location", "/login?sso_error=internal_error"],
      ])
      expect(body).toBe("")
      expect(log).toEqual([["Proxy request failed:", code]])
    })

    it.each([
      ["v1", "health"],
      ["v1", "auth", "me"],
      ["v1", "auth", "oidc"],
      ["v1", "auth", "oidc", "callback", "extra"],
    ])("still answers 502 for %s/%s", async (...path) => {
      fetchMock.mockRejectedValue(failures.refused())
      const { response, body, log } = await request(path.filter(Boolean))

      expect(response.status).toBe(502)
      expect(body).toBe(JSON.stringify({ error: "Failed to connect to backend", code: "upstream_unreachable" }))
      expect(log).toEqual([["Proxy request failed:", "ECONNREFUSED"]])
    })

    it("does not log the callback when the API URL is invalid", async () => {
      vi.resetModules()
      vi.stubEnv("PREFIXD_API", "://invalid")
      routes = await import("@/app/api/prefixd/[...path]/route")
      const { response, log } = await request(["v1", "auth", "oidc", "callback"])

      expect(fetchMock).not.toHaveBeenCalled()
      expect(response.headers.get("location")).toBe("/login?sso_error=internal_error")
      expect(log).toEqual([["Proxy request failed:", "ERR_INVALID_URL"]])
    })
  })

  it("keeps upstream connection failures as 502 responses", async () => {
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})
    fetchMock.mockRejectedValue(new Error("connection refused"))

    try {
      const response = await routes.GET(new NextRequest("http://dashboard/api/prefixd/v1/health"), {
        params: Promise.resolve({ path: ["v1", "health"] }),
      })

      expect(response.status).toBe(502)
      expect(await response.json()).toEqual({ error: "Failed to connect to backend", code: "upstream_unreachable" })
    } finally {
      errorLog.mockRestore()
    }
  })
})
