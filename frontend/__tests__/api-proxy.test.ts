// @vitest-environment node

import http from "node:http"
import net from "node:net"
import { NextRequest } from "next/server"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import type * as ProxyRoutes from "@/app/api/prefixd/[...path]/route"
import { ApiError, requestOutcomeUnknown } from "@/lib/api"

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

describe("dashboard API proxy timeouts, aborts, and retries against a real upstream", () => {
  const realFetch = globalThis.fetch

  interface ControlledTimeout {
    ms: number
    controller: AbortController
    abort: () => void
  }

  function controlTimeouts() {
    const calls: ControlledTimeout[] = []
    const waiters: (() => void)[] = []

    const spy = vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
      const controller = new AbortController()
      const entry: ControlledTimeout = {
        ms,
        controller,
        abort: () => controller.abort(new DOMException("The operation timed out.", "TimeoutError")),
      }

      calls.push(entry)
      waiters.splice(0).forEach((wake) => wake())

      return controller.signal
    })

    const nextTimeout = async (index: number): Promise<ControlledTimeout> => {
      while (calls.length <= index) {
        const { promise, resolve } = Promise.withResolvers<void>()
        waiters.push(resolve)
        await promise
      }

      return calls[index]
    }

    return { calls, spy, nextTimeout }
  }

  async function loadRoutesFor(baseUrl: string) {
    vi.unstubAllGlobals()
    globalThis.fetch = realFetch
    vi.resetModules()
    vi.stubEnv("PREFIXD_API", baseUrl)

    return import("@/app/api/prefixd/[...path]/route")
  }

  async function listenServer(server: net.Server | http.Server): Promise<number> {
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        resolve()
      })
    })
    const address = server.address()

    if (!address || typeof address === "string") throw new Error("expected TCP address")

    return address.port
  }

  async function closeServer(server: net.Server | http.Server, sockets: Set<net.Socket>): Promise<void> {
    for (const socket of sockets) socket.destroy()
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve()
      })
    })
  }

  async function startSilentTcpServer() {
    const sockets = new Set<net.Socket>()
    const accepted: net.Socket[] = []
    const acceptWaiters: (() => void)[] = []
    const closed: Promise<void>[] = []

    const server = net.createServer((socket) => {
      sockets.add(socket)
      const { promise, resolve } = Promise.withResolvers<void>()
      socket.once("close", () => {
        sockets.delete(socket)
        resolve()
      })
      closed.push(promise)
      accepted.push(socket)
      acceptWaiters.splice(0).forEach((wake) => wake())
    })

    const port = await listenServer(server)

    const waitAccepted = async (count: number) => {
      while (accepted.length < count) {
        const { promise, resolve } = Promise.withResolvers<void>()
        acceptWaiters.push(resolve)
        await promise
      }
    }

    const close = () => closeServer(server, sockets)

    return { port, accepted, closed, waitAccepted, close }
  }

  it.each(["GET", "HEAD"] as const)(
    "times out a silent upstream, retries %s once on a new connection, and hides secrets and addresses",
    async (method) => {
      const server = await startSilentTcpServer()
      const timeouts = controlTimeouts()
      const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})
      const token = "prefixd_secret_token_do_not_leak"
      const querySecret = "seed-query-secret-99"

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
        const pending = liveRoutes[method](
          new NextRequest(`http://dashboard/api/prefixd/v1/auth/me?secret=${querySecret}`, {
            method,
            headers: { authorization: `Bearer ${token}` },
          }),
          { params: Promise.resolve({ path: ["v1", "auth", "me"] }) },
        )

        await server.waitAccepted(1)
        const first = await timeouts.nextTimeout(0)
        expect(first.ms).toBe(25_000)
        first.abort()

        await server.waitAccepted(2)
        const second = await timeouts.nextTimeout(1)
        expect(second.ms).toBe(25_000)
        expect(server.accepted[1].remotePort).not.toBe(server.accepted[0].remotePort)
        second.abort()

        const response = await pending
        const body = await response.text()

        expect(response.status).toBe(504)
        expect(JSON.parse(body)).toEqual({ error: "Controller did not answer in time" })
        expect(server.accepted).toHaveLength(2)
        expect(errorLog.mock.calls).toEqual([["Proxy request failed:", "PROXY_TIMEOUT"]])
        for (const forbidden of [token, querySecret, "127.0.0.1", String(server.port), "TimeoutError"]) {
          expect(body).not.toContain(forbidden)
          expect(JSON.stringify(errorLog.mock.calls)).not.toContain(forbidden)
        }
      } finally {
        errorLog.mockRestore()
        timeouts.spy.mockRestore()
        await server.close()
      }
    },
  )

  it.each(["GET", "HEAD"] as const)(
    "recovers %s on the retry when the first connection hangs and the second answers",
    async (method) => {
      let connections = 0
      const sockets = new Set<net.Socket>()
      const remotePorts: number[] = []
      const firstAccepted = Promise.withResolvers<void>()

      const server = net.createServer((socket) => {
        sockets.add(socket)
        socket.once("close", () => sockets.delete(socket))
        connections += 1
        remotePorts.push(socket.remotePort ?? 0)

        if (connections === 1) {
          firstAccepted.resolve()

          return
        }

        socket.once("data", () => {
          const payload = method === "HEAD" ? "" : JSON.stringify({ status: "ok" })
          const response =
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(payload)}\r\nConnection: close\r\n\r\n${payload}`

          socket.end(response)
        })
      })

      const port = await listenServer(server)
      const timeouts = controlTimeouts()

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${port}`)
        const pending = liveRoutes[method](
          new NextRequest("http://dashboard/api/prefixd/v1/health", { method }),
          { params: Promise.resolve({ path: ["v1", "health"] }) },
        )

        await firstAccepted.promise
        ;(await timeouts.nextTimeout(0)).abort()

        const response = await pending
        expect(response.status).toBe(200)
        expect(connections).toBe(2)
        expect(remotePorts[1]).not.toBe(remotePorts[0])
        if (method === "GET") expect(await response.json()).toEqual({ status: "ok" })
      } finally {
        timeouts.spy.mockRestore()
        await closeServer(server, sockets)
      }
    },
  )

  it("does not retry the OIDC callback on timeout and redirects without leaking query secrets", async () => {
    const server = await startSilentTcpServer()
    const timeouts = controlTimeouts()
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})

    try {
      const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
      const pending = liveRoutes.GET(
        new NextRequest("https://dashboard/api/prefixd/v1/auth/oidc/callback?code=seed-code&state=seed-state"),
        { params: Promise.resolve({ path: ["v1", "auth", "oidc", "callback"] }) },
      )

      await server.waitAccepted(1)
      ;(await timeouts.nextTimeout(0)).abort()

      const response = await pending
      expect(response.status).toBe(303)
      expect(response.headers.get("location")).toBe("/login?sso_error=internal_error")
      expect(server.accepted).toHaveLength(1)
      expect(JSON.stringify(errorLog.mock.calls)).not.toContain("seed-code")
      expect(JSON.stringify(errorLog.mock.calls)).not.toContain("seed-state")
    } finally {
      errorLog.mockRestore()
      timeouts.spy.mockRestore()
      await server.close()
    }
  })

  it("aborts the body stream and closes the upstream socket when headers arrive and the body stalls", async () => {
    const headersSent = Promise.withResolvers<void>()
    const upstreamClosed = Promise.withResolvers<void>()
    const sockets = new Set<net.Socket>()

    const server = http.createServer((req, res) => {
      sockets.add(req.socket)
      req.socket.once("close", () => {
        sockets.delete(req.socket)
        upstreamClosed.resolve()
      })
      res.writeHead(200, { "content-type": "application/json" })
      res.flushHeaders()
      headersSent.resolve()
    })

    const port = await listenServer(server)
    const timeouts = controlTimeouts()

    try {
      const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${port}`)
      const response = await liveRoutes.GET(
        new NextRequest("http://dashboard/api/prefixd/v1/mitigations"),
        { params: Promise.resolve({ path: ["v1", "mitigations"] }) },
      )

      expect(response.status).toBe(200)
      await headersSent.promise
      const reading = response.text()
      ;(await timeouts.nextTimeout(0)).abort()

      await expect(reading).rejects.toMatchObject({ name: "TimeoutError" })
      await upstreamClosed.promise
    } finally {
      timeouts.spy.mockRestore()
      await closeServer(server, sockets)
    }
  })

  it("ends the upstream request without retrying when the client aborts", async () => {
    const server = await startSilentTcpServer()
    const timeouts = controlTimeouts()
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})

    try {
      const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
      const client = new AbortController()
      const pending = liveRoutes.GET(
        new NextRequest("http://dashboard/api/prefixd/v1/health", { signal: client.signal }),
        { params: Promise.resolve({ path: ["v1", "health"] }) },
      )

      await server.waitAccepted(1)
      client.abort()

      const response = await pending
      await server.closed[0]

      expect(response.status).toBe(499)
      expect(server.accepted).toHaveLength(1)
      expect(errorLog).not.toHaveBeenCalled()
    } finally {
      errorLog.mockRestore()
      timeouts.spy.mockRestore()
      await server.close()
    }
  })

  it.each([
    ["POST", ["v1", "mitigations"], 65_000],
    ["PUT", ["v1", "config", "playbooks"], 65_000],
    ["DELETE", ["v1", "safelist", "203.0.113.9/32"], 65_000],
    ["POST", ["v1", "config", "alerting", "test"], 75_000],
    ["POST", ["v1", "mitigations", "withdraw"], 300_000],
  ] as const)(
    "never retries %s /%s on timeout, applies the %ims bound, and reports an unknown outcome",
    async (method, path, expectedTimeoutMs) => {
      const server = await startSilentTcpServer()
      const timeouts = controlTimeouts()
      const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
        const pending = liveRoutes[method](
          new NextRequest(`http://dashboard/api/prefixd/${path.map(encodeURIComponent).join("/")}`, {
            method,
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ reason: "operator action" }),
          }),
          { params: Promise.resolve({ path: [...path] }) },
        )

        await server.waitAccepted(1)
        const timeout = await timeouts.nextTimeout(0)
        expect(timeout.ms).toBe(expectedTimeoutMs)
        timeout.abort()

        const response = await pending
        const rawBody = await response.text()
        const body = JSON.parse(rawBody) as { error: string; code?: string }

        expect(response.status).toBe(504)
        expect(server.accepted).toHaveLength(1)
        expect(body.error).toContain("outcome is unknown")
        expect(body.error).not.toMatch(/failed to connect|not saved|nothing happened/i)
        expect(requestOutcomeUnknown(new ApiError(response.status, rawBody))).toBe(true)
      } finally {
        errorLog.mockRestore()
        timeouts.spy.mockRestore()
        await server.close()
      }
    },
  )

  it.each(["POST", "PUT", "DELETE"] as const)(
    "never retries %s when the upstream drops the connection and reports an unknown outcome",
    async (method) => {
      let requests = 0
      const sockets = new Set<net.Socket>()

      const server = http.createServer((req) => {
        sockets.add(req.socket)
        req.socket.once("close", () => sockets.delete(req.socket))
        requests += 1
        req.resume()
        req.once("end", () => req.socket.destroy())
      })

      const port = await listenServer(server)
      const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${port}`)
        const response = await liveRoutes[method](
          new NextRequest("http://dashboard/api/prefixd/v1/mitigations", {
            method,
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ reason: "operator action" }),
          }),
          { params: Promise.resolve({ path: ["v1", "mitigations"] }) },
        )

        const rawBody = await response.text()
        const body = JSON.parse(rawBody) as { error: string; code?: string }

        expect(response.status).toBe(502)
        expect(requests).toBe(1)
        expect(body.code).toBe("upstream_unreachable")
        expect(body.error).toContain("outcome is unknown")
        expect(body.error).not.toMatch(/failed to connect|not saved|nothing happened/i)
        expect(requestOutcomeUnknown(new ApiError(response.status, rawBody))).toBe(true)
      } finally {
        errorLog.mockRestore()
        await closeServer(server, sockets)
      }
    },
  )
})
