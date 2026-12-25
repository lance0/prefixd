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
  const realSetTimeout = globalThis.setTimeout
  const realClearTimeout = globalThis.clearTimeout

  function controlProxyClock() {
    let now = 0
    const timers = new Map<ReturnType<typeof setTimeout>, { due: number; callback: () => void }>()

    const setSpy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((
      callback: (...args: unknown[]) => void,
      delay?: number,
      ...args: unknown[]
    ) => {
      if (typeof delay === "number" && delay >= 25_000) {
        // Allocate a real timer token and clear it immediately so it never runs on wall time.
        const handle = realSetTimeout(() => {}, 0)
        realClearTimeout(handle)
        timers.set(handle, { due: now + delay, callback: () => callback(...args) })

        return handle
      }

      return realSetTimeout(callback, delay, ...args)
    }) as typeof setTimeout)

    const clearSpy = vi.spyOn(globalThis, "clearTimeout").mockImplementation(((
      handle: ReturnType<typeof setTimeout> | undefined,
    ) => {
      if (handle !== undefined && timers.delete(handle)) return
      realClearTimeout(handle)
    }) as typeof clearTimeout)

    const advance = async (ms: number) => {
      now += ms
      for (const [handle, entry] of [...timers.entries()].sort((a, b) => a[1].due - b[1].due)) {
        if (entry.due <= now && timers.delete(handle)) {
          entry.callback()
        }
      }
      await Promise.resolve()
    }

    const restore = () => {
      timers.clear()
      setSpy.mockRestore()
      clearSpy.mockRestore()
    }

    return { advance, pendingCount: () => timers.size, restore }
  }

  let clock: ReturnType<typeof controlProxyClock>

  beforeEach(() => {
    clock = controlProxyClock()
  })

  afterEach(() => {
    clock.restore()
  })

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
      // Reads and drops the request: with unread bytes, a graceful disconnect might not end in "close".
      socket.resume()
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
      const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})
      const token = "prefixd_secret_token_do_not_leak"
      const querySecret = "seed-query-secret-99"

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
        let settled = false
        const pending = liveRoutes[method](
          new NextRequest(`http://dashboard/api/prefixd/v1/auth/me?secret=${querySecret}`, {
            method,
            headers: { authorization: `Bearer ${token}` },
          }),
          { params: Promise.resolve({ path: ["v1", "auth", "me"] }) },
        )

        void pending.then(() => {
          settled = true
        })

        await server.waitAccepted(1)
        await clock.advance(24_999)
        expect(server.accepted).toHaveLength(1)
        expect(settled).toBe(false)

        await clock.advance(1)
        await server.waitAccepted(2)
        expect(server.accepted[1].remotePort).not.toBe(server.accepted[0].remotePort)

        await clock.advance(24_999)
        expect(settled).toBe(false)

        await clock.advance(1)
        const response = await pending
        const body = await response.text()

        expect(response.status).toBe(504)
        expect(JSON.parse(body)).toEqual({ error: "Controller did not answer in time" })
        expect(server.accepted).toHaveLength(2)
        expect(clock.pendingCount()).toBe(0)
        expect(errorLog.mock.calls).toEqual([["Proxy request failed:", "PROXY_TIMEOUT"]])
        for (const forbidden of [token, querySecret, "127.0.0.1", String(server.port), "TimeoutError"]) {
          expect(body).not.toContain(forbidden)
          expect(JSON.stringify(errorLog.mock.calls)).not.toContain(forbidden)
        }
      } finally {
        errorLog.mockRestore()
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

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${port}`)
        const pending = liveRoutes[method](
          new NextRequest("http://dashboard/api/prefixd/v1/health", { method }),
          { params: Promise.resolve({ path: ["v1", "health"] }) },
        )

        await firstAccepted.promise
        await clock.advance(25_000)

        const response = await pending
        expect(response.status).toBe(200)
        expect(connections).toBe(2)
        expect(remotePorts[1]).not.toBe(remotePorts[0])
        expect(clock.pendingCount()).toBe(0)
        if (method === "GET") expect(await response.json()).toEqual({ status: "ok" })
      } finally {
        await closeServer(server, sockets)
      }
    },
  )

  it("does not retry the OIDC callback on timeout and redirects without leaking query secrets", async () => {
    const server = await startSilentTcpServer()
    const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})

    try {
      const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
      const pending = liveRoutes.GET(
        new NextRequest("https://dashboard/api/prefixd/v1/auth/oidc/callback?code=seed-code&state=seed-state"),
        { params: Promise.resolve({ path: ["v1", "auth", "oidc", "callback"] }) },
      )

      await server.waitAccepted(1)
      await clock.advance(25_000)

      const response = await pending
      expect(response.status).toBe(303)
      expect(response.headers.get("location")).toBe("/login?sso_error=internal_error")
      expect(server.accepted).toHaveLength(1)
      expect(clock.pendingCount()).toBe(0)
      expect(JSON.stringify(errorLog.mock.calls)).not.toContain("seed-code")
      expect(JSON.stringify(errorLog.mock.calls)).not.toContain("seed-state")
    } finally {
      errorLog.mockRestore()
      await server.close()
    }
  })

  it("clears the timer once headers arrive so a slow body longer than the limit arrives complete", async () => {
    const firstChunkSent = Promise.withResolvers<void>()
    const finishBody = Promise.withResolvers<void>()
    const sockets = new Set<net.Socket>()

    const server = http.createServer((req, res) => {
      sockets.add(req.socket)
      req.socket.once("close", () => sockets.delete(req.socket))
      res.writeHead(200, { "content-type": "application/json" })
      res.write('{"part":1,')
      firstChunkSent.resolve()
      void finishBody.promise.then(() => {
        res.end('"part":2}')
      })
    })

    const port = await listenServer(server)

    try {
      const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${port}`)
      const response = await liveRoutes.GET(
        new NextRequest("http://dashboard/api/prefixd/v1/reports/incident"),
        { params: Promise.resolve({ path: ["v1", "reports", "incident"] }) },
      )

      expect(response.status).toBe(200)
      expect(clock.pendingCount()).toBe(0)
      await firstChunkSent.promise

      const reader = response.body?.getReader()
      if (!reader) throw new Error("expected response body stream")

      const decoder = new TextDecoder()
      const first = await reader.read()
      expect(first.done).toBe(false)
      let text = decoder.decode(first.value, { stream: true })

      // Advance well past the 25 s header limit while the body is still transferring.
      await clock.advance(60_000)

      finishBody.resolve()
      for (;;) {
        const chunk = await reader.read()
        if (chunk.done) break
        text += decoder.decode(chunk.value, { stream: true })
      }
      text += decoder.decode()

      expect(text).toBe('{"part":1,"part":2}')
    } finally {
      finishBody.resolve()
      await closeServer(server, sockets)
    }
  })

  it("closes the upstream socket when the client aborts after headers arrive in the middle of the body", async () => {
    const firstChunkSent = Promise.withResolvers<void>()
    const upstreamClosed = Promise.withResolvers<void>()
    const sockets = new Set<net.Socket>()

    const server = http.createServer((req, res) => {
      sockets.add(req.socket)
      req.socket.once("close", () => {
        sockets.delete(req.socket)
        upstreamClosed.resolve()
      })
      res.writeHead(200, { "content-type": "application/json" })
      res.write('{"part":1,')
      firstChunkSent.resolve()
    })

    const port = await listenServer(server)

    try {
      const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${port}`)
      const client = new AbortController()
      const response = await liveRoutes.GET(
        new NextRequest("http://dashboard/api/prefixd/v1/mitigations", { signal: client.signal }),
        { params: Promise.resolve({ path: ["v1", "mitigations"] }) },
      )

      expect(response.status).toBe(200)
      expect(clock.pendingCount()).toBe(0)
      await firstChunkSent.promise

      const reader = response.body?.getReader()
      if (!reader) throw new Error("expected response body stream")

      const first = await reader.read()
      expect(first.done).toBe(false)
      expect(new TextDecoder().decode(first.value)).toBe('{"part":1,')

      client.abort()
      await expect(reader.read()).rejects.toMatchObject({ name: "AbortError" })
      await upstreamClosed.promise
    } finally {
      await closeServer(server, sockets)
    }
  })

  it("ends the upstream request without retrying when the client aborts before headers", async () => {
    const server = await startSilentTcpServer()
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
      expect(clock.pendingCount()).toBe(0)
      expect(errorLog).not.toHaveBeenCalled()
    } finally {
      errorLog.mockRestore()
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
      const errorLog = vi.spyOn(console, "error").mockImplementation(() => {})

      try {
        const liveRoutes = await loadRoutesFor(`http://127.0.0.1:${server.port}`)
        let settled = false
        const pending = liveRoutes[method](
          new NextRequest(`http://dashboard/api/prefixd/${path.map(encodeURIComponent).join("/")}`, {
            method,
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ reason: "operator action" }),
          }),
          { params: Promise.resolve({ path: [...path] }) },
        )

        void pending.then(() => {
          settled = true
        })

        await server.waitAccepted(1)
        await clock.advance(expectedTimeoutMs - 1)
        expect(settled).toBe(false)

        await clock.advance(1)
        const response = await pending
        const rawBody = await response.text()
        const body = JSON.parse(rawBody) as { error: string; code?: string }

        expect(response.status).toBe(504)
        expect(server.accepted).toHaveLength(1)
        expect(clock.pendingCount()).toBe(0)
        expect(body.error).toContain("outcome is unknown")
        expect(body.error).not.toMatch(/failed to connect|not saved|nothing happened/i)
        expect(requestOutcomeUnknown(new ApiError(response.status, rawBody))).toBe(true)
      } finally {
        errorLog.mockRestore()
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
        expect(clock.pendingCount()).toBe(0)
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
