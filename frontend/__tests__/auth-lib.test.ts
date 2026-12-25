// @vitest-environment node

import { afterEach, describe, expect, it, vi } from "vitest"
import { login, getCurrentUser, type OperatorResponse } from "@/lib/auth"

const originalFetch = globalThis.fetch

/** A documented operator payload, a partial one, or an error body. */
type AuthWireBody = Partial<OperatorResponse> | { error: string }

function mockFetch(body: AuthWireBody, status: number) {
  const fetchMock = vi.fn<typeof fetch>(async () => new Response(JSON.stringify(body), { status }))

  globalThis.fetch = fetchMock

  return fetchMock
}

afterEach(() => {
  globalThis.fetch = originalFetch
})

describe("auth API responses", () => {
  // Backend sends a flat snake_case operator (/v1/auth/login, /v1/auth/me).
  // Reading `data.operator` left the dashboard with `undefined`, which hid the
  // user menu (no sign-out) and dropped the role for permission checks.
  const wire: OperatorResponse = { operator_id: "abc-123", username: "admin", role: "admin" }

  it("maps the login response to an Operator", async () => {
    mockFetch(wire, 200)

    await expect(login({ username: "admin", password: "pw" })).resolves.toEqual({
      id: "abc-123",
      username: "admin",
      role: "admin",
    })
  })

  it("maps the current-user response to an Operator", async () => {
    mockFetch(wire, 200)

    await expect(getCurrentUser()).resolves.toEqual({
      id: "abc-123",
      username: "admin",
      role: "admin",
    })
  })

  it("returns null for an unauthenticated session", async () => {
    mockFetch({ error: "unauthorized" }, 401)

    await expect(getCurrentUser()).resolves.toBeNull()
  })

  it("returns null for a forbidden session check, as before", async () => {
    mockFetch({ error: "forbidden" }, 403)

    await expect(getCurrentUser()).resolves.toBeNull()
  })

  it("throws a retryable API error when the session lookup is unavailable", async () => {
    mockFetch({ error: "session lookup timed out" }, 503)

    await expect(getCurrentUser()).rejects.toThrow("API error 503: failed to get current user")
  })

  it("treats a proxy 504 timeout as retryable for session check and unreachable for login", async () => {
    mockFetch({ error: "Controller did not answer in time" }, 504)
    await expect(getCurrentUser()).rejects.toThrow("API error 504: failed to get current user")

    mockFetch({ error: "The controller did not answer. The outcome is unknown; refresh before retrying." }, 504)
    await expect(login({ username: "admin", password: "pw" })).rejects.toThrow(
      "Can't reach the controller. Check your connection and try again.",
    )
  })

  it("throws when the controller cannot be reached", async () => {
    globalThis.fetch = vi.fn<typeof fetch>(async () => {
      throw new TypeError("Failed to fetch")
    })

    await expect(getCurrentUser()).rejects.toThrow("Failed to reach the controller")
  })

  it("returns null for malformed JSON in a successful response", async () => {
    globalThis.fetch = vi.fn<typeof fetch>(async () => new Response("{not-json", { status: 200 }))

    await expect(getCurrentUser()).resolves.toBeNull()
  })

  it("throws when reading a successful response body fails", async () => {
    const response = new Response("{}", { status: 200 })

    Object.defineProperty(response, "json", { value: () => Promise.reject(new TypeError("network error")) })
    globalThis.fetch = vi.fn<typeof fetch>(async () => response)

    await expect(getCurrentUser()).rejects.toThrow("Failed to reach the controller")
  })

  it("returns null when the operator payload is not the documented shape", async () => {
    mockFetch({ username: "admin", role: "admin" }, 200)

    await expect(getCurrentUser()).resolves.toBeNull()
  })
})
