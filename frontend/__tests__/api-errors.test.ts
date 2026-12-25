import { afterEach, assert, describe, expect, it, vi } from "vitest"
import {
  ApiError,
  apiErrorCode,
  apiErrorMessage,
  apiErrorRefused,
  apiErrorStatus,
  FENCE_LOST_MESSAGE,
  getHealth,
  type JsonValue,
  isAuthenticationFailure,
  isNotFound,
  requestOutcomeUnknown,
  serverErrors,
  STANDBY_MESSAGE,
  UnansweredRequestError,
} from "@/lib/api"

function error(status: number, body: JsonValue): ApiError {
  return new ApiError(status, JSON.stringify(body))
}

describe("ApiError contract fields", () => {
  it("reads code, error, details.errors, withdrawal, event_outcome and retry_after_seconds", () => {
    const parsed = error(409, {
      code: "duplicate_event",
      error: "duplicate event",
      details: { reason: "already recorded", errors: ["first", "second"] },
      withdrawal: "not_saved",
      event_outcome: { outcome: "mitigated", outcome_reason: null, port_coverage: null },
      retry_after_seconds: 12,
    })

    expect(apiErrorCode(parsed)).toBe("duplicate_event")
    expect(parsed.status).toBe(409)
    expect(parsed.error).toBe("duplicate event")
    expect(parsed.detailErrors).toEqual([])
    expect(parsed.withdrawal).toBe("unknown")
    expect(parsed.eventOutcome).toEqual({ outcome: "mitigated", outcome_reason: null, port_coverage: null })
    expect(parsed.retry_after_seconds).toBe(12)
    expect(serverErrors(parsed)).toEqual(["duplicate event"])
    expect(error(409, { code: "conflict_scrubber_state", error: "scrubber intent changed", withdrawal: "pending" }).withdrawal).toBe("pending")
  })

  it.each([
    ["future_refusal", 409, "unknown"],
    ["constructor", 409, "unknown"],
    ["conflict_scrubber_state", 503, "unknown"],
    ["conflict_scrubber_state", 409, "not_saved"],
    ["storage_unavailable", 503, "not_saved"],
    ["validation_failed", 422, "not_saved"],
    ["validation_failed", 500, "unknown"],
    ["internal_error", 500, "not_saved"],
    ["internal_error", 501, "unknown"],
    ["withdrawal_unknown", 503, "unknown"],
    ["internal_error", 503, "unknown"],
  ] as const)("reads a not_saved marker with %s at %i as %s", (code, status, expected) => {
    const parsed = error(status, { code, error: "request rejected", withdrawal: "not_saved" })

    expect(parsed.withdrawal).toBe(expected)
    expect(parsed.code).toBe(code)
    expect(parsed.error).toBe("request rejected")
  })

  it("shows the readable error field without trusting structured fields when code is missing or invalid", () => {
    const cases: JsonValue[] = [
      { error: "quota exceeded", details: { errors: ["submitted value"], reason: "submitted value" }, withdrawal: "not_saved", event_outcome: { outcome: "mitigated" }, retry_after_seconds: 12, echo: "submitted value" },
      { code: "Quota_Exceeded", error: "quota exceeded", details: { errors: ["submitted value"] }, echo: "submitted value" },
      { code: "", error: "quota exceeded" },
      { code: 7, error: "quota exceeded" },
    ]

    for (const body of cases) {
      const parsed = error(422, body)

      expect(parsed.code).toBeNull()
      expect(parsed.error).toBe("quota exceeded")
      expect(parsed.detailErrors).toEqual([])
      expect(parsed.withdrawal).toBeNull()
      expect(parsed.eventOutcome).toBeNull()
      expect(parsed.retry_after_seconds).toBeNull()
      expect(apiErrorMessage(parsed)).toBe("quota exceeded")
      expect(apiErrorMessage(parsed)).not.toContain("submitted value")
      expect(apiErrorMessage(parsed)).not.toContain('"error"')
      expect(apiErrorRefused(parsed)).toBe(false)
      expect(serverErrors(parsed)).toEqual(["quota exceeded"])
    }
  })

  it("never puts a raw non-JSON body in the error message or display text", () => {
    const parsed = new ApiError(503, "submitted value 203.0.113.10")

    expect(parsed.code).toBeNull()
    expect(parsed.error).toBeNull()
    expect(apiErrorStatus(parsed)).toBe(503)
    expect(parsed.message).toBe("API error 503")
    expect(apiErrorMessage(parsed)).toBe("API error 503")
    expect(apiErrorMessage(parsed)).not.toContain("submitted value")
    expect(serverErrors(parsed)).toEqual(["API error 503"])
  })

  it("does not infer a status from exception text", () => {
    expect(apiErrorStatus(new Error("API error 503: failed to get current user"))).toBeNull()
    expect(apiErrorStatus(new TypeError("Failed to fetch"))).toBeNull()
  })
})

describe("code-driven error meanings", () => {
  it("maps rate_limited to retry_after_seconds and ignores the server wording", () => {
    expect(apiErrorMessage(error(429, { code: "rate_limited", error: "rate_limited", retry_after_seconds: 12 })))
      .toBe("Too many requests. Retry after 12 seconds.")
    expect(apiErrorMessage(error(429, { code: "rate_limited", error: "rate_limited", retry_after_seconds: 1 })))
      .toBe("Too many requests. Retry after 1 second.")
    expect(apiErrorMessage(error(429, { code: "rate_limited", error: "rate_limited", retry_after_seconds: -1 })))
      .toBe("Too many requests. Wait a moment, then try again.")
    // Negative controls: missing or wrong code does not produce rate-limit copy.
    expect(apiErrorMessage(error(429, { error: "rate_limited", retry_after_seconds: 12 })))
      .toBe("rate_limited")
    expect(apiErrorMessage(error(429, { code: "quota_exceeded", error: "quota exceeded: active (5/5)", retry_after_seconds: 12 })))
      .toBe("quota exceeded: active (5/5)")
  })

  it("keeps standby and fence_lost distinct by code", () => {
    expect(apiErrorMessage(error(503, { code: "standby", error: "server wording may change" }))).toBe(STANDBY_MESSAGE)
    expect(apiErrorMessage(error(503, { code: "fence_lost", error: "server wording may change" }))).toBe(FENCE_LOST_MESSAGE)
    expect(STANDBY_MESSAGE).not.toBe(FENCE_LOST_MESSAGE)
    expect(apiErrorRefused(error(503, { code: "standby" }))).toBe(true)
    expect(apiErrorRefused(error(503, { code: "fence_lost" }))).toBe(true)
    // Negative controls: missing or wrong code leaves the server text instead of a banner.
    expect(apiErrorMessage(error(503, { error: "server wording may change" }))).toBe("server wording may change")
    expect(apiErrorMessage(error(503, { code: "storage_unavailable", error: "database unavailable" })))
      .toBe("database unavailable")
    expect(apiErrorRefused(error(503, { code: "storage_unavailable", error: "database unavailable" }))).toBe(false)
  })

  it("treats coded quota and guardrail refusals as refusals, not unknown outcomes", () => {
    for (const [code, message] of [
      ["quota_exceeded", "quota exceeded: active (8/8)"],
      ["new_mitigation_rate_exceeded", "new mitigation rate exceeded: 5 created at this POP in the last 60s (max_new_per_minute=5)"],
      ["safelisted", "IP 203.0.113.10 is safelisted"],
      ["ttl_out_of_bounds", "TTL 10s out of bounds (min=30, max=1800)"],
      ["packet_length_match_not_allowed", "packet length matching not allowed (guardrails.allow_packet_length_match=false)"],
    ] as const) {
      const refusal = error(422, { code, error: message })

      expect(apiErrorRefused(refusal)).toBe(true)
      expect(requestOutcomeUnknown(refusal)).toBe(false)
      expect(apiErrorMessage(refusal)).toBe(message)
      expect(apiErrorRefused(error(422, { error: message }))).toBe(false)
      expect(apiErrorRefused(error(422, { code: "internal_error", error: message }))).toBe(false)
    }
  })

  it("flags only coded mutation-unknown causes and transport/gateway failures as unknown", () => {
    expect(requestOutcomeUnknown(error(500, { code: "mutation_outcome_unknown", error: "lost" }))).toBe(true)
    expect(requestOutcomeUnknown(error(503, { code: "withdrawal_unknown", error: "lost" }))).toBe(true)
    expect(requestOutcomeUnknown(error(503, { code: "creation_unknown", error: "lost" }))).toBe(true)
    expect(requestOutcomeUnknown(error(502, { code: "upstream_unreachable", error: "Failed to connect to backend" }))).toBe(true)
    expect(requestOutcomeUnknown(new ApiError(502, "gateway error"))).toBe(true)
    expect(requestOutcomeUnknown(new ApiError(504, "gateway timeout"))).toBe(true)
    expect(requestOutcomeUnknown(new UnansweredRequestError("no answer"))).toBe(true)
    expect(requestOutcomeUnknown(error(500, { error: "lost" }))).toBe(false)
    expect(requestOutcomeUnknown(error(500, { code: "internal_error", error: "lost" }))).toBe(false)
    expect(requestOutcomeUnknown(error(503, { code: "standby", error: "standby" }))).toBe(false)
    const proxy = error(502, { code: "upstream_unreachable", error: "Failed to connect to backend" })
    expect(apiErrorMessage(proxy)).toBe("Failed to connect to backend")
    expect(apiErrorRefused(proxy)).toBe(false)
  })

  it("recognizes not-found only from the not_found code", () => {
    expect(isNotFound(error(404, { code: "not_found", error: "missing" }))).toBe(true)
    expect(isNotFound(error(404, { code: "route_not_found", error: "missing" }))).toBe(false)
    expect(isNotFound(error(404, { error: "missing" }))).toBe(false)
    expect(isNotFound(new Error("API error 404: not found"))).toBe(false)
  })

  it("recognizes authentication failures only from coded 401 causes", () => {
    expect(isAuthenticationFailure(error(401, { code: "session_ended", error: "ended" }))).toBe(true)
    expect(isAuthenticationFailure(error(401, { code: "authentication_required", error: "auth" }))).toBe(true)
    expect(isAuthenticationFailure(error(403, { code: "forbidden", error: "no" }))).toBe(false)
    expect(isAuthenticationFailure(error(401, { error: "401" }))).toBe(false)
    expect(isAuthenticationFailure(new Error("API error 401: unauthorized"))).toBe(false)
  })

  it("reads validation details only from a coded envelope and keeps a status-only fallback", () => {
    expect(serverErrors(error(400, {
      code: "validation_failed",
      error: "invalid config",
      details: { errors: ["field a", "field b"] },
    }))).toEqual(["field a", "field b"])
    expect(serverErrors(error(400, { code: "not_found", error: "missing" }))).toEqual(["missing"])
    expect(serverErrors(error(400, { code: "not_found", error: "missing", details: { errors: ["submitted value"] } }))).toEqual(["missing"])
  })
})

describe("doFetch error contract", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("carries status, code, error and retry_after_seconds on a typed error", async () => {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      code: "rate_limited",
      error: "Too many requests",
      retry_after_seconds: 12,
    }), { status: 429, headers: { "Content-Type": "application/json" } })))

    await expect(getHealth()).rejects.toMatchObject({
      status: 429,
      code: "rate_limited",
      error: "Too many requests",
      retry_after_seconds: 12,
      message: "API error 429: Too many requests",
    })
  })

  it("dispatches expiry only on coded authentication failures", async () => {
    const expired = vi.fn()

    window.addEventListener("prefixd:auth-expired", expired)

    try {
      for (const code of [undefined, "validation_failed", "session_ended"]) {
        vi.stubGlobal("fetch", vi.fn(async () => Response.json({ code, error: "same" }, { status: 401 })))
        await expect(getHealth()).rejects.toBeInstanceOf(ApiError)
        expect(expired).toHaveBeenCalledTimes(code === "session_ended" ? 1 : 0)
      }
    } finally {
      window.removeEventListener("prefixd:auth-expired", expired)
    }
  })

  it("shows the error field from uncoded JSON and never the body or extra fields", async () => {
    vi.stubGlobal("fetch", vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      error: "invalid request",
      details: { reason: "submitted value 203.0.113.10" },
      echo: "submitted value 203.0.113.10",
    }), { status: 422, headers: { "Content-Type": "application/json" } })))

    const failure = await getHealth().catch((error: unknown) => error)

    assert(failure instanceof ApiError)
    expect(failure).toMatchObject({ status: 422, code: null, error: "invalid request" })
    expect(JSON.stringify(failure)).not.toContain("submitted value")
    expect(apiErrorMessage(failure)).toBe("invalid request")
    expect(apiErrorMessage(failure)).not.toContain("submitted value")
    expect(apiErrorMessage(failure)).not.toContain('"error"')
  })
})
