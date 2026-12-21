import { describe, expect, it } from "vitest"
import { bulkWithdrawMitigations, withdrawMitigation, type JsonValue } from "@/lib/api"
import withdrawalNotSaved from "@/lib/withdrawal-not-saved.json"
import { json, useFakeController } from "./support/fake-controller"

const controller = useFakeController()

const first = "00000000-0000-4000-8000-000000000001"
const second = "00000000-0000-4000-8000-000000000002"
const third = "00000000-0000-4000-8000-000000000003"
const fourth = "00000000-0000-4000-8000-000000000004"

const pendingFields = {
  requested_at: "2026-12-20T10:00:00Z",
  operation_id: "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
  actor: "alice",
  reason: "alice: false positive",
}

function singleRoute(body: JsonValue, status = 200) {
  controller.route("POST", `/v1/mitigations/${first}/withdraw`, () => json(body, status))
}

describe("withdrawMitigation outcomes", () => {
  it("requires a 200 terminal mitigation for the requested ID", async () => {
    singleRoute({ mitigation_id: first, status: "withdrawn" })
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({
      outcome: "withdrawn",
      mitigation: { mitigation_id: first, status: "withdrawn" },
    })

    singleRoute({ mitigation_id: second, status: "withdrawn" })
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })

    singleRoute({ mitigation_id: first, status: "active" })
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
  })

  it("returns pending metadata from a well-formed 202", async () => {
    singleRoute({ mitigation_id: first, status: "active", withdrawal: "pending", ...pendingFields }, 202)
    await expect(withdrawMitigation(first, "resolved")).resolves.toEqual({
      outcome: "pending",
      mitigation_id: first,
      status: "active",
      pending: pendingFields,
    })
  })

  it.each([
    ["wrong ID", { mitigation_id: second, status: "active", withdrawal: "pending", ...pendingFields }],
    ["wrong phase", { mitigation_id: first, status: "active", withdrawal: "done", ...pendingFields }],
    ["bad status", { mitigation_id: first, status: "withdrawn", withdrawal: "pending", ...pendingFields }],
    ["missing operation", { mitigation_id: first, status: "active", withdrawal: "pending", ...pendingFields, operation_id: "" }],
    ["missing actor", { mitigation_id: first, status: "active", withdrawal: "pending", ...pendingFields, actor: null }],
    ["bad time", { mitigation_id: first, status: "active", withdrawal: "pending", ...pendingFields, requested_at: "not-a-date" }],
  ])("treats a malformed 202 (%s) as unknown", async (_label, body) => {
    singleRoute(body, 202)
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
  })

  it("maps only a valid not-saved error body to not_saved", async () => {
    singleRoute({ error: "mitigation is not active", code: "mitigation_not_active", withdrawal: "not_saved" }, 400)
    await expect(withdrawMitigation(first, "resolved")).resolves.toEqual({
      outcome: "not_saved",
      error: "mitigation is not active",
      code: "mitigation_not_active",
    })

    singleRoute({ error: "withdrawal attempt before commit failed", code: "storage_unavailable", withdrawal: "not_saved" }, 503)
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "not_saved" })
  })

  it("reports unknown from a 503 unknown body and from malformed or bare failures", async () => {
    singleRoute({ error: "commit answer lost", code: "withdrawal_unknown", withdrawal: "unknown" }, 503)
    await expect(withdrawMitigation(first, "resolved")).resolves.toEqual({
      outcome: "unknown",
      error: "commit answer lost",
      code: "withdrawal_unknown",
    })

    singleRoute({ error: "lost", withdrawal: "not_saved", code: "mutation_outcome_unknown" }, 500)
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })

    for (const code of ["not_active", "withdrawal_incomplete", "invalid_reason", "no_such_code"]) {
      singleRoute({ error: "not saved", withdrawal: "not_saved", code }, 503)
      await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
    }

    singleRoute({ error: "lost", withdrawal: "not_saved" }, 500)
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })

    controller.route("POST", `/v1/mitigations/${first}/withdraw`, () => new Response("gateway", { status: 504 }))
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
  })
})

describe("bulkWithdrawMitigations outcomes", () => {
  it("parses all four item outcomes and pending metadata top-level", async () => {
    controller.route("POST", "/v1/mitigations/withdraw", () => json({
      withdrawn: 1,
      pending: 1,
      failed: 1,
      unknown: 1,
      results: [
        { mitigation_id: first, status: "withdrawn" },
        { mitigation_id: second, status: "pending", mitigation_status: "escalated", ...pendingFields },
        { mitigation_id: third, status: "not_saved", error: "mitigation is not active", code: "mitigation_not_active" },
        { mitigation_id: fourth, status: "unknown", error: "commit answer lost", code: "withdrawal_unknown" },
      ],
    }))

    await expect(bulkWithdrawMitigations([first, second, third, fourth], "resolved")).resolves.toEqual({
      outcome: "response",
      response: {
        withdrawn: 1,
        pending: 1,
        failed: 1,
        unknown: 1,
        results: [
          { mitigation_id: first, status: "withdrawn" },
          { mitigation_id: second, status: "pending", mitigation_status: "escalated", pending: pendingFields },
          { mitigation_id: third, status: "not_saved", error: "mitigation is not active", code: "mitigation_not_active" },
          { mitigation_id: fourth, status: "unknown", error: "commit answer lost", code: "withdrawal_unknown" },
        ],
      },
    })
  })

  it("treats missing and malformed items as unknown for those targets only", async () => {
    controller.route("POST", "/v1/mitigations/withdraw", () => json({
      withdrawn: 1,
      pending: 0,
      failed: 0,
      unknown: 0,
      results: [
        { mitigation_id: first, status: "withdrawn" },
        { mitigation_id: second, status: "pending", mitigation_status: "active" },
      ],
    }))

    const result = await bulkWithdrawMitigations([first, second, third], "resolved")

    expect(result).toMatchObject({
      outcome: "response",
      response: {
        withdrawn: 1,
        pending: 0,
        failed: 0,
        unknown: 2,
        results: [
          { mitigation_id: first, status: "withdrawn" },
          { mitigation_id: second, status: "unknown" },
          { mitigation_id: third, status: "unknown" },
        ],
      },
    })
  })

  it.each([
    ["empty body", null],
    ["missing counts", { results: [] }],
    ["wrong ID", { withdrawn: 1, pending: 0, failed: 0, unknown: 0, results: [{ mitigation_id: second, status: "withdrawn" }] }],
  ])("treats a malformed 200 bulk response (%s) as unknown", async (_label, body) => {
    controller.route("POST", "/v1/mitigations/withdraw", () => body === null ? new Response("", { status: 200 }) : json(body))
    await expect(bulkWithdrawMitigations([first], "resolved")).resolves.toMatchObject({ outcome: "unknown" })
  })

  it("maps whole-request errors from the same contract as single withdrawals", async () => {
    controller.route("POST", "/v1/mitigations/withdraw", () => json({
      error: "reason is required",
      code: "validation_failed",
      withdrawal: "not_saved",
    }, 400))
    await expect(bulkWithdrawMitigations([first, second], "resolved")).resolves.toEqual({
      outcome: "not_saved",
      error: "reason is required",
      code: "validation_failed",
    })

    controller.route("POST", "/v1/mitigations/withdraw", () => new Response("gateway", { status: 502 }))
    await expect(bulkWithdrawMitigations([first, second], "resolved")).resolves.toMatchObject({ outcome: "unknown" })
  })
})

describe("withdrawal refusal classification", () => {
  function bulkItem(code: string) {
    controller.route("POST", "/v1/mitigations/withdraw", () => json({
      withdrawn: 0,
      pending: 0,
      failed: 1,
      unknown: 0,
      results: [{ mitigation_id: first, status: "not_saved", error: "not saved", code }],
    }))
  }

  it.each(["mutation_outcome_unknown", "withdrawal_unknown", "no_such_code"])(
    "reads a bulk not_saved item with %s as unknown",
    async (code) => {
      bulkItem(code)
      await expect(bulkWithdrawMitigations([first], "resolved")).resolves.toEqual({
        outcome: "response",
        response: { withdrawn: 0, pending: 0, failed: 0, unknown: 1, results: [{ mitigation_id: first, status: "unknown" }] },
      })
    },
  )

  it.each([
    ["internal_error", 503],
    ["storage_unavailable", 500],
    ["quota_exceeded", 422],
  ])("reads a single not_saved %s at %i as unknown", async (code, status) => {
    singleRoute({ error: "not saved", withdrawal: "not_saved", code }, status)
    await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
  })

  it.each([
    ["conflict_active_mitigation", 409],
    ["conflict_withdrawal_state", 409],
    ["conflict_speaker_target", 409],
    ["internal_error", 500],
    ["storage_unavailable", 503],
    ["lookup_unavailable", 503],
    ["fence_lost", 503],
    ["invalid_body", 422],
    ["validation_failed", 400],
    ["not_found", 404],
  ])("reads a single not_saved %s at %i as a refusal", async (code, status) => {
    singleRoute({ error: "not saved", withdrawal: "not_saved", code }, status)
    await expect(withdrawMitigation(first, "resolved")).resolves.toEqual({ outcome: "not_saved", error: "not saved", code })
  })
})

describe("withdrawal refusals follow the controller's not-saved set", () => {
  const confirmed = Object.entries(withdrawalNotSaved)

  it.each(confirmed)("reads not_saved %s at %i as a refusal on single and bulk", async (code, status) => {
    singleRoute({ error: "not saved", withdrawal: "not_saved", code }, status)
    await expect(withdrawMitigation(first, "resolved")).resolves.toEqual({ outcome: "not_saved", error: "not saved", code })

    controller.route("POST", "/v1/mitigations/withdraw", () => json({
      withdrawn: 0, pending: 0, failed: 1, unknown: 0,
      results: [{ mitigation_id: first, status: "not_saved", error: "not saved", code }],
    }))
    await expect(bulkWithdrawMitigations([first], "resolved")).resolves.toMatchObject({
      response: { failed: 1, unknown: 0 },
    })
  })

  it.each(confirmed.filter(([code]) => code !== "validation_failed"))(
    "reads not_saved %s at any other status as unknown",
    async (code, status) => {
      for (const other of [400, 409, 422, 500, 502, 503]) {
        if (other === status) continue
        singleRoute({ error: "not saved", withdrawal: "not_saved", code }, other)
        await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
      }
    },
  )

  it.each(["conflict_pending_withdrawal", "conflict_lifetime_state", "retired_at_admission", "config_invalid", "withdrawal_incomplete"])(
    "reads not_saved %s, outside the set, as unknown",
    async (code) => {
      for (const status of [409, 422, 503]) {
        singleRoute({ error: "not saved", withdrawal: "not_saved", code }, status)
        await expect(withdrawMitigation(first, "resolved")).resolves.toMatchObject({ outcome: "unknown" })
      }
    },
  )
})
