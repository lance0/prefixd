# ADR 040: Machine-readable API error codes

## Status

Accepted 2026-12-20. This ADR records the API error-code contract. The first
implementation slice adds the shared code registry with typed error causes,
`ErrorResponse` fields, the `/v1` boundary conversion, OpenAPI schema and the
guarded-call turn check. Slice 2 is complete: route-specific responses use
the registry and the dashboard and CLI handle the new withdrawal codes.
Full consumer migration is slice 3.

## Context

API errors are free text. `ErrorResponse` carries only an `error` string plus
optional `retry_after_seconds` and `event_outcome`; `409` alone covers duplicate
events, active-owner conflicts, pending withdrawals, dry-run and marking
ownership, untracked routes, retired admissions, wrong POP, unban mismatches
and scrubber conflicts. Several handlers return status-only or plain-text
failures, and rate-limit, body-timeout, withdrawal, config, scrubber, speaker
and batch responses use different shapes.

The [API versioning policy](../reference/api-versioning.md) classifies
changing error-response structure as breaking. Integrations currently branch on
HTTP status and human wording, which cannot distinguish same-status causes and
breaks when wording changes. prefixd is pre-1.0, so the shared contract should
land before 1.0.

## Decision

Use a flat JSON error body for API errors:

```json
{
  "code": "invalid_body",
  "error": "invalid request body",
  "details": {"reason": "Failed to deserialize the JSON body into the target type: missing field `protocol`"}
}
```

`code` is required, snake_case and drawn from the OpenAPI `ApiErrorCode` enum.
`error` is the human-readable, allowlisted message and may change. `details` is
optional bounded context. The boundary strips control characters from
`details.reason` and limits it to 200 characters. Shared extractors for JSON
bodies, path parameters and query strings name the field or parameter and
the decode category, never the submitted value. A JSON syntax error keeps
only its position. Invalid path and query parameters still return `400`
`validation_failed` on JSON routes. Detector ingest refuses a repeated
object key at any depth rather than reading the last one, including inside
`raw_details`, unknown members and vendor fields no mapping reads: detector
events, single or per batch item, corroborator signals and the Alertmanager,
FastNetMon and generic webhook payloads. A duplicate in one batch item refuses
only that item. `details.field` is
reserved for a later slice. Existing optional fields stay at the top level
where consumers rely on them: `retry_after_seconds`, `event_outcome` and
`withdrawal`. Multi-error validation lists move under `details.errors` when
their route is migrated.

`ApiErrorCode::status()` is the single HTTP-status table; `PrefixdError::status_code`
derives from it. Codes are stable and never reused. A code has one HTTP status,
except the two fallback codes: `validation_failed` may carry any `4xx` status
that has no specific code, and `internal_error` any `5xx` status except `503`.
The boundary never rewrites a status to fit a code; `allows_status` states which
statuses a code may carry, and a test pins that only these two carry more than
one.
New conditions receive a new code rather than overloading an existing one;
renaming or removing a code or changing the envelope is a breaking change.
Clients branch on `code`, not on `error` text.

`PrefixdError::Conflict`, `Unauthorized` and `Forbidden` carry typed causes
(`ConflictCause`, `UnauthorizedCause`, `ForbiddenCause`) set at every creation
site; `code()` matches the cause, never the message text. Rewording a message
cannot change its public code. Pending-withdrawal conflicts share
`conflict_pending_withdrawal` whether they require enforced mode, a speaker
deletion or a blackhole-capable speaker. Identity management maps a signed-in
session requirement to `session_required` and an insufficient role to
`forbidden`. Table tests pin every cause to its code.

`standby` and `fence_lost` are distinct. `standby` means this controller does
not hold the POP fence, while another controller may be active; `fence_lost` means a request's fence tenure ended during
work, even if the controller has since regained the fence. Both retain `503`.
Guarded window issuance and guarded deletion check the request's turn before
the speaker call, so a turn that ended earlier in the request returns
`fence_lost` rather than `standby` and sends nothing. There is no check after
the call: an RPC already sent when the fence is lost may still land, and the
exact-revision delete, the durable `Withdrawing` row and the time-bounded window
let reconciliation settle it. Callers re-check their epoch after each call.

The API error boundary emits `ErrorResponse` with `code` for every empty or
non-JSON `4xx` or `5xx` response on `/v1`, keeping the status, `Retry-After`
and `Allow` headers, response extensions and any framework reason. It preserves
the status of typed responses and leaves 2xx, 207, 303, 101, `/metrics`, static
assets and route-specific JSON shapes untouched. A typed cause supplies the
code where one exists; remaining status-only routes fall back to the generic
code for their status: `validation_failed`, `authentication_required`,
`forbidden`, `not_found`, `conflict`, `rate_limited`, `unavailable`, or
`internal_error` for any other server error. `validation_failed` and
`internal_error` keep the response's own status. No route emits a bare `409`
today, so `conflict` is a fallback only; the operations scheduler's internal
incident race also uses it, and no route returns that. The fallback never guesses a
specific cause, and no fallback code duplicates a typed one. The auth guards
remain an explicit fallback because their handlers return status codes; the
mitigation lookup, login, logout, account management and notification
preferences use typed errors. Codes not yet emitted are documented as reserved:
`no_playbook_found` and `automation_paused`. `upstream_unreachable` (`502`) is
registered for the dashboard proxy, which sends it when it cannot reach the
controller; the controller never emits it. Scrubber errors keep `error`;
withdrawals keep `withdrawal` and the original operation metadata. Batch and
adapter result envelopes carry `code` on failed items. Admission previews
include `code` when refused or unavailable. Configuration validation puts
the per-field messages under `details.errors`. OIDC browser
routes keep their 303 redirects and stable `sso_error` values.

`docs/reference/api.md` lists the code table and the versioning policy treats
adding a code as additive. Error messages and details never carry secrets,
database driver text, tokens, webhook URLs or untrusted speaker text.

## Consequences

- Integrations can distinguish same-status failures, and OpenAPI publishes the
  complete enum. `standby` and lost-fence failures no longer share one code.
- `ErrorResponse` consumers receive an additive `code` (and optional `details`)
  without removing `error`, `retry_after_seconds` or `event_outcome`.
- Empty or plain-text error bodies on `/v1` now return JSON with a code while
  keeping their status and headers; callers must parse the documented error
  shape. Framework detail is retained in `details.reason`.
- Clients use `withdrawal` to decide whether a withdrawal was saved. The
  registered `code` identifies the cause, not the outcome.
- Every new error path must choose a registered code and status; tests pin the
  enum-to-status and enum-to-serde-name mapping, cause-to-code tables, OpenAPI
  drift and the `/v1` route error-body walk.
