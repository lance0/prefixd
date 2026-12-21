# ADR 040: Machine-readable API error codes

## Status

Accepted 2026-12-20. This ADR records the API error-code contract. The first
implementation slice adds the shared code registry, `ErrorResponse` fields,
boundary rejections and OpenAPI schema; route-specific shapes and existing
consumers follow in subsequent slices.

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
  "code": "conflict_active_mitigation",
  "error": "conflict: FlowSpec rule already has an active owner",
  "details": {"reason": "active_owner"}
}
```

`code` is required, snake_case and drawn from the OpenAPI `ApiErrorCode` enum.
`error` is the human-readable, allowlisted message and may change. `details` is
optional bounded context. Existing optional fields stay at the top level where
consumers rely on them: `retry_after_seconds`, `event_outcome` and `withdrawal`.
Multi-error validation lists move under `details.errors` when their route is
migrated.

`ApiErrorCode::status()` is the single HTTP-status table; `PrefixdError::status_code`
derives from it. Codes are stable and never reused. A code has one HTTP status.
New conditions receive a new code rather than overloading an existing one;
renaming or removing a code or changing the envelope is a breaking change.
Clients branch on `code`, not on `error` text.

`standby` and `fence_lost` are distinct. `standby` means no active controller
holds the POP fence; `fence_lost` means a request's fence tenure ended during
work, even if the controller has since regained the fence. Both retain `503`.

The API error boundary always emits `ErrorResponse` with `code` for domain
errors, standby, auth extractors, rate limiting, body deadlines, body limits,
malformed JSON, query/path/body rejections, unknown routes and wrong methods.
Responses that already use a route-specific JSON shape are left untouched in
the first slice. Batch and adapter result envelopes will carry `code` on each
failed item rather than changing their envelope contract; admission previews
will gain `code` when refused or unavailable. OIDC browser routes keep their
303 redirects and stable `sso_error` values.

`docs/reference/api.md` lists the code table and the versioning policy treats
adding a code as additive. Error messages and details never carry secrets,
database driver text, tokens, webhook URLs or untrusted speaker text.

## Consequences

- Integrations can distinguish same-status failures, and OpenAPI publishes the
  complete enum. `standby` and lost-fence failures no longer share one code.
- `ErrorResponse` consumers receive an additive `code` (and optional `details`)
  without removing `error`, `retry_after_seconds` or `event_outcome`.
- Boundary rejections that previously returned empty or plain-text bodies now
  return JSON with a code; callers must parse the documented error shape.
- Route-specific shapes and their consumers are migrated separately. Until
  then, those routes retain their documented bodies.
- Every new error path must choose a registered code and status; tests pin the
  enum-to-status and enum-to-serde-name mapping and OpenAPI drift.
