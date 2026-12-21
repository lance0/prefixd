# ADR 040: Machine-readable API error codes

## Status

Accepted 2026-12-20. This ADR records the API error-code contract. The first
implementation slice adds the shared code registry with typed error causes,
`ErrorResponse` fields, the `/v1` boundary conversion, OpenAPI schema and the
guarded-call turn check. Slice 2 is complete: route-specific responses use
the registry and the dashboard and CLI handle the new withdrawal codes.
Full consumer migration is slice 3.

Status note 2026-12-21: implemented and complete. PR #671 added the shared
registry, `/v1` boundary conversion, `ErrorResponse` fields and OpenAPI schema;
PR #678 moved route-specific responses to the registry; PR #694 moved the CLI,
FastNetMon script and dashboard to typed codes and the withdrawal marker;
PR #702 added the marker to diversion withdrawal errors and moved the
diversion consumers, the dashboard and `prefixdctl diversions withdraw`, to
read it. No consumer migration remains.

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

## Implementation note 2026-12-21: codes and withdrawal outcomes

[src/error.rs](../../src/error.rs) defines the stable registry as
`ApiErrorCode`, with snake_case variant names as the wire values and
`ApiErrorCode::ALL` listing every code in declaration order. `status()` is the
single code-to-HTTP-status table, `allows_status()` names the two fallback
exceptions (`validation_failed` may carry any `4xx`; `internal_error` any `5xx`
except `503`), and `PrefixdError::code()` and `status_code()` derive from that
table. Typed causes (`ConflictCause`, `UnauthorizedCause`, `ForbiddenCause`,
`GuardrailError`) map to codes by cause, never by message text. Tests pin the
variant names, status table, cause mappings and OpenAPI enum. The complete
stable list, fallback and reserved-code rules are in
[docs/reference/api.md](../reference/api.md#error-codes); adding a code
is additive, while renaming or removing one or changing the error envelope is
breaking. Clients branch on `code`, not on `error` text.

Withdrawal routes add a second field, `withdrawal`, because a code names the
cause and not whether this attempt saved intent. Both operator withdrawal
routes carry it: `POST /v1/mitigations/{id}/withdraw` through
`WithdrawalError` and its `202` `PendingWithdrawalAnswer`, and
`POST /v1/diversions/{id}/withdraw` through `DiversionWithdrawalError`
([src/api/handlers/withdrawal.rs](../../src/api/handlers/withdrawal.rs),
[docs/reference/api.md](../reference/api.md#withdraw-mitigation),
[docs/reference/api.md](../reference/api.md#manual-scrubber-diversion)). All
three share one type, `WithdrawalOutcome` in [src/error.rs](../../src/error.rs),
and OpenAPI publishes one schema for it:

- `pending`: intent is saved, but completion is unconfirmed and may already
  have happened. A mitigation withdrawal sends `pending` only in its `202`
  answer, never in an error; only a `200` with the terminal mitigation is done.
  The `202` retains the original `operation_id`, `requested_at`, actor and
  reason, and a repeat while pending returns the same values and sends no
  second speaker RPC from that request. A diversion withdrawal error can carry
  `pending` after a committed save, for example a post-save `fence_lost`,
  `conflict_scrubber_state` or `mutation_outcome_unknown`.
- `not_saved`: this attempt saved no withdrawal and sent no delete, though it
  does not promise the rule is still installed or that no earlier request
  exists. The allowed codes are per route. A mitigation withdrawal sends
  `not_saved` only for a code in `ApiErrorCode::WITHDRAWAL_NOT_SAVED` at a
  status where `confirms_withdrawal_refusal(status)` is true. That predicate
  requires membership in `WITHDRAWAL_NOT_SAVED`, `allows_status(status)`, and
  for `internal_error` exactly `500` (stored-data decode failures keep `500`).
  A diversion withdrawal uses `confirms_diversion_withdrawal_refusal`, which
  is the mitigation set plus `conflict_scrubber_state`, enforced in
  `DiversionWithdrawalError::refused`. The dashboard mirrors the mitigation
  list in `frontend/lib/withdrawal-not-saved.json`, and a test keeps the two
  lists equal.
- `unknown`: the outcome is unconfirmed. Sources are a lost initial withdrawal
  COMMIT reply (`503` `withdrawal_unknown`), a session-layer failure that may
  have replaced the handler's answer (`500` `mutation_outcome_unknown`), any
  other non-`503` `5xx` reaching the withdrawal boundary unclassified
  (`withdrawal_refusal`, `diversion_withdrawal_refusal`), and any refusal
  whose code the route's predicate does not accept (`refused`). On a
  diversion withdrawal, a storage failure before COMMIT is `not_saved`; only
  an unconfirmed COMMIT is `unknown`, as `503` `withdrawal_unknown` or `503`
  `fence_lost` when the turn also ended
  ([src/scrubber/controller.rs](../../src/scrubber/controller.rs),
  [src/scrubber/api.rs](../../src/scrubber/api.rs)). A controller error not
  classified at its site defaults to `unknown` through
  `From<PrefixdError> for DiversionWithdrawalFailure`. Clients must
  check the mitigation or diversion detail, terminal status and audit before
  retrying and must never recreate the rule. A `not_saved` answer whose code
  the route does not accept at that status is treated as unknown.

On a diversion withdrawal, `fence_lost` can mean `not_saved`, `unknown` or
`pending`, and `conflict_scrubber_state` can mean `not_saved` or `pending`, so
clients read `withdrawal`, not the code alone.

Bulk withdrawal uses the same marker per item: item statuses are `withdrawn`,
`pending`, `not_saved` and `unknown`, with `failed` counting only `not_saved`
items and `unknown` counting uncertain items. Clients read `withdrawal`, or the
bulk item status, before deciding to retry or recreate; HTTP status alone does
not distinguish a saved withdrawal from an unsaved or uncertain one.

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
