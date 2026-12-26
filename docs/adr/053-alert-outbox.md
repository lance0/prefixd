# ADR 053: Durable alert delivery in PostgreSQL

**Accepted with the changes below, 2026-12-26. Design only.**

## Context

Alert delivery today is best-effort and lives only in the active controller's memory.
`AlertingService::notify` marks an in-memory incident resolve, spawns one task per matching destination,
and returns whether a destination semaphore had room. `send_with_retry` makes up to three attempts with a
10 s timeout. A crash, restart, failover or full semaphore can lose the alert, with no durable record.

State changes commit to PostgreSQL before `notify` runs:

- `admit_mitigation` inserts the mitigation, audit row and ban link in one transaction;
  `publish_mitigation_created` then sends `mitigation.created`.
- `finish_withdrawal` updates the mitigation, completes the withdrawal request and writes the audit row
  in one transaction; the speaker delete happened before this transaction. Callers then send
  `mitigation.withdrawn` or `mitigation.expired`.
- `record_operations_degraded` and `resolve_operations_incident` move an incident inside `incident_write`;
  the scheduler then sends `operations.degraded`/`operations.recovered`.
- `attack.unprotected`, `attack.ending`, `event.outgoing_only`, `event.not_owned` and warning windows are
  derived or sent from memory; quiet state resets on restart.
- `test` calls `dispatch` synchronously and returns per-destination results.

The controller fence belongs to one location and speaker. One database can hold several locations, and each controller's alerting config is per controller. `saved_index` is an API/list position, not an identity. Secrets are inline or in named environment variables and must never enter rows or logs. `alerting.yaml`, when present, replaces the inline `alerting:` block in `prefixd.yaml`.

## Decision

Store rule and operations notifications in a PostgreSQL outbox. V1 is deliberately small; derived warnings, dashboard and admin API come later without changing tables.
Delivery is best-effort post-commit, never blocking or undoing a state change; failures are logged and counted.

### 1. Location and destination identity

Every notification and delivery row carries the **location** (POP); only the controller for that location selects or updates its rows, and destination lookup uses only that controller's config. A location has one active controller; another location on the same database never sees or resolves its rows. Existing in-memory warning windows stay per controller/location; a later durable warning key includes the location.

Destinations need no new config field and no migration. A destination key is a keyed digest (HMAC-SHA256) over the location and canonical recipient fields: type, endpoint, resolved credential values, chat/channel ID, headers and secret. Filter fields (`events`, `operations`) are excluded, so filter edits and reordering keep the key. Changing any recipient field, including an env-provided credential value, changes the key automatically, so pending alerts for the old key can never reach the new recipient. The key is a derived UUID/hex value, not the URL/token; no recipient secret is stored in rows or logs. The HMAC key is a random value provisioned once in the database's private outbox metadata and shared by controllers on that database; rotating it treats every old pending key as removed. A backup containing both the key and the rows can still test guesses of low-entropy recipient fields, so the digest does not protect them then.

| Option | Why rejected or chosen |
|---|---|
| Position / `saved_index` | Reordering and edits change identity; cannot detect recipient change. |
| Unkeyed digest of recipient | Stable, but rows/backups carry a guessable verifier for URLs/tokens. |
| Keyed digest (chosen) | No config field, rotates on recipient change; no plaintext secrets in rows, but a backup with the key permits guessing low-entropy fields. |

An unchanged `alerting.yaml` or inline block keeps sending every alert after upgrade; start and reload never fail for lack of an ID and never rewrite the file. Existing destination secret validation is unchanged. `PUT` existing destinations are matched by saved position only for secret retention; a recipient change yields a new key. The admin API/dashboard may display derived keys later.

Each delivery also carries `occurrence`, the 0-based position among all configured destinations with the same key in config order. Every matching configured entry gets its own row, so identical recipients both receive a notification and are never collapsed. Resolution of `destination_key` plus `occurrence` uses the current config: an occurrence no longer present finishes as `failed(destination_removed)`.

### 2. Tables and payload

```text
alert_notifications
  id uuid primary key, location text not null, dedupe_key text not null,
  event_type text not null, payload jsonb not null,
  created_at timestamptz not null, expires_at timestamptz not null,
  unique (location, id), unique (location, dedupe_key), index (location, created_at)

alert_deliveries
  location text not null, notification_id uuid not null,
  destination_key text not null, occurrence smallint not null,
  destination_type text not null, seq bigserial,
  status text, attempts int not null default 0,
  next_attempt_at timestamptz, claimed_until timestamptz, claim_token uuid,
  last_error text, delivered_at timestamptz, failed_at timestamptz,
  primary key (notification_id, destination_key, occurrence),
  foreign key (location, notification_id)
    references alert_notifications (location, id) on delete restrict,
  index (location, status, next_attempt_at, seq),
  index (location, destination_key, status, seq)
```

`created_at` is the state-transition time (the state/alert timestamp), not the worker's insert time; a delayed enqueue still ages from the transition and may already be expired. `payload` is an explicit allowlist of existing `Alert` fields: event type, severity, title, message, source, timestamp, mitigation/victim/customer identities, vector, action, pop, dry-run, incident identity/kind, causes and their text, incident times and actor. No arbitrary extension, request data, headers, raw detail or config. Free-text fields are length-bounded and pass the secret redactor (URL userinfo/query, tokens, credentials); renderers read only these fields. No URL, token, routing key, secret, header or env value enters either table. Logs and `last_error` name IDs, destination key/type, attempt, HTTP status class and sanitised failure text; existing no-URL, no-response-body rules apply.

### 3. Best-effort post-commit enqueue

V1 writes these notifications **after** the state transaction commits: `mitigation.created`, `mitigation.withdrawn`, `mitigation.expired`, `operations.degraded` and `operations.recovered`. A same-transaction insert or savepoint is rejected because an outbox lock, index or error can still delay or abort the state commit. Instead the committed path hands the notification to a bounded in-memory enqueue queue; a background task writes the outbox in its own short transaction (2 s timeout) through a dedicated two-connection outbox pool, separate from the main/API/lifecycle pools. The request, lifecycle lock and speaker path never await this write. Explicit validation, filter, bind, timeout or database failure is logged sanitised, increments `prefixd_alert_enqueue_failed_total`, and drops that notification; the committed change stands. A process crash after commit but before handoff leaves no row and no log or counter; an ambiguous enqueue timeout may have committed the row, so a counted failure may still be delivered. The state transaction contains no outbox work.

- **End of a withdrawal.** The speaker delete and `finish_withdrawal` commit first, then the handler/scheduler queues `mitigation.withdrawn` or `mitigation.expired`. If enqueue fails, the committed mitigation is still withdrawn and the withdrawal request completed; if the process dies before handoff, the notification is lost with no log or counter. Outbox failure never rolls either state back.
- **New rule.** `admit_mitigation` commits the mitigation, audit row and ban link first; the speaker announcement and response do not wait for enqueue. If enqueue fails, the committed mitigation remains; the speaker announcement outcome belongs to its own path. A crash before handoff loses the notification with no log or counter.

Enqueue happens only when the state write actually changed a row: `admit_mitigation` committed its insert; `finish_withdrawal` returned the completed mitigation from its `UPDATE ... RETURNING`; `record_operations_degraded` or `resolve_operations_incident` changed the incident row (not a stale or unchanged transition). `transition_seq` increments only in the transaction that opens, changes causes or resolves an incident; unchanged maintenance neither increments it nor enqueues. `Ok` with zero affected rows enqueues nothing. Dedupe keys are `mitigation.created:<mitigation_id>`, `mitigation.ended:<mitigation_id>`, and `operations.degraded|recovered:<incident_id>:<transition_seq>`; `unique (location, dedupe_key)` with `ON CONFLICT DO NOTHING` makes retries duplicate-safe.

**Shutdown is bounded.** Shutdown stops new enqueue handoffs and claims, waits at most 2 s (within the existing shutdown budget) for queued inserts/commits, then drops remaining queued notifications with a failure log/counter and cancels HTTP tasks. It never waits for HTTP retries or a full destination timeout; uncommitted sends remain pending/claim-expired for the next controller, so a provider may see a duplicate.

### 4. Delivery, fencing and retries

Only the active controller for a location drains its rows while holding its fence; standby controllers never claim or send. Each claim checks the current turn before the HTTP request and records its result with the fence-held epoch; a lost turn writes nothing. One worker per destination gives at most one in-flight attempt per destination; destinations proceed independently. Claims select at most one due row with `LIMIT 1 FOR UPDATE SKIP LOCKED`, setting `claimed_until = now() + 60 s` and a fresh random `claim_token`; claim and result transactions have a 2 s timeout. A result updates only with `WHERE ... claim_token = <claimed token> AND status = 'sending'`; a stale result after lease expiry and reclaim changes zero rows. One attempt is one HTTP request with the existing 10 s timeout and no redirects. Success is `delivered`; redirects and 4xx other than 429 are permanent `failed`; network errors, 5xx and 429 retry at most 4 times (5 attempts total) with backoff 15 s, 1 min, 5 min, 15 min, each 10 s at most. Retry state is per delivery row, never shared across destinations. V1 processes rows in `seq` order per destination but does not add per-incident ordering or resolve supersession across retries; later work.

### 5. Age, removed destinations, visibility and cleanup

`expires_at = created_at + 1 hour`. No attempt starts at or after it; a due row past it becomes terminal `expired`. An attempt already in flight at expiry may complete, but no message starts later than one hour after its state transition.

Terminal statuses are `delivered`, `failed` and `expired`. Failure reasons include `queue_full`, `destination_removed`, `permanent_http`, `retries_exhausted` and `expired`. When a destination key or occurrence is removed or changed, unclaimed pending rows for that key/occurrence and location become terminal `failed(destination_removed)` without an HTTP request; any in-flight attempt may still complete first, and if absent it is not retried. `failed(destination_removed)` is cleaned like other failed rows, and its notification is deleted when no deliveries remain.

Pending deliveries are capped at 1,000 per destination: overflow is inserted as terminal `failed(queue_full)`, never silently skipped, and the committed state change is unaffected. The cap limits pending rows, not terminal rows. Terminal failures are visible through a sanitised warning log, existing alert counters plus terminal-failure and oldest-pending gauges, and the retained rows queryable with SQL; the dashboard page and admin API are later additive changes. There is no digest or resend in v1.

**One-day example.** A destination is down for 24 hours. Notifications older than an hour expire at their deadlines; notifications from the most recent hour before recovery can still be delivered when it returns. Once 1,000 are pending for that location and key, later deliveries are terminal `failed(queue_full)`. Delivered rows remain 7 days, failed/expired rows 30 days, then are deleted in batches; nothing older than an hour is sent.

The active controller expires and cleans in bounded batches (for example 1,000 rows per transaction): return expired `sending` claims to `pending` or `expired`, mark pending rows past `expires_at` as `expired`, delete `delivered` rows after 7 days and `failed`/`expired` rows after 30 days, then delete notifications only with `NOT EXISTS (SELECT 1 FROM alert_deliveries ...)`. A notification with any pending or in-flight delivery is never removed; no cleanup statement scans the whole table.

### 6. V1 scope and what can arrive twice, late or never

Rule and operations notifications are durable in v1. `attack.unprotected`, `attack.ending`, `event.outgoing_only` and `event.not_owned` remain in the current in-memory best-effort path: they do not survive restart, their quiet/told state is per tenure, and a restart or failover may repeat a warning after its quiet period (already permitted). No durable warning-window table is added in v1. A later `event.not_owned` outbox insertion must report `rows_affected == 1` from `record_event_outcome`; today the handler treats `Ok` as success even when the UPDATE matched zero rows.

| Situation | Outcome |
|---|---|
| Provider accepted, then crash/failover before result commit, or lease expiry, or ambiguous retry | **Twice**: another attempt may deliver the same notification. |
| Retryable failure, restart/failover while pending, backoff within the hour | **Late**: delivered before `expires_at`; an in-flight attempt may finish just after. |
| Process crash after state commit before enqueue handoff | **Never**, with no log or counter (the known enqueue gap). |
| Explicit enqueue failure or timeout | Logged/counted and dropped; an ambiguous timeout that committed the row may still deliver once. |
| Permanent 4xx/redirect; retries exhausted; expired; queue full; destination removed | **Never** (terminal row logged/counted and retained 30 days). |
| Controller or destination down longer than 1 h; invalid config; PostgreSQL unavailable for the worker | **Never** for notifications whose age passes 1 h; later new notifications work normally. |
| Normal case | Delivered once; provider incident keys deduplicate some repeats. |

## Consequences

- Rule and operations alerts survive restart/failover within the age, queue and location bounds when post-commit enqueue succeeds; this aims at at-least-once within bounds, not exactly-once or guaranteed delivery. Enqueue gap, expiry, queue overflow, permanent failure and destination removal can lose alerts.
- Storing an alert can never undo or block a withdrawal, admission or speaker route. Only the location's fence holder sends; each destination retries independently; terminal failures are visible in logs, metrics and retained rows and cleaned up on a schedule.
- Chat webhooks can show a duplicate after a crash or failover; v1 may deliver out of order, and PagerDuty/Opsgenie incident keys deduplicate retries but do not guarantee ordering.
- The worker cannot send while PostgreSQL is unavailable, cannot reach a provider after 1 h, cannot repair a wrong endpoint or credential, and cannot recall an in-flight request. A provider returning 2xx while dropping the message is outside prefixd's view. Alert payloads remain in database backups, not URLs/tokens.
- Derived warnings, `test` alerts, the audit log and WebSocket broadcasts keep their current paths. This adds no general task queue and changes no alert content, routing or provider formatting ([ADR 017](017-notification-routing-preferences.md)).
