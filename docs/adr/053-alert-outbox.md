# ADR 053: Durable alert delivery in PostgreSQL

**Accepted, 2026-12-26. Design only.**

## Context

Alert delivery is at most once and lives only in the active controller's memory.
`AlertingService::notify` marks an in-memory incident resolve, spawns one task per
matching destination, and returns whether a destination semaphore had room.
`send_with_retry` then makes up to three attempts with a 10 s timeout. A crash,
restart, failover or full semaphore loses the alert with no record that it existed.

State changes already commit to PostgreSQL before `notify` runs:

- `admit_mitigation` inserts the mitigation, audit row and ban link in one transaction;
  `publish_mitigation_created` then sends from the handler.
- `finish_withdrawal` updates the mitigation, completes the withdrawal request and writes
  the audit row in one transaction; callers then send `mitigation.ended`.
- `insert_event_fenced` / `store_ended_ban` store an `event.outgoing_only` report before
  the handler sends its alert.
- `record_operations_degraded` and `resolve_operations_incident` move an operations
  incident inside `incident_write`, then the scheduler sends from memory.
- `attack.unprotected`, `attack.ending`, `event.not_owned` and warning windows are derived
  from reads; their deduplication state (quiet periods, warned rules, warning tenure) is also
  in memory and resets on restart or failover.
- `test` calls `dispatch` synchronously and returns per-destination results to the operator.

Destinations have no stable identity. They are identified by list position (`saved_index`),
so reordering or editing `alerting.yaml` changes which destination a stored index means.
Secrets live inline or in named environment variables and must never enter the database or
logs; existing HTTP errors already drop the URL and omit response bodies.

## Decision

Store notifications in PostgreSQL in a transactional outbox, written in the same
transaction as the state change that caused them. The active controller drains the outbox.
The existing webhook payloads, filters, provider keys and delivery protocols stay.

### 1. Stable identities

Each destination gets a random UUID stored with it in `alerting.yaml`, returned by
`GET /v1/config/alerting` and accepted by `PUT`. Editing, reordering or reloading keeps the
ID; creating one makes a new ID; deleting one retires it. The file is rewritten once to add
missing IDs before alerting starts. IDs do not derive from URLs, tokens or chat IDs.

A notification has a UUID and a unique `dedupe_key` naming the source transition:

| Event | Dedupe key |
|---|---|
| mitigation created | `mitigation.created:<mitigation_id>` |
| mitigation withdrawn/expired | `mitigation.ended:<mitigation_id>` |
| outgoing only | `event.outgoing_only:<event_id>` |
| operations open/updated | `operations:<incident_id>:<causes hash>` |
| operations recovered | `operations.recovered:<incident_id>:<resolved_at>` |
| ending warning | `attack.ending:<mitigation_id>:<stop>` |
| unprotected / not owned | the existing semantic key of the warning, made durable |

`INSERT ... ON CONFLICT (dedupe_key) DO NOTHING` makes retries, a repeated scheduler pass
or a new controller tenure reuse the same notification instead of sending again. Each
destination row is unique on `(notification_id, destination_id)`.

On enqueue, the transaction evaluates the configured filters and inserts one delivery row
per matching destination, with its UUID and type. Later filter changes do not add or remove
destinations for an existing notification. A destination edited in place receives pending
alerts at its current endpoint and credentials; a destination deleted or changed to another
type finalises its pending rows as `destination_removed` rather than sending elsewhere.

### 2. Tables

```text
alert_notifications
  id uuid primary key, dedupe_key text not null unique,
  event_type text not null, payload jsonb not null,
  created_at timestamptz not null, expires_at timestamptz not null

alert_deliveries
  notification_id uuid references alert_notifications on delete cascade,
  destination_id uuid not null, destination_type text not null,
  seq bigserial, status text, attempts int not null default 0,
  next_attempt_at timestamptz, claimed_until timestamptz,
  last_error text, delivered_at timestamptz, failed_at timestamptz,
  primary key (notification_id, destination_id)

  index (status, next_attempt_at, seq), index (destination_id, status, seq),
  index (created_at)
```

`payload` is the existing `Alert` JSON, self-contained so cleanup of mitigations, events and
incidents never affects it. There is no foreign key to those tables. Destinations are stored
only by UUID and type. No URL, bot token, routing key, webhook secret, header or environment
variable value is stored in either table. Logs and `last_error` name only notification ID,
destination ID/type, attempt, HTTP status class and the already-sanitised failure text; the
existing no-URL, no-response-body rules apply to both logs and rows.

### 3. Enqueue points

The repository inserts the outbox rows inside the existing write transaction:

- `admit_mitigation` adds `mitigation.created`; `finish_withdrawal` adds
  `mitigation.withdrawn` or `mitigation.expired`.
- `insert_event_fenced` adds `outgoing_only`; event admission adds `not_owned` with its
  durable warning claim.
- `record_operations_degraded` adds an open/updated operations notification only when the
  transition actually opened or changed causes; resolving adds the recovery notification.
- Derived scheduler alerts (`attack.ending`, `attack.unprotected`) have no existing state
  row. A dedicated short transaction inserts the notification and its durable warning
  claim; that insert is the state change, and its unique key replaces the in-memory windows.
- `test` stays synchronous through `dispatch` and writes no row: the operator waits for the
  result and a test is not historical state.

If the transaction rolls back, no notification exists. If it commits, the notification
exists even if the process dies before returning.

### 4. Delivery, fencing and retries

Only the active controller runs the outbox worker. It starts only while the controller
fence is held and stops claiming work when the fence is lost
([ADR 042](042-controller-fence.md)). Standby controllers never claim or send, and test
alerts remain request-driven from an active controller. Each claim checks the current turn
before the HTTP request and records its result with the fence-held epoch; a lost turn never
writes a delivery result.

Workers are per destination, with bounded concurrency, so one slow or failing destination
never consumes another's capacity. A claim is a short transaction selecting due rows with
`FOR UPDATE SKIP LOCKED` and setting `claimed_until`; a crashed controller's claim becomes
due again after its lease expires. Within a destination, rows are processed in `seq` order
per provider incident key (the PagerDuty/Opsgenie key already in `Alert`), preserving the
current trigger-before-resolve ordering; a resolve supersedes triggers of the same incident
that have not started. Other destinations proceed independently.

An attempt is one HTTP request with the existing 10 s timeout, no redirects and provider
request format. Success marks `delivered`. A redirect or 4xx other than 429 is permanent and
marks `failed` at once. Network errors, 5xx and 429 are retryable, with exponential backoff
(for example 15 s, 1 min, 5 min, 15 min, 1 h) and a bounded number of attempts. Retry state
is per delivery row, not per notification: one destination's failure or success does not
change another's schedule.

### 5. How old is still useful

Every notification gets `expires_at = created_at + 1 hour`, except `attack.ending`, which
expires at the rule's automatic stop when that is earlier. After the stop the warning no
longer describes a decision the operator can make. No attempt starts after `expires_at`; a
due row past it becomes `expired` (listed like a failure) and is never sent. The limit is
fixed at enqueue, so a clock or configuration change cannot extend it. A stale notification
is worse than a missing one: audit history, incident rows and the dashboard already record
what happened, and paging someone for a rule or incident that has already ended causes
wrong action.

On activation, after fence loss or after a restart, the new active controller sends only
rows that are still pending and unexpired. It does not replay delivered or expired work.

### 6. Visibility and cleanup

A final failure is a terminal `failed` or `expired` row with `attempts`, `failed_at` and
sanitised `last_error`. It is visible in three places: a warning log line at the transition
to terminal state; the existing alert counters plus a failure counter and oldest-pending
age gauge; and an authenticated admin list (API and the alerting page) showing recent failed
and expired deliveries by notification ID, destination, type, time and error. Delivered rows
are summarised, not shown individually. Operators can see that a notification was lost even
when the provider never accepted it.

The active controller deletes rows in bounded batches (for example 1,000 at a time, hourly):
delivered notifications after 7 days, failed/expired notifications after 30 days, and any
notification left with no delivery rows. Expiry of pending work is one indexed update;
cleanup never runs on the request or state-change path and never holds long locks.

The outbox is bounded: if a destination already has too many pending rows (default 1,000),
new deliveries for it are not inserted and `prefixd_alerts_dropped_total` increments. The
state transaction still commits; an alert flood must not block mitigation or withdrawal.

## Consequences

- A committed state change and its notification commit together. Restart, failover or a
  provider outage loses no pending alert within its useful age, and duplicate scheduler
  passes deduplicate in the database instead of in process memory.
- Only the fence holder sends; each destination retries independently; final failures and
  expirations are queryable, logged without secrets, and cleaned up on a schedule.
- Delivery is at least once, not exactly once. If the controller loses the fence or crashes
  after a provider accepted a request but before `delivered` committed, the next attempt
  sends it again. PagerDuty/Opsgenie deduplicate by incident key; chat webhooks can show a
  duplicate, and the dashboard must not promise otherwise.
- The worker cannot send while PostgreSQL is unavailable, cannot reach a provider longer
  than the useful age, cannot repair a wrong endpoint or credential, and cannot recall an
  in-flight HTTP request. A provider that returns 2xx while dropping the message is outside
  prefixd's view. A stale alert is suppressed, not delivered late.
- Alert payloads remain in database backups even though URLs and tokens do not. Access to
  the outbox tables follows database access, as for events and mitigations.
- This replaces in-memory alert delivery, not the audit log, WebSocket broadcasts or the
  synchronous test endpoint. It does not add a general task queue or change alert content,
  routing rules or provider formatting ([ADR 017](017-notification-routing-preferences.md)).
