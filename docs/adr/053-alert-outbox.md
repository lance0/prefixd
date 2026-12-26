# ADR 053: Durable alert delivery in PostgreSQL

**Proposed, 2026-12-26. Design only.**

## Context

Alert delivery today is best-effort and lives only in the active controller's memory.
`AlertingService::notify` marks an in-memory incident resolve, spawns one task per matching
destination, and returns whether a destination semaphore had room. `send_with_retry` makes
up to three attempts with a 10 s timeout. A crash, restart, failover or full semaphore can
lose the alert, and failed deliveries have no durable record.

State changes commit to PostgreSQL before `notify` runs:

- `admit_mitigation` inserts the mitigation, audit row and ban link in one transaction;
  `publish_mitigation_created` then sends `mitigation.created` from the handler.
- `finish_withdrawal` updates the mitigation, completes the withdrawal request and writes
  the audit row in one transaction; callers then send `mitigation.withdrawn` or
  `mitigation.expired`.
- `insert_event_fenced` stores an `event.outgoing_only` report before the handler sends;
  `record_event_outcome` stores the `NotOwned` outcome before the handler sends
  `event.not_owned`.
- `record_operations_degraded` and `resolve_operations_incident` move an operations
  incident inside `incident_write`; the scheduler then sends `operations.degraded` or
  `operations.recovered`.
- `attack.unprotected`, `attack.ending`, `event.not_owned` and warning windows are derived
  from reads. Their quiet periods, warned rules and tenure live in memory and reset on
  restart or failover.
- `test` calls `dispatch` synchronously and returns per-destination results.

Destinations have no stable identity: they are identified by list position (`saved_index`),
so reordering or editing `alerting.yaml` changes what a stored index means. Secrets are
inline or in named environment variables and must never enter rows or logs.

## Decision

Store notifications in a PostgreSQL transactional outbox, written in the same transaction
as the state change that caused them. The active controller drains the outbox. Existing
webhook payloads, filters, provider keys and protocols stay.

### 1. Identities and migration

Each destination gets a random UUID stored with it in `alerting.yaml`, returned and
accepted by the alerting config API. Its ID names the recipient: type, endpoint, credential
binding, chat/channel and other delivery target fields. Editing or reordering filters keeps
the ID; changing any recipient field rotates it to a new UUID, so pending notifications for
the old recipient cannot be sent to the new one. IDs do not derive from URLs or tokens.

The controller never writes `alerting.yaml` on load or reload, including read-only
deployments. Migration is explicit: an operator edits the file, `PUT` writes new IDs, or a
documented one-time command rewrites it; read-only deployments mount an already migrated
file. A destination without an ID is reported by config validation and receives no outbox
rows; an ID is never assigned automatically.

A notification has a UUID and unique `dedupe_key` for its source transition:

| Event | Dedupe key |
|---|---|
| `mitigation.created` | `mitigation.created:<mitigation_id>` |
| `mitigation.withdrawn` / `mitigation.expired` | `mitigation.ended:<mitigation_id>` |
| `event.outgoing_only` | `event.outgoing_only:<event_id>` |
| `operations.degraded` | `operations.degraded:<incident_id>:<transition_seq>` |
| `operations.recovered` | `operations.recovered:<incident_id>:<transition_seq>` |
| `attack.ending` | `attack.ending:<mitigation_id>:<stop>` |
| `event.not_owned` / `attack.unprotected` | `warning:<event_type>:<key>:<epoch>` |

`operations_incidents` gains `transition_seq`, incremented in the same transaction for every
causes change and every resolve, so a recurring A -> B -> A sequence gets fresh keys.
Warning windows get a durable row keyed by `(kind, key)` with an `epoch`. A pass claims the
active row or, if it expired, increments `epoch` and opens a new fixed window; restart and
failover keep the epoch. The existing semantic keys and quiet durations (300 s for
`attack.unprotected`, 3600 s for `event.not_owned`) remain. `INSERT ... ON CONFLICT
(dedupe_key) DO NOTHING` reuses an existing notification instead of sending twice.

On enqueue the transaction evaluates configured filters and inserts one delivery row per
matching destination, with its UUID and type. Later filter edits do not change that set.
A destination edited in place was rotated to a new ID, so old pending rows cannot reach it;
rows whose ID is absent or has another type finish as `destination_removed`.

### 2. Tables and payload

```text
alert_notifications
  id uuid primary key, dedupe_key text not null unique,
  event_type text not null, payload jsonb not null,
  created_at timestamptz not null, expires_at timestamptz not null,
  index (created_at)

alert_deliveries
  notification_id uuid references alert_notifications on delete restrict,
  destination_id uuid not null, destination_type text not null,
  seq bigserial, status text, attempts int not null default 0,
  next_attempt_at timestamptz, claimed_until timestamptz, claim_token uuid,
  last_error text, delivered_at timestamptz, failed_at timestamptz,
  primary key (notification_id, destination_id),
  index (status, next_attempt_at, seq), index (destination_id, status, seq)

alert_warning_windows
  kind text, key text, epoch bigint, expires_at timestamptz,
  primary key (kind, key)
```

`payload` is an explicit allowlist of existing `Alert` fields: event type, severity, title,
message, source, timestamp, mitigation/victim/customer/incident identities, vector, action,
pop, dry-run, causes and their text, incident times and actor. No arbitrary extension,
request data, headers, raw detail or config is stored. Free-text fields are length-bounded
and pass the secret redactor (URL userinfo/query, tokens, credentials) before insertion;
destination renderers read only these fields. Destination rows carry UUID and type only;
no URL, token, routing key, secret, header or environment value enters either table. Logs
and `last_error` name IDs, destination type, attempt, HTTP status class and already
sanitised failure text; existing no-URL, no-response-body rules apply to rows and logs.

### 3. Enqueue points

Repository writes insert the outbox rows inside the existing transaction:
`admit_mitigation` adds `mitigation.created`; `finish_withdrawal` adds
`mitigation.withdrawn`/`mitigation.expired`; `insert_event_fenced` adds
`event.outgoing_only`; `record_event_outcome` adds `event.not_owned` when it first stores
the `NotOwned` outcome, with the durable window epoch; `record_operations_degraded` adds
`operations.degraded` only when the transition opened, changed causes or atomically
incremented `transition_seq`; resolving adds `operations.recovered` with its incremented
sequence. `attack.ending` and `attack.unprotected`
have no existing state row: a short transaction claims the window/key and inserts the
notification, making that insert the state change. `test` stays synchronous through
`dispatch` and writes no row.

If the transaction rolls back, no notification exists. If it commits, the notification
exists even if the process dies before returning.

### 4. Delivery, fencing and retries

Only the active controller runs the outbox worker while it holds the controller fence
([ADR 042](042-controller-fence.md)); standby controllers never claim or send. Each claim
checks the current turn before the HTTP request and records its result with the fence-held
epoch; a lost turn writes nothing.

Workers are per destination with bounded concurrency, so one failing destination does not
consume another's capacity. Claims are short transactions selecting due rows with
`FOR UPDATE SKIP LOCKED`, setting `claimed_until` and a fresh random `claim_token`. An
attempt's result updates the row only with `WHERE ... claim_token = <claimed token> AND
status = 'sending'`. If the lease expired and another attempt claimed the row, the stale
result changes zero rows and cannot overwrite the new attempt's state; a crashed
controller's claim becomes due after its lease expires. Within a destination, rows process
in `seq` order per provider incident key (the PagerDuty/Opsgenie key in `Alert`),
preserving trigger-before-resolve ordering; a resolve supersedes unsent triggers of the
same incident. Other destinations proceed independently.

An attempt is one HTTP request with the existing 10 s timeout and no redirects. Success
marks `delivered`. Redirects and 4xx other than 429 are permanent `failed`. Network errors,
5xx and 429 are retryable with exponential backoff (for example 15 s, 1 min, 5 min, 15 min,
1 h) and a bounded attempt count. Retry state is per delivery row; one destination's
failure or success never changes another's schedule.

### 5. Age, visibility, overflow and cleanup

Every notification gets `expires_at = created_at + 1 hour`, except `attack.ending`, which
expires at the rule's automatic stop when earlier: after the stop the warning no longer
describes a choice the operator can make. No attempt starts at or after `expires_at`; a due
row past it becomes terminal `expired` and is never sent. The limit is fixed at enqueue, so
clock changes cannot extend it. Stale alerts are worse than missing ones: audit, incidents
and the dashboard already hold the facts, and a late page can prompt wrong action.

Final states are `delivered`, `failed` and `expired`. A failure has `attempts`, `failed_at`
and sanitised `last_error`. Terminal failures are visible in a warning log at the transition,
existing alert counters plus failure and oldest-pending gauges, and an authenticated admin
list/API and alerting page showing notification ID, destination, type, time and error.
Delivered rows are summarised only. If a destination already has 1,000 pending deliveries,
a new delivery is inserted as terminal `failed` with reason `queue_full`, counted and
listed like any other failure. It is never a silent skip, and the state transaction still
commits; an alert flood must not block mitigation or withdrawal.

Expiry and cleanup run only on the active controller, in bounded batches (for example 1,000
rows per transaction): return expired `sending` claims to `pending`, or to `expired` when
past `expires_at`; mark pending unclaimed rows past `expires_at` as `expired`; delete
delivered rows after 7 days and failed/expired rows after 30 days; delete only notifications
with `NOT EXISTS (SELECT 1 FROM alert_deliveries ...)`, so a notification with any pending
or in-flight delivery is never removed. No cleanup statement scans or updates all rows.

## Consequences

- A committed state change and its notification commit together. Restart and failover keep
  pending notifications and deduplication state; within the age and queue bounds the outbox
  aims for at-least-once delivery. It does not promise guaranteed delivery or exactly-once
  delivery: duplicates can occur if a request was accepted before the result committed,
  and permanent failures, expiry or a full queue can still lose a notification.
- Only the fence holder sends; each destination retries independently; final failures and
  expirations are queryable, logged without secrets, and cleaned up on a schedule.
- PagerDuty/Opsgenie deduplicate by incident key; chat webhooks can show a duplicate after a
  crash or failover. The dashboard must not promise exactly-once delivery.
- The worker cannot send while PostgreSQL is unavailable, cannot reach a provider longer
  than the useful age, cannot repair a wrong endpoint or credential, and cannot recall an
  in-flight HTTP request. A provider that returns 2xx while dropping the message is outside
  prefixd's view.
- Alert payloads remain in database backups although URLs and tokens do not. Access to
  outbox tables follows database access, as for events and mitigations.
- This replaces in-memory delivery, not the audit log, WebSocket broadcasts or the
  synchronous test endpoint. It adds no general task queue and does not change alert
  content, routing rules or provider formatting
  ([ADR 017](017-notification-routing-preferences.md)).
