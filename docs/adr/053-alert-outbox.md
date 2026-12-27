# ADR 053: Durable alert delivery in PostgreSQL

**Proposed, 2026-12-26. Design only.**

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
Derive notifications from committed changes. A failed scan or insert cannot block or undo a rule change.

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

`created_at` is the state-transition time (the state/alert timestamp), not the worker's insert time; a delayed enqueue still ages from the transition and may already be expired. `payload` is an explicit allowlist of existing `Alert` fields: event type, severity, title, message, source, timestamp, mitigation/victim/customer identities, vector, action, pop, dry-run, incident identity/kind, causes and their text, incident times, actor and router session peers (`router_session_news`). No arbitrary extension, request data, headers, raw audit detail or config; a router session incident's stored detail is carried as sanitized peer data and escaped per destination when the message is built. Free-text fields are length-bounded and pass the secret redactor (URL userinfo/query, tokens, credentials); renderers read only these fields. No URL, token, routing key, secret, header or env value enters either table. Logs and `last_error` name IDs, destination key/type, attempt, HTTP status class and sanitized failure text; existing no-URL, no-response-body rules apply.

### 3. Find committed changes without a notification

The active controller scans its POP on activation, on a coalesced wake after commit and every
reconciliation interval. Replace the five direct sends with a wake, not an in-memory queue.
`admit_mitigation` and `finish_withdrawal` still commit their existing rows and audit together.
Neither admission, withdrawal completion nor the speaker waits for the worker. A lost wake,
crash, failed insert or database outage costs time, not the only copy of the change.

**Cutover.** Stop old controllers for all POPs before migration. Record `started_at` once from
the database clock in the transaction creating the outbox. Give existing incidents `transition_seq`
zero and backfill `transition_at` from `updated_at`; start new incidents at sequence one with
`transition_at` set to the opening time, and increment both sequence and `transition_at` only on a
changed cause set or resolution in the incident update itself. A `detail`-only edit moves only
`updated_at`, leaving sequence and `transition_at` unchanged. No change on stale, zero-row or
unchanged writes. To exclude even old
future-dated receipts, give `audit_log` a constant false `post_cutover` default for existing rows,
then change the insert default to true in that migration. This needs a short exclusive metadata
lock, not a rewrite. Never reset the boundary on restart or run old senders alongside the worker.

Scan transitions at or after `started_at` with `now() - interval '1 hour' < t AND t <= now()`;
`t` is the audit timestamp for audit rule sources and `transition_at` for operations incidents.
Use synchronized clocks: controller timestamps outside this window
can delay or lose alerts. Repeat the whole window, not just rows newer than the last scan.
Use short keyset pages with a stable ID tie-breaker, yielding between pages; skip keys already
in `alert_notifications` for this location. Use a separate two-connection pool and 2 s transactions.
Insert the notification and matching deliveries atomically with the current configuration at first
discovery. Only the winner of `ON CONFLICT (location, dedupe_key) DO NOTHING RETURNING id`
inserts deliveries. Keep even a no-match notification through expiry so a later filter edit cannot
replay it. Log sanitized scan failures, count them and retry on the next scan. A timeout after
commit finds the existing key. Shutdown stops scanning and claiming; no queue needs draining.

**Rule sources.** Range-scan `idx_audit_timestamp` for post-cutover `target_type='mitigation'`
and actions `create`, `withdraw`, `expire`. Parse `target_id` as a UUID and join the mitigation
by primary key, restricting `mitigations.pop` before producing anything. Use the audit timestamp
rather than the time of rendering. Keep audit receipts at least an hour. Missing rows cannot be
reconstructed. Use mitigation ID, victim, customer, vector, action, POP and `origin_mode` for
the usual lifecycle text and dry-run marker. Use only the listed audit fields, never raw details.

- `mitigation.created:<mitigation_id>`: `AuditEntry::mitigation_created` stores the detector
  in `details_json.source` even when a credential submitted the report. Otherwise use the
  operator's `actor_id`. Omit unknown attribution rather than naming a credential. Render
  `Alert::mitigation_created` even if the rule has since ended; creation is not enforcement.
- `mitigation.ended:<mitigation_id>`: join the unique completed request for that mitigation
  and POP, matching `details_json.operation_id`. `Alert::mitigation_ended` uses `terminal_status`
  to choose `mitigation.expired` or `mitigation.withdrawn`, and `detector_source` or the saved
  actor type and actor. Never infer completion from the deadline. Exclude offline system
  `retire-dry-run-intent` withdrawals. No lifecycle wording change when attribution is available.

**Operations.** Read open rows through `operations_incidents_one_open_per_kind` and recent closed
rows through a partial index on `(pop, transition_at) WHERE resolved_at IS NOT NULL`, for this POP
and positive sequence only, filtering `transition_at` in the one-hour window. Key by event type,
incident ID and sequence. `Alert::operations_incident` uses POP, kind, causes, incident ID and
opening/resolution times, with notification `created_at` from `transition_at`. Send
`operations.degraded` for an open row and `operations.recovered` for a resolved row, using the
stored cause labels. Send the stored `detail` of a router session incident, escaping its
speaker-provided peer descriptions for each destination when the message is built, as today
through `router_session_news` and `message_with_escaped_descriptions`. A change of `detail` alone
keeps the sequence and `transition_at`, moves only `updated_at`, and sends nothing, as today.
Do not invent transient `DetectorNews`: omit source names, intervals and counts; on detector
recovery say that individual detector recovery cannot be confirmed. If several transitions
occur between reads, only the latest survives, possibly a recovery with no preceding page.

**Cost.** Migration 001 already indexes audit time and the mitigation ID; 013 indexes the
request by mitigation ID. With one million ended rules there are zero new rule index entries
and no backfill. Each scan reads the last hour of audit entries across POPs and makes indexed
lookups for matching actions, not a scan of all ended rules. If all million ended this hour,
that still means a million completion candidates per pass. This is a work count, not a timing.

### 4. Delivery, fencing and retries

Only the active controller for a location drains its rows while holding its fence; standby controllers never claim or send. Each claim checks the current turn before the HTTP request and records its result with the fence-held epoch; a lost turn writes nothing. One worker per destination gives at most one in-flight attempt per destination; destinations proceed independently. Claims select at most one due row with `LIMIT 1 FOR UPDATE SKIP LOCKED`, setting `claimed_until = now() + 60 s` and a fresh random `claim_token`; claim and result transactions have a 2 s timeout. A result updates only with `WHERE ... claim_token = <claimed token> AND status = 'sending'`; a stale result after lease expiry and reclaim changes zero rows. One attempt is one HTTP request with the existing 10 s timeout and no redirects. Success is `delivered`; redirects and 4xx other than 429 are permanent `failed`; network errors, 5xx and 429 retry at most 4 times (5 attempts total) with backoff 15 s, 1 min, 5 min, 15 min, each 10 s at most. Retry state is per delivery row, never shared across destinations. V1 processes rows in `seq` order per destination but does not add per-incident ordering or resolve supersession across retries; later work.

### 5. Age, removed destinations, visibility and cleanup

`expires_at = created_at + 1 hour`. No attempt starts at or after it; a due row past it becomes terminal `expired`. An attempt already in flight at expiry may complete, but no message starts later than one hour after its state transition.

Terminal statuses are `delivered`, `failed` and `expired`. Terminal rows record `delivered_at` or `failed_at` when they enter that status, including `expired`. Failure reasons include `queue_full`, `destination_removed`, `permanent_http`, `retries_exhausted` and `expired`. When a destination key or occurrence is removed or changed, unclaimed pending rows for that key/occurrence and location become terminal `failed(destination_removed)` without an HTTP request; any in-flight attempt may still complete first, and if absent it is not retried. `failed(destination_removed)` is cleaned like other failed rows, and its notification is deleted only after expiry and when no deliveries remain.

Pending deliveries are capped at 1,000 per destination: overflow is inserted as terminal `failed(queue_full)`, never silently skipped, and the committed state change is unaffected. The cap limits pending rows, not terminal rows. Terminal failures are visible through a sanitized warning log, existing alert counters plus terminal-failure and oldest-pending gauges, and the retained rows queryable with SQL; the dashboard page and admin API are later additive changes. There is no digest or resend in v1.

**One-day example.** A destination is down for 24 hours. Notifications older than an hour expire at their deadlines; notifications from the most recent hour before recovery can still be delivered when it returns. Once 1,000 are pending for that location and key, later deliveries are terminal `failed(queue_full)`. Delivered rows remain 7 days, failed/expired rows 30 days, then are deleted in batches; nothing older than an hour is sent.

The active controller expires and cleans in bounded batches (for example, 1,000 rows per transaction): return expired `sending` claims to `pending` or `expired`, mark pending rows past `expires_at` as `expired`, delete `delivered` rows after 7 days and `failed`/`expired` rows after 30 days, then delete notifications only when expired (`expires_at <= now()`) and with `NOT EXISTS (SELECT 1 FROM alert_deliveries ...)`. A notification with any delivery left is never removed, and a notification with no deliveries is kept until expiry; no cleanup statement scans the whole table. Cleanup searches use partial indexes starting with `location`: `(location, claimed_until) WHERE status = 'sending'` for expired claims, `(location, delivered_at) WHERE status = 'delivered'` for delivered cleanup, and `(location, failed_at) WHERE status IN ('failed', 'expired')` for failed and expired cleanup.

### 6. V1 scope and what can arrive twice, late or never

Rule and operations notifications are durable in v1. `attack.unprotected`, `attack.ending`, `event.outgoing_only` and `event.not_owned` remain in the current in-memory best-effort path: they do not survive restart, their quiet/told state is per tenure, and a restart or failover may repeat a warning after its quiet period (already permitted). No durable warning-window table is added in v1. A later `event.not_owned` outbox insertion must report `rows_affected == 1` from `record_event_outcome`; today the handler treats `Ok` as success even when the UPDATE matched zero rows.

| Situation | Outcome |
|---|---|
| Provider accepted, then crash/failover before result commit, or lease expiry, or ambiguous retry | **Twice**: another attempt may deliver the same notification. |
| Retryable failure, restart/failover while pending, backoff within the hour | **Late**: delivered before `expires_at`; an in-flight attempt may finish just after. |
| Crash after commit, lost wake, failed insert or database outage | **Late** on the next successful scan within the hour; **never** if the window closes first. |
| Incident changes again before discovery, or a required receipt is missing | **Never** for the lost transition; the latest incident state can still arrive. |
| Permanent 4xx/redirect; retries exhausted; expired; queue full; destination removed | **Never** (terminal row logged/counted and retained 30 days). |
| Controller or destination down longer than 1 h; invalid config; PostgreSQL unavailable for the worker | **Never** for notifications whose age passes 1 h; later new notifications work normally. |
| Normal case | Delivered once; provider incident keys deduplicate some repeats. |

## Consequences

- Restart and takeover repeat discovery from committed rows. Delivery is neither guaranteed nor exactly once.
- Storing an alert can never undo or block a withdrawal, admission or speaker route. Only the location's fence holder sends; each destination retries independently; terminal failures are visible in logs, metrics and retained rows and cleaned up on a schedule.
- Chat webhooks can show a duplicate after a crash or failover; v1 may deliver out of order, and PagerDuty/Opsgenie incident keys deduplicate retries but do not guarantee ordering.
- A worker cannot claim while PostgreSQL is unavailable or recall a request already sent. A provider returning 2xx while dropping the message is outside prefixd's view. Backups retain alert payloads, not destination URLs or tokens.
- Derived warnings, tests and WebSocket broadcasts keep their current paths. Destination filters
  still follow [ADR 017](017-notification-routing-preferences.md).
