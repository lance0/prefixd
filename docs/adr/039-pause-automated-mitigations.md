# ADR 039: Pause automated mitigations per POP

## Status

Accepted 2026-12-20; section 6's first PR is built, with the
[amendment](#amendment-2026-12-20-as-built) below, the dashboard controls
with a [second one](#amendment-2026-12-25-dashboard-controls), and the expected
revision with a [third one](#amendment-2026-12-26-expected-revision). Extends [ADR 010](010-signal-driven-architecture.md),
[ADR 011](011-reconciliation-loop.md), [ADR 027](027-blackhole-mitigations.md),
[ADR 036](036-unban-hold.md) and [ADR 038](038-lifecycle-database-budget.md).

## Context

When a detector sends bad data, an administrator needs an immediate, restart-free
way to stop new automatic mitigations on one POP while keeping manual control,
withdrawals and expiry running. Switching to `mode: dry-run` requires withdrawing
live intent, draining pending deletions and restarting; stopping detectors outside
prefixd leaves no controller record of events received during the incident.

Every automatic ban path (`/v1/events`, `/v1/events/batch`, `/v1/signals/alertmanager`,
`/v1/signals/fastnetmon` host and hostgroup, and `/v1/signals/webhook/{name}`)
converges at `handle_ban` -> `admit_ban`. Corroborators never actuate directly,
automatic escalation has no live code path, and scrubber diversions are Admin-only.

## Decision

### 1. Durable per-POP control row and lock order

Migration `029` adds one durable control row per POP (`automation_controls`:
`pop PRIMARY KEY`, `paused BOOLEAN NOT NULL`, `revision BIGINT NOT NULL`,
`paused_at`, `paused_by`, `reason`, `updated_at`), seeded for known POPs and
lazily created with `INSERT ... ON CONFLICT DO NOTHING` before locking so the
row always exists even when unpaused.

- **Pause and resume** run on the active controller only (`require_active_controller`
  plus `Turn`), require `OperatorRole::Admin` and a non-blank `reason` on pause
  (optional non-blank `reason` on resume), lock the POP row `FOR UPDATE`, update
  `paused` and `revision = revision + 1`, insert the `audit_log` row in the same
  transaction, and finish with `commit_held`.
- **Detector creation and extension** (`admit_mitigation` and
  `extend_mitigation_for_event` when `actor` is `CreationActor::Detector`, never
  manual actors) lock the POP row `FOR SHARE`, check `paused = false` and that
  `revision` matches the initial read, and hold the lock through `COMMIT`. No
  database lock is ever held across a speaker call.
- **Total lock order:**
  1. Controller fence (`ControllerFence` session advisory lock and `Turn` epoch).
  2. In-process `AppState::mitigation_lock` (not held before pause/resume commit;
     taken only afterward as a bounded local drain barrier).
  3. Inside PostgreSQL transactions: `automation_controls` (`FOR SHARE` or
     `FOR UPDATE`) -> quota lock `pg_advisory_xact_lock(1886545528, 1903522164)`
     (new admissions only) -> `mitigations` (`FOR UPDATE`, extensions/withdrawals
     only) -> `events` (`events_source_external_ban_key` / row update).
- **Shared budget ([ADR 038](038-lifecycle-database-budget.md)):** Fuse the initial
  pause and revision lookup with the dedup read where possible, returning the POP
  control state even when no prior event exists. Charge all reads and write
  preparation for a ban turn against the existing 5-second allowance—no extra
  budget for pause and no timeout around `COMMIT`.

### 2. Admission, atomic paused outcomes, and lifecycle behavior

Gate inside `admit_ban` after auth, destination/input validation, speaker-binding,
shutdown check and dedup lookup, before inventory, policy, correlation or
mitigation writes.

- **Fail closed on unknown state:** Any failure reading the POP control row
  returns `503 Service Unavailable`, stores nothing, and is never reported as
  "not paused" or initialized to `0` in metrics.
- **Atomic paused storage:** While paused, insert or finalize the event,
  `ban_admission_pop`, terminal `outcome = 'paused'` and `outcome_reason` in one
  fenced transaction holding `FOR SHARE` on `automation_controls` before answering
  `202 Accepted` (`status: "paused"`; wrapped as `200 OK` by Alertmanager and
  generic webhooks). Handle retryable existing rows (`not_recorded`/`failed` with
  no admitted IDs) under lock without altering immutable payload fields or
  committed IDs, and never let a post-handler error path overwrite `paused`.
- **Paused IDs stay final:** `paused` is write-once and terminal for
  `events_source_external_ban_key`. Resending the same `(source, external_event_id)`
  after resume stays a duplicate and does not auto-mitigate. This preserves audit
  history, keeps HMAC replay protection intact, and stops bad still-firing alerts
  from firing on resume.
- **Split multi-rule events:** If a pause commits between per-rule commits of one
  ban, later rules fail the revision/pause check; the event keeps its already
  admitted mitigation IDs and reports a partial result rather than `paused` with
  an empty ID list.
- **Existing rules and manual control:** Repeated detector bans do not extend TTLs
  or clear deferred unbans while paused. Detector unbans, unban holds, TTL expiry,
  reconciliation of existing live rows, lease renewal, scrubber diversions and
  manual create/extend/withdraw continue unchanged.

### 3. Corroborating signals during a pause

Unexpired cached signals from `POST /v1/signals/corroborator` collected during a
pause **count** for new post-resume primary bans, subject to normal
`window_seconds` expiry and [ADR 022](022-confidence-decay.md) confidence decay.
Corroborators cannot actuate mitigations on their own, so actuation still requires
a fresh post-resume primary ban, and normal expiry prevents stale signals from
surviving a long pause. However, `recompute_group_aggregates` must not flip sticky
`corroboration_met` to `true` on open groups for a paused POP, preventing a
pre-pause faulty primary event from crossing the threshold while paused. Isolate a
faulty corroborator by revoking its ingest token before resuming.

### 4. API promise, visibility, and pre-resume review

Pause commits `automation_controls` and its audit row first, then takes a bounded
local drain wait on `mitigation_lock`, rechecks the original `Turn` and `revision`,
and answers with `durable: true` separately from `local_drain: "finished" | "unknown"`.
A `finished` drain never promises that no already-committed intent or in-flight
RPC can still be announced or reconciled; the boundary is durable authorization,
not network arrival.

Readable pause state (`paused`, `active`, or `unknown`) is exposed on the control
endpoint and `GET /v1/health/detail`, alongside `prefixd_automation_paused{pop}`
(absent until read cleanly, never defaulted to `0` on failure) and a warning alert
for a forgotten pause. There is no automatic expiry timer.

Before resuming, the review endpoint reports: events paused since `paused_at`,
mitigations still active, mitigations expiring soon, and deferred unbans. The
review text states plainly that a running attack carrying an already-paused event
ID will not come back by itself after resume (including Alertmanager alerts that
reuse `fingerprint` + `startsAt`), and that operators must create a manual
mitigation or authorize a new detector episode/ID.

### 5. Rollback and restore

Migration `029` is one-way: `0.30.0` (`LATEST_VERSION = 28`) refuses schema `029`,
and `prefixdctl rollback` handles `028 -> 027` only. Restoring a pre-upgrade
backup can lose an active pause, consumed paused event IDs, **and revoked API
tokens created or revoked after the backup**. Upgrade notes must require isolating
detectors outside prefixd and stopping all controllers before any restore or
downgrade to `0.30.0`, preserving audit and event records, reconciling speaker
state and pending withdrawals, verifying detector isolation after restore, and
explicitly re-authorizing detectors before reopening ingest.

### 6. First PR scope and barrier tests

- **First PR:** migration `029`, revision-locked admission and extension ordering,
  atomic fenced `paused` event storage, Admin pause/resume with reason and audit,
  readable state (`paused`/`active`/`unknown`), forgotten-pause Prometheus alert,
  pre-resume review payload, dashboard event-list support for `paused`
  (`frontend/lib/api.ts`), upgrade and troubleshooting docs, and tests.
- **Later:** dedicated `prefixdctl` pause/resume subcommands, dashboard pause/resume
  controls, WebSocket frames, and per-source pause.
- **Barrier tests (no sleeps):** separate PostgreSQL connections racing pause
  against detector create and extend; a dropped caller after `COMMIT` is sent;
  controller fence transfer across pause/admission; rapid pause->resume rejecting
  a pre-pause revision; a multi-rule event split by a mid-event pause; negative
  controls on every automatic path proving unpaused admission works; and `503`
  fail-closed behavior when the control row cannot be read.

## Consequences

- Every active or newly promoted controller honors a pause before its first event
  with no warm-up cache race and no deadlock cycle across existing locks.
- Operators must review paused events before resuming; a legitimate ongoing attack
  whose detector reuses a paused event ID needs manual mitigation or a new ID.
- Pause checks share the 5-second turn budget and fail closed under DB outages.

## Rejected alternatives

- **Paused-only row (absent when unpaused):** PostgreSQL cannot row-lock a missing
  row, leaving a race with concurrent commits and pause->resume cycles.
- **Reopen paused IDs automatically on resume:** Overwrites audit evidence,
  weakens HMAC replay defense, and lets bad still-firing alerts actuate on resume.
- **Separate post-insert outcome update:** A crash or timeout leaves `outcome`
  `NULL`, allowing a resend after resume to actuate a supposedly paused ID.
- **Automatic pause expiry timer:** Silently resumes bad detectors mid-incident.

## Amendment 2026-12-20: As built

Building the first PR settled these points. They replace the text above where it
differs.

- **Paused events have their own link table.** `automation_paused_events`
  (`pop`, `revision`, `event_id`) names the events that one pause refused. A
  filter on `paused_at` misses a ban that failed before the pause and was finished
  as `paused` by a resend: its `ingested_at` is older than the pause. The table has
  no foreign key, so migration `029` takes no lock on `events`.
- **The first read takes no lock on the control row.** The dedup read locks the
  event row first, then reads the control row without a lock. A `FOR SHARE` here
  would reverse the lock order of section 1. Every write of the ban checks the
  state and revision again under `FOR SHARE`, so the plain read decides nothing
  alone.
- **A missing control row means never paused.** It reads as revision 0 and the
  first lock creates it. Only a failed read is `unknown`.
- **Corroboration is gated where it is written.** The transition to
  `corroboration_met` holds control rows `FOR SHARE` to `COMMIT`. A corroborating
  signal holds the rows of every POP stored on the group, in POP order, so a shared
  group stays open while any of them is paused. The POP that received the signal
  counts only for a group without POPs. When a POP joined after the signal read
  the group, the write changes nothing and the signal reads the group again.
  POPs only join a group: every group write stores the union of the stored and
  written POPs, so a write based on an older read never drops one. A primary
  ban holds only its own POP's row: a pause at one POP must not stop a ban at
  another, so that ban can still corroborate a shared group.
- **The event's reason names the pause revision**, not the administrator's text,
  which needs the Operator role. The audit log and the control endpoint hold the
  text.
- **A ban that was interrupted before its outcome was stored** has no `paused`
  row, because nothing told its detector so. A resend during the pause is finished
  as `paused`; a resend after resume acts.
- **A repeated pause or resume changes nothing and writes no audit entry.**
  Section 1 asks for an audit row with every pause; a repeat is not a change, so
  the row of the first pause stands, with its time, actor and reason.
- **A pause answers before correlation.** A ban at a paused POP is `paused`
  even when it is also below its corroboration threshold: the pause is what an
  operator can act on, and nothing is created either way. Such a ban joins no
  signal group. A pause that commits after the ban read the state but before
  correlation found the threshold unmet leaves that ban `awaiting_corroboration`:
  it created nothing and did not corroborate its group.
- **A paused event stays evidence.** A ban can join its signal group before a
  pause commits, and storing it as `paused` leaves that membership alone. The
  pause decides admission, not evidence: the gate keeps a paused POP's groups
  open, and after resume the event counts like any other, as a refused event
  does. Removing the membership would race with a membership insert still in
  flight and leave the group's stored aggregates and its sticky flag describing
  an event that is gone.
- **`corroboration_met` is sticky in storage.** Every group update keeps a stored
  `true`, so a write based on an older read never clears it.

## Amendment 2026-12-25: Dashboard controls

Section 6 left the dashboard controls for later. The control row, the review, the
audit entries, the forgotten-pause alert and the state on every page are built, so
the controls add no API and no new state.

- **One place.** The button is on the Automation line of **Settings → System** and
  exists for Admins only. Overview, Live and the wall have none: next to Withdraw
  during an attack, a pause is the opposite of what is usually wanted. The strip
  above every page links an Admin there, except on that page itself, and tells everyone else that an Admin can
  resume.
- **Both directions ask first and need a reason.** The pause says what stops and
  what goes on. The resume shows the numbers of the review before it can be
  confirmed. A review that cannot be read is said to be unknown and does not block
  the resume. The API is unchanged: a resume without a reason is still accepted.
- **Only the controller says what the state is.** A `200` counts when it is durable
  and names the wanted state. Any answer that is not a documented refusal makes the
  state "Not known" until `GET /v1/automation` settles it. `local_drain: unknown`
  stays on the page as a warning.
- **A resume is for the pause that was reviewed.** The dashboard compares the
  revision while the dialog is open and again right before it sends. The API takes
  no expected revision, so a pause that starts between that read and the resume can
  still be ended by it. An expected revision in the API would close this gap.

## Amendment 2026-12-26: Expected revision

The third API gap from the previous amendment is closed without changing a
request that omits the new field.

- **Optional `expected_revision`.** `POST /v1/automation/pause` and
  `POST /v1/automation/resume` accept an optional integer `expected_revision` in
  their JSON body. The controller checks it in the same fenced transaction as the
  change, while holding the POP's control row `FOR UPDATE`, before any update or
  audit insert. A total order therefore decides one winner when two admins send
  the same revision.
- **A mismatch is a coded refusal.** A different stored revision answers `409`
  with `code: "conflict_automation_revision"` and a message naming the stored and
  expected revisions. The transaction rolls back, so the row and `audit_log` stay
  exactly as they were; no control row is created for a never-paused POP either.
  This check runs before the repeat rule: a stale revision is refused even when
  the POP already has the requested paused or active state.
- **Omitted keeps the old contract.** Without `expected_revision`, pause and
  resume apply to the current row with the previous last-writer and repeat
  behavior, and every existing client keeps working.
- **Dashboard and CLI send what they showed.** The dashboard sends the revision
  it displayed for pause and resume, and the server decides, so there is no
  extra `GET /v1/automation` before a resume. When a `409
  conflict_automation_revision` arrives, it reads `GET /v1/automation` again,
  shows who paused in between (or that the state changed again) through the
  existing dialog, and keeps the typed reason in the field. If that read fails
  or answers `unknown`, it shows the generic changed message and refreshes
  health detail, so a retry does not send the old revision again.
  `prefixdctl automation resume` reads the review once, shows it, and sends the
  revision of exactly that pause; `prefixdctl automation pause` sends no
  revision so an emergency pause is never refused. On the coded conflict the
  CLI reads `GET /v1/automation` once to say nothing was changed, that the
  pause is another one than the one shown, and who started it and when; if that
  read fails it names `prefixdctl automation status`. Admins do not pass
  revision numbers.
