# ADR 038: Share one database budget across a lifecycle turn

## Status

Accepted 2026-12-20. Implemented for detector bans and correlation, manual
FlowSpec, VPN destination, source-only and blackhole creation, operator
withdrawals, lifetime extensions, scheduler mutations, safelist additions and
the scrubber. The 2026-12-23 amendment covers detector unbans.

## Context

The controller holds `AppState::mitigation_lock` while it checks ownership,
records intent and changes speaker state. An operator withdrawing one rule can
wait behind a detector event, a reconciliation repair or a scrubber operation.
A pool acquisition timeout stops counting when the caller gets a connection.
It does nothing for a query waiting on a table lock.

Several writes already limit preparation to five seconds. An operator
withdrawal prepares two writes, with fresh ownership reads before each phase
and a speaker call between them. Giving each write five seconds leaves the
reads unbounded. Giving each read another five seconds makes the wait grow
with the number of queries and, on a sweep, the number of rows.

## Decision

Allow five seconds of database work per acquisition of the lifecycle mutex.
**This limits database waiting, not how long the controller holds the lock.**
A bulk withdrawal takes the mutex once per item. A detector ban takes it once
for all the rules of that event. The unit is neither the HTTP request nor the
controller fence epoch.

Charge reads and write preparation against the same remainder. Count pool
acquisition, transaction setup, lock waits, statements and fetching results.
Pass the scoped repository through nested calls. Never restart the allowance
on a retry or the next row. A failed read cannot establish that a rule has no
owner, that a withdrawal is absent or that a quota has room.

### Manual creation

Manual FlowSpec, VPN destination and source-only creation get the full five
seconds as their reserve is zero. Manual blackhole creation reserves the last
second for the audit written after the speaker accepts the add. Ownership,
safelist, FlowSpec quota and new-mitigation rate reads and admission
preparation all spend the same budget. The read-only preview keeps its own
five-second deadline and does not take this budget.

A failure before the admission commit sends nothing and saves nothing. After
the admission commit, a later timeout is answered as a saved mitigation that
may be active; refresh the mitigation and audit before retrying, and never
assume the admission was absent. A confirmed owner mismatch still retires the
row locally and answers `409`. A timeout during that local retirement is not a
clean refusal: the row stays saved and active. If the withdrawal request was
already saved, reconciliation finishes it locally without a speaker call. If
it was not, the row is still wanted intent. Reconciliation reports the owner
mismatch while the foreign rule exists and announces our rule if that rule
disappears before the TTL ends. At expiry it records a request that includes
a speaker delete under our own owner. rustbgpd refuses that delete while the
foreign rule remains, so the request stays pending and the foreign rule stays
in place.

A post-admission safelist read failure sends nothing and retains blackhole
intent as unconfirmed. A post-add audit timeout is logged as an unconfirmed
audit and does not turn the accepted add into a failure.

### Detector bans and correlation

A detector ban takes the mutex once and spends one budget on all of its rules:
the lookup by event ID, ownership, safelist and quota reads, the event insert,
correlation, and each rule's admission or extension. The last second is
reserved for the audit of a detector blackhole's add and for the final event
outcome. Time before the mutex is not charged. The only database reads there
are the API token or session lookups that authenticate the request. The
inventory, playbook and correlation configuration are in memory.

The lookup by event ID locks the row so that a retry waits for an earlier
admission's commit. It writes nothing and has no commit of its own. The event
insert and every correlation write check the fence immediately before `COMMIT`:
a lost fence answers `503` and does not store that step. The outcome write
limits its preparation, not its `COMMIT`.

A ban that fails on the database answers `503` on every route, like an unban.
Detectors resend on `503` and may treat `500` as final. The bundled FastNetMon
script does, and FastNetMon runs it once per ban. A stored row that cannot be
decoded keeps `500` on `/v1/events` and FastNetMon, because a resend cannot help.

A failed or timed-out correlation step fails the ban, so a ban never skips
required corroboration. This covers storing the group, its dimensions and
playbook, the event's membership, matching and attaching corroborators, reading
the members and saving the confidence. All matching corroborators are attached
in one transaction, or none. Resolving the group after an admission is best
effort and only logged, but it checks the fence too: a former controller does not
resolve its successor's group.

When a rule fails with a server error, the ban still tries the rules after it
with the time that is left. Besides the database, that includes a lost fence and
a pending withdrawal at the rule's route. If at least one rule was created or
extended, the answer stays `202` and the event ID stays a duplicate. The
response, the stored outcome reason and a server warning give the number of
rules that failed this way and say that a resend of the same event does not
create them. Rules that a quota or guardrail refused are not counted. The
outcome write can fail with the same database, and a controller that lost its
fence does not write it; the response and the warning still carry the notice. If
no rule was created or extended, the ban fails and the same event ID can be sent
again, unless a rule was saved and its commit acknowledgment was lost.

Refusal audits are written after the mutex is released, under one limit of two
seconds for all of them. They are best-effort evidence and the request waits
for them, so this limit is the one exception that also covers `COMMIT`. A
warning reports entries that were not confirmed; they may still have landed. An
entry can also commit just after the fence is lost. That is accepted: the
refusal happened while the fence was held, and the entry is append-only evidence.

Keep stricter deadlines. Lifetime extension has five seconds from before it
queues for the mutex through preparation. The scrubber's four-second pass
still covers the entire pass. Neither gets extra time from this budget.

Use the bounded read path and transaction-local PostgreSQL limits. Bound the
whole read on the client too. For a write, stop on exhaustion before sending
`COMMIT`. Drop the transaction, including any tentative audit. Check the
original fence epoch immediately before committing. Keep the transaction-local
settings until the transaction ends.

Do not charge speaker calls or `COMMIT` to the database budget. Do not put a
new timeout around a handler or an in-flight commit, except for the refusal
audits above. Keep the scrubber's existing whole-pass limit. A lost
acknowledgment does not prove a rollback. Keep the existing safeguards for
uncertain detector unban commits, including the conservative lease bound in
ADR 036.

Limit each idle gap in a repository write transaction so a stalled owner
cannot keep locks indefinitely. Set `idle_in_transaction_session_timeout`
locally before taking locks, capped by the statement allowance, the remaining
phase budget and any stricter server setting. Keep it at least 250
milliseconds, unless the server setting is stricter, so a transaction near its
phase deadline is not ended between two quick commands. Use five seconds for
startup and access writes without a phase budget. Read the server value with
`SHOW` and apply limits with `SET LOCAL`: neither takes a snapshot, so a
transaction under a REPEATABLE READ session default still takes its snapshot
after its first lock. This clock runs only while
PostgreSQL waits for the next command, never during a statement or `COMMIT`.
It does not bound the whole transaction or change the migration or fence sessions.

Session writes run outside the lifecycle turn with three seconds per write,
including checkout and commit. Advisory last-login and token-use stamps get
one second each; PostgreSQL limits lock waits and active statements even
when the caller disconnects. Credential writes begin with an explicit
`READ COMMITTED`, read the idle default with `SHOW` and set their limits with
`set_config`. That query's snapshot is harmless there, because each later
statement takes its own. Idle session refreshes and the two stamps are
advisory: each takes a connection only if one stays free, never queues for a
busy pool, and is skipped otherwise, so it cannot hold the slot that admission
or withdrawal needs. Returning that connection stays within the write's
deadline; a release that cannot drain in time closes the connection instead.

### Withdrawal and partial progress

Record the immutable request before deleting anything. Read it back and
check the target and current owner again. Keep one second of the five for
completion. After the delete, use that second and any other time left to
complete the exact operation and write its audit together. A slow speaker
cannot spend the time set aside for this transaction. This gives completion
a chance to run, not a guarantee: checking out a connection may use the
whole second. Preparation gets the larger share because the operator must
repeat a request that never reached storage.

If completion cannot proceed, leave the durable request for reconciliation.
Do not announce the rule again, replace the request or report a successful
withdrawal on the strength of the speaker reply. If the commit result is
unknown, the operator or reconciliation checks the stored state. The request
handler does not issue another read after losing the commit reply.

When adding a safelist entry, save all covered withdrawal requests in one
transaction before starting any deletes. Check each against the owners read
under the lifecycle mutex before the transaction. In the transaction, lock the
covered mitigation rows in ID order and recheck their current version, POP,
speaker target and existing pending intent. A conflicting or malformed row is
left out and named in `withdrawal_error`; the others are saved. Source-only
rules are skipped before their destination is parsed, and a malformed
destination on another applicable row is reported. If recording is not
confirmed, say so and attempt no deletes; only committed requests are pending.
A lost commit reply is unknown, never reported as nothing saved. After
recording commits, release the lifecycle mutex and finish each saved request in
its own lock turn with its own budget. A request reconciliation completed in
between is neither an error nor this request's completion. Stop after the first
failed delete; the scheduler finishes the remaining requests. When attaching a
cached signal to a group, commit the membership and its back-reference
together. Otherwise a retry can find the membership and skip the missing
back-reference.

### Scheduler turns

Take the mutex and a fresh budget for each pending withdrawal, expiry,
FlowSpec or blackhole repair candidate and possible orphan. Keep the original
fence turn for the stage. A failed read authorizes neither an add nor a delete.
Fail the run, keep incomplete lease re-adds pending and continue independent
rows. Stop the stage on fence loss. Scans outside the mutex do not spend a
candidate's allowance.

Use the mitigation read under the mutex to request withdrawal. Still check
active owners before recording it, then read the stored operation, mitigation
and owners again before deletion. A retry of a saved request skips preparation
of a new request. Reserve the last second for completion or a post-RPC audit.
If an orphan delete succeeds but its audit fails, report the failure; there
is no pending withdrawal to replay. A missing blackhole add audit does not
undo the speaker's acceptance.

The one-second reserve and half-second server cleanup margin leave about
3.5 seconds for database work before deletion. If every attempt needs longer,
every pass can fail even while PostgreSQL answers individual queries. Check
reconciliation errors, timeout operation and phase, pool saturation, lock
waits and the cost of ownership scans. Retrying does not raise the limit.

### Scrubber

Arming a profile, creating a diversion and requesting withdrawal each take
the mutex once. Share five seconds across the inventory, safelist and quota
reads, admission and every save in that turn, including both legs of a pair.
Keep the last second for the arm audit, recording speaker results or saving
a latch. The admission, a window authorizing an add and the first withdrawal
request must fit before that reserve. Check the original fence epoch before
committing the arm and readiness audits. Do not publish an armed profile
without a confirmed audit and still-current readiness.

A failed inventory read authorizes no add and proves no withdrawal. Record
the first requester and reason with the withdrawal before deleting either
leg. If a save's commit is uncertain, stop using the snapshot and latch the
profiles. The next pass reads durable intent again before draining. Keep
the original revision, authorization barrier and final check for absence.

The scheduled pass still has four seconds from before the readiness probes,
including lock waits, speaker calls and commits. Cap database phases at
that same deadline. An incomplete pass latches the profiles even if a
canceled commit later lands.

### 2026-12-21 amendment: classify client deadlines apart from pool timeouts

Classify a client timer or exhausted statement allowance as
`DatabaseBudgetExceeded`. Preserve `PoolTimedOut` from SQLx and from the
immediate refusal to take a reserved pool slot. A lifecycle phase records
the cause before returning the common budget error. Credential lookups treat
both timers as storage outages. The post-checkout refusal in
`credential_read` is a credential-store error, not `PoolTimedOut`. This
changes neither the deadlines nor the commit boundary. In particular, a
session write deadline includes commit and does not establish rollback.

### 2026-12-23 amendment: detector unbans

Give planning five seconds including queueing, lookup and the existing
uncertain commit boundary. Release the mutex after publishing the lease bound
and queueing observation. The plan transaction records the attack end.

For each saved operation, reacquire the mutex and reread pending intent and
owners before deleting. Keep the mutex through completion. Otherwise a retry
could finish and a new ban could claim the route between validation and the
old delete. Skip operations that another turn finished. Write the event
outcome and refusal audit outside the mutex.

Give the sender 13 seconds per unban: planning, then one five-second database
budget including one second reserved for finishing, and one three-second
delete for each target the request starts. Each running target keeps its own
full budget even when the waiting request reaches its deadline; the request
stops waiting there, and the operation finishes under the lock as it does when
a client leaves. Before starting another target, the request reserves two
seconds inside that deadline for the event outcome and any refusal audit. If
the last delete finishes after the deadline, that end work gets a further
short grace, so the whole answer stays below 14 seconds. Stop on the first
unconfirmed operation. Reconciliation retries pending operations with its own
budget.

A detector ban can acquire the mutex between withdrawal turns. The first
pending owner starts one three-second window for the entire HTTP request.
During that window a ban that finds a pending owner releases the mutex
before storage or correlation, backs off and repeats from deduplication.
Each acquisition gets the normal five-second database
budget. The wait limits retries, not mutex acquisition or the response.
After the wait, admit available siblings and report missing rules as above.
A stuck withdrawal must not prevent protection on other ports.

## Consequences

A blocked query can now fail before the pool or server would have given up.
Operators may see a storage error sooner. They should refresh the mitigation
and audit before retrying an uncertain write, especially after a manual
creation answered that the mitigation was saved or its outcome is unknown. A
failure does not undo an earlier commit in the same turn. Keep per-item results
and distinguish a preparation timeout from a missing commit acknowledgment in
logs.

A timeout does not free its pool connection at once. A late statement can hold
it until the server's own limit ends it, so the next turn can still wait for a
connection.

A slow commit can still delay another writer. Speaker deadlines, retry policy,
queue time and work outside the database also affect response time. No new
operator setting changes those limits.

## Rejected alternatives

- **Limit each query or lower the pool timeout.** Neither limits the total
  wait across a sequence of reads and writes.
- **Run one wall clock across the handler.** A slow delete could leave no
  time to record success, even on the next attempt. Cancelling a commit
  could also make a durable change look like a refusal.
- **Release the mutex around a wait.** Another writer could change the owner
  between the check and the mutation. A database timeout does not replace
  lifecycle serialization or the controller fence.
