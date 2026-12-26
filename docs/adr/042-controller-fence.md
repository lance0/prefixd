# ADR 042: PostgreSQL controller fence

## Status

Accepted 2026-12-21. Extracts and supersedes the controller fence section of
[ADR 027](027-blackhole-mitigations.md#controller-fence), including the
2026-11-16 renewal clarification and the 2026-12-19 fence-turn amendment. It
records the implementation in [src/fence.rs](../../src/fence.rs).

## Context

Controllers can overlap during a rolling deploy or after a crash. The lifecycle
mutex in [src/state.rs](../../src/state.rs) is in-process only: it serializes
local writers and scheduler work, but cannot stop another process from mutating
the same speaker. An injection lease protects routes when a controller stops,
but it cannot choose between two live controllers, and two processes sharing an
owner cannot distinguish their turns at the speaker.

The controller fence is the cross-process exclusion for speaker mutations. It is
keyed on the owner derived from the POP and the registered speaker target, the
same owner used by the injection lease, and covers every speaker mutation:
FlowSpec and blackhole, leased and unleased. It does not depend on the lease or
on blackholes being enabled.

## Decision

### Lock key, session, and startup

The fence key is the first 8 bytes, big-endian, of SHA-256 over the fixed tag
`prefixd-controller-fence\0` followed by the owner. The tag keeps the key apart
from other advisory-lock users, and the single 64-bit key form does not overlap
the two-integer quota lock.

The controller opens a dedicated PostgreSQL connection outside the sqlx pool,
names it `prefixd-controller-fence` in `pg_stat_activity`, sets server-side TCP
keepalives (`tcp_keepalives_idle = 10`, interval `5`, count `3`) and a
25-second `tcp_user_timeout` for unacknowledged replies, and calls
`pg_try_advisory_lock(key)` once. A failed connection or lock attempt fails
startup; another session holding the lock starts this controller in standby.
One-shot maintenance operations use the same fence through
`acquire_for_maintenance` and refuse while a controller holds it
([src/main.rs](../../src/main.rs)). Target adoption takes that maintenance
fence before registration only when the target is already registered; a
target that was never registered has no owner a controller could hold.
Dry-run retirement registers the speaker target first and takes the
maintenance fence before changing intent.

Before creating a speaker connection, startup tries the controller fence. It
creates the speaker connection whether or not it holds the fence, and wraps it
in `FencedAnnouncer` in both cases, so a standby controller observes the
speaker but cannot mutate it. A background task then owns the session:
it probes the held connection with `SELECT 1` every 2 seconds with a 2-second
timeout, and while in standby retries `pg_try_advisory_lock` every 5 seconds with
a timeout rather than blocking in `pg_advisory_lock`. A probe failure or closed
connection makes the controller standby and causes the next iteration to
reacquire on a new connection. Process exit closes the session and releases the
lock; a graceful drain stays fenced until exit. The connection must be direct or
use a session-mode pooler, because a recycled pooled connection or transaction
pooling breaks a session advisory lock.

### First activation (2026-12-23)

Hold the controller lock on the session that imports `safelist.prefixes`.
The first owner commits the startup list before publishing an active fence.
A standby records the number of committed `safelist_remove` audit entries
for each configured key in the same statement snapshot as the lock attempt.
On promotion, serialize with safelist writers before reading those counts
again. Import only keys whose counts have not changed. A delete and its
audit entry commit together. Counts rely on the append-only audit history,
not on controller clocks or on the order in which transactions begin.
An import failure stops initial startup or leaves a candidate in standby
until a later poll succeeds. After activation, reacquisition skips the import
so an operator's deletion survives a reconnect. Maintenance never imports.

### Tenure, epoch, and turns

`ControllerFence` holds the active state in a watch channel and a monotonic
`loss_epoch`. Losing the fence increments the epoch; taking it again creates a
new tenure with the same new epoch and resets the tenure start time. `epoch()`
returns the current epoch only while active and returns `Standby` otherwise.
`ensure_epoch(epoch)` succeeds only while active at exactly that epoch, so a
controller that lost and regained the fence still refuses work from the earlier
tenure with `FenceLost`. `with_observation_epoch` holds one watch read while
taking an observation and its epoch together, so health and export snapshots are
tied to one tenure.

A mutation takes a `Turn` with `begin_turn` before the first read that selects
work and carries that turn through speaker calls and durable commits. A turn's
`ensure` compares its epoch, and `ensure_for` also requires the same fence
instance. `Turn::lost` waits for the epoch to change and ends the turn even if
loss and regain occur between polls. `Turn::refuse` converts a refusal decided
in an ended turn into `FenceLost` except for an already committed local
retirement or an error that decided nothing; the earlier controller must not
speak for a tenure that ended.

`FencedAnnouncer` applies `turn.ensure_for` immediately before each FlowSpec,
blackhole, and guarded-FlowSpec writer call: adds, leased adds, bounded adds,
withdrawals, and guarded windows, adds, renewals, and deletes. Reads and
observations pass through, so a standby controller can still observe health,
peering, leases, and export state. Callers also re-check their turn before their durable commits
and after speaker calls; repository fenced helpers in
[src/db/repository.rs](../../src/db/repository.rs) carry the same held epoch to
the final commit check.

### Standby and lease renewal

A controller without the fence is in standby:

- Non-safe API requests are refused with `503` and code `standby` by
  `require_active_controller`; reads keep working
  ([src/api/handlers.rs](../../src/api/handlers.rs)). The shared error table
  classifies `standby` as distinct from `fence_lost`
  ([docs/reference/api.md](../reference/api.md#error-codes)).
- The scheduler's standby loop only reads leased intent on the reconciliation
  interval while waiting for the fence or shutdown; it runs no reconciliation
  or expiry mutation until it holds a turn again
  ([src/scheduler/reconcile.rs](../../src/scheduler/reconcile.rs)).
- Authenticated health detail reports `status: "standby"` with empty reasons,
  and `GET /v1/ready` returns `503` with `status: "standby"` while `GET
  /v1/health` remains the public liveness check
  ([src/api/handlers/health.rs](../../src/api/handlers/health.rs),
  [docs/reference/api.md](../reference/api.md#standby-controller)).

Ordinary injection-lease renewal is deliberately unfenced. `RenewLease` only
extends routes and rules the owner already holds; it cannot add or resurrect
one, and a second process renewing with the same owner is harmless. Gating it
on the fence would tie lease survival to PostgreSQL availability and drop
leased intent during a database outage inside its TTL. Renewal is instead
bounded by the stored leased TTLs: the keeper seeds and refreshes its bound
from active leased rows, stops one margin after the latest expiry, and a
standby reads leased intent on the reconciliation interval to follow the same
bound ([src/domain/lease.rs](../../src/domain/lease.rs),
[src/fence.rs](../../src/fence.rs),
[ADR 003](003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)).
When a standby has stopped at that bound and cannot read leased intent, health
reports the lease state as `standby` rather than claiming expiry, because the
active controller may keep the lease live.

### Loss and one in-flight RPC

A failed fence probe, dropped connection, or PostgreSQL restart means the
session lock may be gone. The controller marks itself inactive at once,
stops starting speaker mutations, returns to standby, and polls for a new
session. The probe cadence is 2 seconds with a 2-second timeout, so a lost
session can go unseen for roughly 4 seconds before the next turn check, plus the
deadline of an RPC already in flight.

The turn is checked before the speaker call, not after it. An RPC already sent
when the fence is lost may still land after another controller takes over, and
canceling the client future cannot recall a request the worker already
dispatched. The fence does not turn that ambiguity into success or absence:
an add whose intent committed stays unconfirmed, a withdrawal keeps its
durable `Withdrawing` intent and original rule, actor, reason, and operation
ID, and an ambiguous delete stays pending. Deletes name the exact rule and
revision and are idempotent, and guarded windows are time-bounded, so the next
holder reconciles the durable intent and corrects the speaker. An RPC result is
recorded only if its database write succeeds; a lost turn never converts an
ambiguous delete into a fresh announcement, and a caller re-checks its epoch
after each call ([src/fence.rs](../../src/fence.rs),
[docs/reference/speaker-backends.md](../reference/speaker-backends.md#interactive-speaker-deadline)).

**Correction, 2026-12-22:** Only guarded scrubber deletes name the exact rule
and admission revision. Ordinary rustbgpd FlowSpec and blackhole deletes name
the key and injection owner, so an earlier attempt can land after a successful
retry and remove a replacement under the same owner. The next successful
repair restores the active rule.

**Amendment, 2026-12-25:** Reconciliation does not delete an unowned ordinary
FlowSpec rule on the speaker, including a late add from a previous fence holder
that landed after a withdrawal completed. `sync_announcements_with` in
[src/scheduler/reconcile.rs](../../src/scheduler/reconcile.rs) records unknown
FlowSpec rules matching the controller's owner without withdrawing them, and
`report_late_adds` in
[src/scheduler/reconcile/late_add.rs](../../src/scheduler/reconcile/late_add.rs)
compares them read-only against completed withdrawal history and logs a
possible late add. Only matching orphaned blackhole routes are deleted by
`withdraw_orphan`; an unowned ordinary FlowSpec rule remains until an operator
withdraws it or the injection lease expires without renewal
([docs/reference/speaker-backends.md](../reference/speaker-backends.md#interactive-speaker-deadline),
[formal/rule-ownership/README.md](../../formal/rule-ownership/README.md)).

### Relationship to the in-process lifecycle mutex

The two locks have different scopes and both remain required. The in-process
`AppState::mitigation_lock` serializes local lifecycle work, keeps a database
read and its speaker mutation ordered within one process, and is released
between scheduler rules so operator requests can proceed. The PostgreSQL fence
serializes controller processes that share the database and gives each tenure
an epoch that invalidates stale reads after loss and regain. The settled lock
order is controller fence and turn first, then the lifecycle mutex, then
database transaction locks ([ADR 039](039-pause-automated-mitigations.md)); a
mutation that bypasses the mutex is still stopped by the fenced speaker and
commit checks, while a second process is invisible to the mutex.

### What the fence cannot see

- **Another database.** The advisory lock is scoped to one PostgreSQL database
  and owner. A controller using another database can hold the same owner and
  mutate the same speaker. Startup's lease check against speaker rules and
  routes under that owner is the only check for that case, and it runs only
  when a lease is configured: `bgp.rustbgpd.leased_flowspec` for FlowSpec, or
  leased blackholes on a speaker with the injection lease
  ([src/guardrails/blackhole.rs](../../src/guardrails/blackhole.rs),
  [docs/reference/speaker-backends.md](../reference/speaker-backends.md#injection-lease)).
  With GoBGP, or with no lease configured, nothing detects a controller on
  another database.
- **Another tool writing to the speaker.** A script, operator, or second
  controller using different ownership does not take this lock. Speaker
  ownership checks refuse foreign injected routes, but the fence does not
  protect speaker state from other writers or prevent an operator from changing
  it ([docs/explanation/architecture.md](../explanation/architecture.md),
  [docs/reference/speaker-backends.md](../reference/speaker-backends.md#blackhole-lifecycle-and-reconciliation)).
- **The speaker's view of a turn.** Neither rustbgpd nor GoBGP compares this
  fence epoch; two controllers sharing an owner look the same to the speaker
  ([src/fence.rs](../../src/fence.rs),
  [docs/reference/speaker-backends.md](../reference/speaker-backends.md#interactive-speaker-deadline)).
  The bounded detection window and one in-flight RPC remain the overlap limit,
  which is why durable intent and read-back reconciliation are part of the
  design.

## Consequences

- One active controller per owner and database holds the speaker mutation
  fence; a second sharing that database starts in standby, returns `503` for
  mutations, reports `standby` in health, and retries every 5 seconds.
- A lost session forces standby, invalidates earlier turns through the epoch,
  and bounds unobserved overlap to the fence check window plus any in-flight
  RPC. The next holder reconciles durable intent rather than assuming a failed
  call did nothing.
- Lease renewal survives a database outage within its stored TTL bound and is
  reported as `standby` when a standby stops at that bound; all adds, deletes,
  and re-adds remain fenced.
- Deployment must provide a direct or session-mode PostgreSQL connection for
  the fence; passing it through transaction pooling breaks the lock.
- The fence is not a substitute for startup ownership checks, speaker
  ownership checks, or the in-process lifecycle mutex, and it cannot see
  another database or another writer.
