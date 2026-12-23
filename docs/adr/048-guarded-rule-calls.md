# ADR 048: Guard leased rule calls against late delivery

**Proposed, 2026-12-23. Not implemented.**

## Decision

Ask rustbgpd for one add epoch per injection owner, advanced by a
revision-checked delete, **even when the key is absent**. Use it for leased
FlowSpec and leased unicast blackholes together. Until both families have that
contract, keep the warning and manual checks. Do not automate FlowSpec cleanup.

An interactive call has three seconds. A timeout says nothing about the order
of commits. A slow reply alone causes neither failure. A request has to stall
*before* commit and another request has to overtake it, for example before RIB
queue admission. There are no incidence measurements. Expect both orders to be
rare on a healthy local speaker, more plausible during backlog or failover.

- An immediate unban after a timed-out add can finish before the add lands.
  A shared renewal can then keep dropping legitimate traffic indefinitely.
  [FlowSpec reports it](../../src/scheduler/reconcile/late_add.rs#L79);
  [blackhole cleanup](../../src/scheduler/reconcile.rs#L2235) needs a fresh
  exact match against limited history.
- A late delete also needs a successful retry and reuse of the same key before
  delivery. Expect fewer opportunities, except during rapid re-bans. Protection
  disappears until successful repair, normally within one 30-second cycle,
  longer if reads or writes fail. Neither local outcome proves enforcement.

The persistent false block warrants a speaker change. A second cleanup path
would still leave a period of false blocking and require retained history.
The cost is a new wire contract, durable revisions and a coordinated cutover.

## What exists

See rustbgpd [0.88.0][old] and [0.89.1][new], [ADR 0141][lease] and
[ADR 0144][guard]. Both versions have the same guards. Prefixd at `4bb00f34`
[sends a gRPC timeout](../../src/bgp/rustbgpd.rs#L273), not a commit deadline.
[FlowSpec](../../src/bgp/rustbgpd.rs#L1921) and [blackholes](../../src/bgp/rustbgpd.rs#L2146)
send `AddLeasedFlowSpec` or `AddLeasedPath` with owner and duration. The
returned `LeaseGeneration` (process incarnation and sequence) fences renewal,
not add or delete. An add can start another generation. Deletes check owner,
not admission. No operation ledger, cancellation acknowledgment or per-key
tombstone exists. `MarkReplayComplete` releases an End-of-RIB hold; it cannot
order a request that has not reached the queue.

`IssueMutationWindow` returns an owner-bound incarnation and sequence valid for
1 to 120 seconds on the speaker clock. `AddGuardedFlowSpec` and
`RenewGuardedLease` check it at commit and cap lease extensions at expiry.
`DeleteGuardedFlowSpec` needs no window. It compares owner and the nonzero
`admission_revision` visible on retained rules and leased keys. A matching
re-add must have identical content. An empty key accepts a still-authorized add.

[Scrubbers](../../src/scrubber/controller.rs#L1335) repeat exact deletes, then
require a final delete and inventory after 30 seconds, 120 for another
controller incarnation. A prefixd restart loses the local timer, not sent
calls or speaker windows. A rustbgpd restart loses local injections, leases
and windows; old windows fail. Rebuild desired state, not withdrawn intent.
Ordinary FlowSpec could use the wire methods, but the [adapter](../../src/bgp/guarded.rs#L124)
validates diversion legs, the `guarded:` namespace excludes ordinary writes,
and no guarded unicast RPC exists.

## Alternatives

Extra speaker RPCs relative to one add or delete and existing inventory and
renewal. Counts exclude transport retries.

| Choice | Remaining gap | Extra per rule | Extra per pass |
|---|---|---|---|
| A. Scrubber drain, extend guards to unicast | Neither after finalization. Reappearance possible during drain. | One final delete after early removal; one repeat per intervening drain pass | One shared window issue on cache miss, one complete guarded walk when finalizing (paged) |
| B. Add revision metadata to both families, compare on delete, clean up | Late add until discovery, possibly forever if proof is missing | Zero normally; one keyed read and one conditional delete per proven leftover | Zero with revision in inventory |
| C. Rotate add epoch on delete | Neither after success | Zero on a warm token; one fresh read and resubmission after a stale add, subject to budget | Zero steady state; one read per cold owner, shared across both families |

A also changes renewal behavior: a 120-second window cannot preserve the
[5 to 3,600 second lease range](../../src/config/settings.rs#L924).
B needs new methods too. Under the lifecycle lock, recheck the turn, registered
target, POP, enforced terminal row, exact frozen key, attributes, owner and
revision, and absence of any live or pending claimant. Require complete reads
and a fresh keyed match. Otherwise report only. A matching payload without a
revision cannot distinguish reuse. Apply the same proof to blackhole cleanup.
Never infer absence from an error, partial walk or unsupported observation.

## Request to rustbgpd for C

Add new `InjectionService` methods, not optional guards an old server can ignore.
Reserve a separate `epoch:` namespace. No legacy mutation or override through
prefixd. Keep the existing shared lease duration, generation and renewal rules.

1. `GetAddEpoch(owner) -> AddEpoch { fixed64 incarnation; uint64 sequence; }`.
   Return a stable token even before the first add. Bind it to the owner.
   Never reuse a token after expiry, eviction, counter exhaustion or restart.
   Unknown tokens fail closed. Bound the table; eviction invalidates tokens.
2. `AddEpochFlowSpec` and `AddEpochPath`: wrap the corresponding leased request
   plus required `AddEpoch epoch` and nonzero `uint64 admission_revision`.
   Compare the epoch in the RIB commit step, before any lease or route change.
   Stale: `FAILED_PRECONDITION/STALE_EPOCH`, no effect. Refuse other owners,
   other revisions and changed payloads; identical retries are unchanged as
   in ADR 0144. Return generation and expose revision on retained FlowSpec,
   local unicast, keyed and `ListLeasedKeys` reads.
3. `DeleteEpochFlowSpec` and `DeleteEpochPath`: canonical key (including scope
   or path ID), owner and nonzero revision. Mismatch or unowned entry: refuse
   without effect. In one RIB step advance the epoch and remove the matching
   row or confirm absence. Return `DELETED` or `NOT_PRESENT` and the new epoch.
   Neither result changes other routes, lease generation or deadline. Never
   acknowledge absence without invalidating earlier adds. Repeating can rotate
   again. A lost response is unknown, not evidence of absence.

An add committed first is removed. An add arriving second has a stale token.
A delayed delete cannot remove a different revision. Rotation may reject an
unrelated in-flight add. Cache the returned epoch per target and owner. Sample
it **before** rechecking the fence turn, current durable admission, deadline
and absence of withdrawal under serialization. Never refresh a token under an
old decision. On staleness reselect from scratch within budget or defer to
repair. A delayed reply can waste a retry, not authorize a retired admission.

Persist a never-reused revision before first send. Keep it across repair,
lease replay and TTL extension. Freeze it with the rule, target, actor, reason
and operation ID before deletion. Retry the same delete across takeover,
unknown reply or failed database commit. Block key reuse until durable success.
A read of absence cannot replace that delete. Preserve outage renewal limits.

[ADR 045](045-open-attacks.md) renews eligible TTLs in PostgreSQL only. Keep
its locked eligibility check and expiry ordering. No blackhole TTL renewal.
An unban records its selection and replay result atomically: kept or
[held](036-unban-hold.md) rules retain their revision, deferred rules cannot
renew, and only withdrawal or expiry starts deletion. Replay never selects a
replacement. Do not hold the lifecycle lock waiting for a window to expire.

## Upgrade and rollback

For A, B and C, old rows lack revisions. A and C also change namespaces.
Drain under the old contract, stop all writers, restart the isolated speaker
to discard queued work, verify empty local inventory and resolve discrepancies
before reopening admissions. Plan a protection gap. Never adopt or delete an
unknown row. Raise the minimum to the first qualified release. Reverse the
drain and restart before downgrade, waiting out A's windows. A migrated
database needs a compatible pre-upgrade backup or a fresh database, not an
older binary on the new schema. Preserve audit history and prevent revision
reuse across restores. No mixed writers or fallback RPCs.

[GoBGP 4.10.0][go] assigns a UUID after add and can delete by UUID. A lost
reply can hide that ID. [Prefixd deletes by path](../../src/bgp/gobgp.rs#L648).
Neither an owner lease nor an add barrier exists. Both races remain. Leave
unknown paths alone. Unleased rustbgpd also gains no protection here.

## Build and acceptance

1. [Model](../../formal/rule-ownership/README.md): both families converge with
   neither exception. Skip rotation on absence to break `NoReturn`; skip the
   revision comparison to break `KeepsReplacement`.
2. Qualify the RPCs on an isolated real speaker for both families. Gate a
   forwarded add before commit, let the client time out, complete absent
   deletion, restart prefixd, release the add. Require stale refusal and no
   retained row. Gate a delete, complete its retry, install and repair a new
   revision, release the first delete. Require refusal and unchanged replacement.
   Use proxy handshakes, no sleeps. Repeat with speaker restart and old tokens;
   check foreign rows and unrelated lease deadlines. Unguarded controls must
   reproduce both failures without restart.
3. Migrate storage and all writers together. Reject older daemons. Force lost
   replies, failed commits, takeover, cross-key rotation, partial reads and
   unban replay. Fail on a changed request, unauthorized mutation, missed
   repair, added steady-state calls or an upgrade that silently adopts a row.
   Rehearse drain and rollback before enabling either family.

[old]: https://github.com/lance0/rustbgpd/blob/v0.88.0/proto/rustbgpd.proto#L4120-L4259
[new]: https://github.com/lance0/rustbgpd/blob/v0.89.1/proto/rustbgpd.proto#L4138-L4277
[lease]: https://github.com/lance0/rustbgpd/blob/v0.89.1/docs/adr/0141-injection-owner-lease.md#L386-L394
[guard]: https://github.com/lance0/rustbgpd/blob/v0.89.1/docs/adr/0144-guarded-flowspec-mutations.md#L16-L110
[go]: https://github.com/osrg/gobgp/blob/v4.10.0/pkg/server/server.go#L2624-L2695
