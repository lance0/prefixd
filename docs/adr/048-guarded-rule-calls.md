# ADR 048: Guard leased rule calls against late delivery

**Proposed, 2026-12-23. Not implemented.**

## Decision

Use one increasing number per change across leased FlowSpec and unicast
blackholes for each injection owner. Bind each call to the rustbgpd process
that prefixd checked. **Take the number from the database clock**, so that a
restored database cannot hand out numbers below calls that are still on their way.

A [timeout](../../src/bgp/rustbgpd.rs) ends the wait, not the mutation.
An add can arrive after a successful unban. Shared renewal can keep the
block alive indefinitely. A delete can arrive after a retry succeeded and
remove a new ban on the same key until repair. Neither outcome says what a
router enforced. The frequency of either ordering is unknown.

[Current leased calls][wire] check the owner. [Lease generation][lease]
fences renewal, not these calls. Until both families support ordering, keep
[late-add reporting](../../src/scheduler/reconcile/late_add.rs) and manual
FlowSpec checks. Never delete unknown rules. Unleased calls and [GoBGP][go]
remain exposed: a lost add reply can hide the UUID needed for a precise delete.

## Request to rustbgpd

Use new numbered methods for both families so an older daemon cannot ignore
fields. Require owner, canonical key (including scope or path ID), daemon
incarnation and nonzero `uint64` number. Expose the current incarnation,
owner floor and maximum retained number across both families on a consistent
read and on stale refusal. Include row numbers in keyed and inventory reads.

Check incarnation, ownership, lease and ordering in the RIB commit step.
Refuse foreign or conflicting content without effect. Keep shared lease
renewal and generation semantics. Bound owner state and refuse overflow;
never evict a floor while the same process can accept calls.

- **Add(n):** reject below the floor or below the row number. Equal row
  number and identical content is a repeat without effect. Refuse different
  content. Install a missing rule or stamp an exact match without route churn.
- **Delete(n):** set `floor = max(floor, n)` even on absence. Delete only a
  matching row numbered below n. Return deleted, absent or protected newer
  or equal row. Only deleted and absent complete withdrawal. A delete below
  the floor still has to handle its key: another key may have raised it.
- **Restart:** clear local injections and floors, choose a fresh incarnation.
  Reject calls naming any previous process. Otherwise Add(5) can wait in a
  reconnecting client until Delete(6) succeeds and the daemon restarts, then
  reach the new process for the first time. Never retarget an authorized call.

## Controller ordering

Serialize allocation in PostgreSQL across all writers for the owner. Commit
before use. The number is `max(last + 1, microseconds of the database clock)`.
Gaps are safe. No cached ranges, wrap or reuse across takeover.
Bind the incarnation and number to a specific committed admission or pending
withdrawal before the final authority check under the lifecycle lock.

1. **Add:** allocate before checking the current turn, registered target,
   POP, exact live admission, TTL and absence of withdrawal. Otherwise an old
   holder can pass the check, pause through a completed delete, then take a
   higher number. Check repairs and lease replay the same way. Require a
   complete successful observation for inventory-driven repair.
2. **Delete:** first commit withdrawal with immutable rule, target, actor,
   reason and operation ID. Then allocate, then recheck turn and that exact
   pending request. Reserving early lets a repair outrank the delete.
   Allocating after the last check lets a superseded holder outrank a re-ban.
   A lost reply or failed completion stays pending. Retry the same numbered
   call in the same incarnation, or allocate anew under the same rules.
   Never reopen the key before durable completion. No add while pending.

Thus every authorized repair precedes withdrawal's number. A duplicate
Delete(6) cannot remove a replacement Add(7) or its repair Add(8).
[TTL extension](045-open-attacks.md) changes only database eligibility under
lock. It neither restamps a route nor reopens a withdrawal. Preserve expiry,
[unban holds](036-unban-hold.md), replay selection and outage renewal bounds.

Delete A(10) can fence an unfinished Add B(9), but leaves installed B alone.
On stale refusal refresh the allocator, then repair still-live B with a new
number next pass. Coalesce by admission, at most once per pass. No inline
retry or progress guarantee under continuous overtaking.

## Restore and failover

A restored backup or a lagging replica can forget numbers. A plain counter then
goes wrong in ways that reading the speaker cannot show, because a call in a
client queue is invisible there:

- Add(9) waits outside the daemon. The counter restarts at zero, with no rows
  or floor. Delete(1) confirms absence. Add(9) then installs a withdrawn rule.
- Delete(4) waits while Delete(2) completes. The counter restarts above floor 2
  and installs replacement 3. Delete(4) then removes it.

With the clock, every number issued after the restore is above every earlier
one, so both calls are stale or harmless, and the daemon need not restart. Two
cases remain:

- **The clock went back,** together with the lost numbers. Before writes, and
  after a stale refusal, prefixd reads the owner state and moves the allocator
  above the floor and the highest row. It fails closed on an incomplete read.
  This covers what the daemon has seen. A call that is still waiting is covered
  only once the clock has passed its number.
- **The clock ran far ahead,** then was corrected. `last + 1` keeps the order. If
  a restore also loses `last`, the read above restores it for visible state.

If neither the clock nor the last number can be trusted, stop all old writers
and restart the daemon for a new incarnation. Expect a protection gap.

Numbers cannot recover lost decisions. A rule whose admission was lost in the
restore is an unknown route and is only reported, as today. Compare restored
withdrawals with independent records before replay.

## Upgrade and rollback

Raise the minimum and install a qualified daemon. Stop old writers. Require
numbered-only mode for the owner across both families before reconciliation,
including queued calls at commit and after restart. A zero floor alone cannot
block legacy calls. Budget [handoff](../how-to/upgrading.md) within the lease
and resume bounded renewal. A daemon upgrade itself can interrupt protection.

Existing rows count as zero. On a complete pass stamp exact, still-live
matches in place. Delete pending exact matches with their frozen payload,
without adding first. Report conflicts and unmatched rows only. No per-rule
revision backfill, adoption flag or epoch exchange. Migrate the allocator.
No mixed writers or fallback. To downgrade, finish pending work, stop writers,
restart the speaker in legacy mode and use a compatible database. Preserve
audit history and revalidate intent before replay. Expect a gap.

## Alternatives

| Alternative | Cost or remaining risk |
|---|---|
| Owner add epoch plus admission revision | Activation RPC, token refresh and per-admission migration. |
| [Scrubber windows][guard] and drain | Needs unicast support and delayed completion. The 120-second window cannot cover ordinary leases up to 3,600 seconds. |
| Conditional cleanup | A late add persists until discovery, possibly forever without attribution. |

## Build and acceptance

1. Keep the [bounded checks and negative controls](../../formal/rule-ownership/README.md)
   green. Exercise both families on an isolated real RIB queue with explicit
   hold/release handshakes. Reproduce both races without ordering. Require
   stale refusal after absent deletion and restart, and unchanged replacement
   after late delete, retry and repair. Verify ties, unrelated keys and leases.
2. With two controllers pause allocation and final checks separately. Prove
   add allocation precedes authority, delete allocation follows committed
   withdrawal and both reject a lost turn. Force commit failures, TTL extension,
   partial inventory and unban replay. No mutation from stale decisions.
3. Restore an older database while an add and a delete wait outside the daemon,
   complete a withdrawal and a replacement, then release both: neither may take
   effect, without a daemon restart. Repeat
   with the clock set back: refuse writes until the allocator is above the floor
   and the highest row. Repair and withdrawal then succeed. Test a lossy
   failover too.
4. Qualify queued legacy refusal, exact takeover without churn, untouched
   conflicts, old-daemon refusal and rollback. No extra steady-state speaker
   round trip per change.

[wire]: https://github.com/lance0/rustbgpd/blob/v0.89.1/proto/rustbgpd.proto#L4138-L4277
[lease]: https://github.com/lance0/rustbgpd/blob/v0.89.1/docs/adr/0141-injection-owner-lease.md#L386-L394
[guard]: https://github.com/lance0/rustbgpd/blob/v0.89.1/docs/adr/0144-guarded-flowspec-mutations.md#L16-L110
[go]: https://github.com/osrg/gobgp/blob/v4.10.0/pkg/server/server.go#L2624-L2695
