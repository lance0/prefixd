# ADR 043: Read FlowSpec installation evidence from the router

## Status

Accepted 2026-12-22. Design only. See the [Junos qualification](../reference/qualification/junos-router-evidence-2026-12-22.md).

## Context

A speaker committed five rules to a peer that accepted three. Even an active
route on that peer could still be waiting for programming. Operators need to
know which rules the router reports installed without giving the controller a
router login or slowing down mitigation.

## Decision

Start with a separate, read-only, one-shot check. An operator supplies the
expected rules and direct peer pair. Check one router and at most 512 rules.
Qualify only global UDP host discard with one destination port on
vJunos-router 25.4R1.12. Use a pinned SSH host key, a dedicated login and
fixed NETCONF reads. The login can see all firewall filters. Leave the check
off if that access is unacceptable.

Compare the complete selector and action, including the absence of other
predicates, against a unique path from the expected peer. Require matching
observations across two reads, complete framing, named table counts, stable
boot and session identity, and end-of-RIB for the family. Read the dynamic
filter as well as the RIB. No read authorizes a write.

| State | What the operator can conclude |
| --- | --- |
| Installed | Junos reports the exact active path, discard action in `dfwd` and corresponding dynamic filter entry. |
| Pending | The matching route is waiting for programming. A previous action may still apply. |
| Refused | Junos identifies the peer's matching hidden route as rejected by import policy. |
| Missing | A complete, stable observation of the expected scope lacks the rule. A missing filter alone is insufficient. |
| Unknown | Failed, partial or inconsistent reads, a down peer, uncertain origin, an unqualified build or a change during observation prevent a conclusion. |
| Unsupported | The rule falls outside the qualified profile. |

This is evidence at observation time. It cannot establish packet delivery,
physical forwarding, filter coverage on every interface or continuous ownership
across a same-key replacement. Do not carry evidence into a new rule incarnation.

### Amendment 2026-12-22: mixed tables

Reconcile peer counts, named tables, all and hidden paths and both filter
views before classifying any rule. Include unrelated paths in both stable
observations. Count each disjoint selector once, without printing its name.
A host rule without a port covers every port of its protocol. A rule without
a protocol covers the entire host. An overlapping active rule makes the
answer unknown regardless of term order. Counter order cannot prove which
action a packet encounters first.

On the same direct peer and virtual build, allow the observed TCP and UDP
host selectors with one destination port or none, and host-only selectors.
The shipped `icmp_flood_discard` also produced disjoint host discards:
`proto=1` for IPv4 and `proto=58` for IPv6, without a port, type or code.
These are neighboring rules only, not new request types.
For the shipped 1, 5 and 10 Mbit/s police actions, require the matching
rate community, settled `dfwd` action, counter and named policer before
treating a settled rule as unrelated. A queued change can retain an older
filter at the same key. An unbound entry invalidates the table. Policer names
do not prove the effective rate. Do not report police installation or extend
these observations to physical MX routers.

## Alternatives and consequences

Peer health, export and active routes each gave false confidence in the lab.
A delay cannot substitute for reading the filter. Counter totals survived an
action change and mixed different meanings, so omit totals and rates. Reject
admin credentials and automatic repair. Failure to observe must not trigger
reannouncement, deletion or a change to lease renewal.

## Later slices

- Run the reader as an optional same-host collector. Only it mounts the router
  key. Use separate user IDs and a private Unix socket, one request per
  connection. Defer remote transport and certificate management.
- Poll outside the lifecycle lock. Use bounded in-memory candidates, volatile
  samples and no new database pool. Discard late replies and invalidate on
  fence, binding or intent changes. Incomplete coverage stays unknown.
- Expose evidence beside export in authenticated detail and the dashboard.
- Before any alert, qualify both families, churn, outages and recovery. Measure
  a 40-second detection goal. Only a confirmed gap should trigger a gap alert
  and degrade authenticated health.
