# ADR 043: Read FlowSpec installation evidence from the router

## Status

Accepted 2026-12-22. The one-shot check exists as `prefixd-router-check`. The
amendment of 2026-12-26 is built. See the [Junos qualification](../reference/qualification/junos-router-evidence-2026-12-22.md).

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

## Amendment 2026-12-26: router reports in the dashboard

**Accepted.** Built for one external IPv4 session per router and for the rule kinds
of the [setup guide](../how-to/juniper.md#show-the-router-reports-on-the-rule-page). A separate process reads each router and writes one report file.
The controller only reads that file and compares it with its own rules.

```text
router <--SSH, read-only-- reader (holds the key) --file--> controller (no key) --> rule page
```

It replaces these older statements: the vJunos-only and discard-only limits; the
two-pass read, boot identity, full inventory and hidden-route views; "an unbound
entry invalidates the table"; "do not report police installation"; "do not carry
evidence into a new rule incarnation"; "an overlapping active rule makes the
answer unknown regardless of term order"; and all of "Later slices", with its
socket and 40-second goal. The rules on writes, logins and failed reads stay. The
one-shot command keeps its own stricter answers.

The reader gets no rule list, token, database or speaker access. The controller
loads reports every five seconds in its own task and compares in memory when a
page asks. Bans, withdrawals, expiry, renewal, reconciliation and readiness never
use a report or wait for one. A report cannot cause a write.

Every signed-in user sees the answers, as with the export evidence on the same page.
New for a viewer are the name of the router, its Junos version and the reason codes.

### Any Junos version, with a label

Accept every Junos version whose replies parse completely and agree. Outside
the tested list the page says: "Junos X was not tested with prefixd." No result
on the operator's router removes that label. Reader and controller both require
1 to 48 letters, digits, dots, hyphens or underscores as the version, or the
result is unknown. No other router text reaches a page or a log.

"Installed" needs three answers that agree: the only path, active and from
the expected peer; `KRT in dfwd` with the expected action; and the entry in
the dynamic filter, with its policer for a rate limit. Read only the `tsi` block
that starts with `KRT`; re-advertising adds another. Junos Evolved, tested in a
container, [left the filter empty](../reference/qualification/junos-named-reads-2026-12-26.md#second-build)
even for a limit it did not enforce. Every accepted rule there is unknown.

Compare parsed prefixes, port sets and rates, never text, and always with the
current rule. An extra community, a second path or a part that cannot be read
gives unknown, never "not seen", to every rule that can overlap that row. If
its destination is unreadable, the whole family is unknown. Judge each family alone.
A rule that overlaps others keeps its claim while every overlapping row can be
read in full: the claim is about the entry, not about its effect.

**These answers do not prove a drop.** In a [2022 report about physical MX
routers](https://puck.nether.net/pipermail/juniper-nsp/2022-September/038959.html)
all three agreed, the counter was rising, and the attack still arrived. The
cause was not settled. So the page never says applied, working or blocked:

| Page text | Condition |
| --- | --- |
| "edge-1 reports a matching rule" + "Does not prove that traffic is dropped." | Three answers agree |
| "edge-1 reports a matching limit of 5 Mbps" + "More can pass in total." | The same, with rate and policer |
| "edge-1 is still adding it" / "edge-1 refused it: import policy" | Queued / hidden by policy |
| "Not seen in the latest read of edge-1" | Absent from one complete read that began at least 15 s after the latest of: rule created, session up, first seen as exported to this peer |
| "Unknown for edge-1" + the reason | Anything else, also a report file that cannot be used when no other report covers this peer |
| "Not checked" + the reason | No report for this peer, a kind of rule not supported yet, a pending withdrawal, or no current export, as on a standby |

"Not on edge-1", after two such reads in a row in one session, comes later.
A [standard policer limits each forwarding engine](https://apps.juniper.net/feature-explorer/feature/5404),
so a bundle across several can pass more. There is no self-check command. The
operator test stays the [test with a receiver](../how-to/router-test-junos.md).

### What keeps an old or foreign answer off the page

- A report names both BGP addresses and counts only for the exported peer with
  that router address. Two reports for one peer make both unknown. The reader
  refuses two configurations for one router address.
- A read must begin after the rule was created, the session came up and the
  controller first saw the rule exported to this peer. So a "refused" for a withdrawn
  rule does not count for the same rule made again. The session, the export and the
  15 seconds are measured by the controller's monotonic clock.
- A report from the future when first seen is rejected for good. So is one when the
  wall clock and the monotonic clock moved apart by more than 2 seconds since. After
  the wall clock went back, a new report counts only when its read must have begun
  later: that takes as long as the step, at most 10 minutes. One
  already there when the controller starts does not count until the next one replaces it.
  A pass that cannot read the file or list the folder answers "unknown" and changes
  none of this. A report that is new after such a pass waits for the next one too.
- A report expires after two of its own intervals plus 30 seconds, by its time
  stamp or by the monotonic clock, whichever is first. A failed read replaces
  the last good one. A pending withdrawal ends the claim.
- Claims are about a matching rule, not about who installed it. After a new ban
  with the same match and action, an old entry that a later read still finds is a
  matching rule.
- Reports live in a small tmpfs volume. The reader empties it at start, renames
  complete files into place, and removes a report when it stops or cannot write.
  A report has a schema version and a size limit.

### Load

One open NETCONF session per router; check rights and version when it opens. If
the router closes it while idle, open another; that is not a failed read. Each
read makes seven requests, not 24: the speaker's session before and after, the
`master` instance, and route table and filter per family. Name each one, or an
edge router returns all of them; `master` also matches longer names. After a
good read wait nine times as long as it took, but 30 to 120 seconds; an operator
may raise the 30. Double the wait on failure, up to 300 seconds.

[In the lab](../reference/qualification/junos-named-reads-2026-12-26.md#cost) a
read of 500 rules per family took 4.7 s, used 4 to 10 points of router CPU and
did not slow new rules. Hardware is unmeasured. Reads can write 30,000 lines a
day to the router's command log; the setup guide must show how to exclude them.

### Packaging and limits

The released image gains the reader and an SSH client. An optional Compose file
runs it with its own user and network and one configuration file per router.
Only this container mounts the key. The controller mounts the reports read-only.

One direct eBGP session per router and global tables first. A router with
separate IPv4 and IPv6 sessions is not covered for now. Also not covered: GoBGP,
which cannot report what each peer was sent; route reflectors; and VPN tables.
A missing-rule alert needs its own 24-hour lab proof. Until then a report
changes no health state.
