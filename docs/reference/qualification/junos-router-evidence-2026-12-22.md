# Reading FlowSpec installation on Junos, 2026-12-22 UTC

I checked what a read-only client can prove on vJunos-router 25.4R1.12.
I used a direct eBGP session with rustbgpd 0.88.0, global `inetflow.0` and
`inet6flow.0`, a traffic source and a separate downstream receiver. I compared
UDP destination port 9001 with port 9100 on the same hosts. The rules matched
one IPv4 or IPv6 host, UDP and one destination port. See [ADR 043](../../adr/043-router-evidence.md).

> **Note added 2026-12-22:** vJunos-router 25.4R1.12 is affected by the
> Junos FlowSpec flaws that Juniper published on 2026-10-14
> ([JSA112187](https://supportportal.juniper.net/JSA112187)). See the
> [fixed releases](../../how-to/juniper.md#junos-flowspec-flaws-october-2026).
> The results below are unchanged. No crash was recorded, which is no sign of safety.

## First run: where the evidence diverged

I used prefixd 0.30.0 to submit the rules. I also tested plain replacement
on the speaker with the controller stopped and its rules withdrawn. The `view`
login could read routes, BGP and uptime but both firewall RPCs returned
`permission denied`. I used a separate administrative session to observe
filters and perform resets in this run.

| Case | Observation |
| --- | --- |
| Limit three, export five | The peer reported two excess prefixes. Only the first three had routes and filter entries after convergence. The receiver got 0 of 451 selected packets for those three and 300 of 300 for the others. All 750 control packets arrived. |
| While programming | Two reads showed three active routes with `KRT queued (pending) add`. One already had a numeric term. The old filters remained and all 501 selected packets arrived. |
| Import refusal | In both families `all extensive` and `hidden extensive` identified the peer and `Rejected by import policy`. The receiver got all 201 selected packets for the rejected routes and none of 200 for the accepted controls. |
| Withdrawal and re-add | The same selector and term number returned with a younger route and zero counters. No unique installation generation appeared. |
| In-place replacement | During a queued change the BGP rate described the new action while `tsi` still named the old one. After convergence a discard count of 101 became 692 after 591 policed packets passed. The policer counted the other 2,009. Switching back to discard retained 692. |
| Clear, session reset, reboot | Clearing one family reset its counter without a per-term reset timestamp. A peer reset removed both filters, then both returned with zero counts. A guest reboot changed boot time and reset the flap count. I waited for Established and both received end-of-RIB markers. |
| Cut-off replies | I disconnected after the opening tag and, separately, after a complete route but before the end of the reply. Neither document parsed. |

With two rules, an 11-RPC sweep took 774 ms plus 243 ms to connect, including
the denied read. The separate administrative comparison took 615 ms plus
212 ms to connect and returned 29,660 framed bytes. These are individual
observations, not capacity estimates.

## Second run: a read-only login and named zero counts

I used the speaker directly. This is the smallest command grant I verified,
with explicit denials for the other operations. Assign the class to a dedicated
key-only account. **It can read every firewall filter on the router**, including
unrelated filters. The expression does not restrict the account to two names.

```text
set system login class rp-observe permissions view
set system login class rp-observe allow-commands "^show firewall$"
set system login class rp-observe deny-commands "^(request|show configuration|clear|configure|start shell|restart)( .*)?$"
set system login class rp-observe deny-configuration ".*"
```

Both `get-firewall-information` and `get-firewall-filter-information` worked
for both families. The account could not configure, clear firewall or BGP,
request, restart, start a shell or read configuration. I checked command
availability without specifying a target for a change. Removing the allowance
restored the firewall denial. Denying route reads returned RPC errors.

`show route instance extensive` (`get-instance-information` with `extensive`)
named both master RIBs even when summary and instance detail omitted them.
For each family I saw total/active/hidden counts of 0/0/0 with no rules,
1/1/0 with one accepted rule and 1/0/1 with one refused rule. A stopped peer
also gave 0/0/0, but the session was down. A nonexistent table was absent from
the inventory and the targeted read returned `route-table-error`.

A filter with no counters still returned its name. After the last withdrawal,
the dynamic filter disappeared from the full inventory. Its individual reply
looked like a wrong name: an empty wrapper. That alone cannot prove absence.

## Ten single-rule adds

I alternated IPv4 and IPv6, withdrawing each rule before the next. Times are
milliseconds from starting the speaker command to the first matching reply.
I read route then filter, waiting 80 ms between pairs. These are sampling
times, not device timestamps.

| Family | First queued | First `KRT in dfwd` | First matching filter |
| --- | ---: | ---: | ---: |
| IPv4 | 97 | 1088 | 1209 |
| IPv6 | 100 | 1234 | 1148 |
| IPv4 | 103 | 1154 | 1264 |
| IPv6 | 102 | 1145 | 1268 |
| IPv4 | 104 | 1142 | 1266 |
| IPv6 | 99 | 300 | 424 |
| IPv4 | 100 | 1113 | 1247 |
| IPv6 | 99 | 1090 | 1221 |
| IPv4 | 99 | 1101 | 1205 |
| IPv6 | 103 | 611 | 734 |

All 210 selected packets sent before the adds arrived. After both checks
agreed, none of 2,750 selected packets arrived. All 3,500 other-port controls
arrived. I could not establish why the first run spent longer pending.
A fixed delay is not a substitute for checking both sources.

This qualifies a Junos report of programming for this virtual build and
profile. It says nothing about hardware, other interfaces, scale, arbitrary
selectors or other releases. No counter provided a per-rule lifetime total.
