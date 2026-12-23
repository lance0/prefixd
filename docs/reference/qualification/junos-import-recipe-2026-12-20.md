# Junos import recipe on virtual routers — 2026-12-20 UTC

This receipt qualifies the [guarded Junos import recipe](../vendors.md#juniper-junos--guarded-recipe): FlowSpec and blackhole
routes from rustbgpd, over one eBGP session, received, filtered and applied by a
Junos virtual router. Every claim is scoped to the versions and topology below.
It covers the control plane and low-rate forwarding through a virtual PFE. It says
nothing about hardware, TCAM, scale, throughput or other Junos releases.

rustbgpd was driven directly with its `rbgp` CLI. **prefixd itself was not run.**

> **Note added 2026-12-22:** vJunos-router 25.4R1.12 and cJunosEvolved
> 25.2R1.8-EVO are affected by the Junos FlowSpec flaws that Juniper published on 2026-10-14
> ([JSA112187](https://supportportal.juniper.net/JSA112187)). See the
> [fixed releases](../../how-to/juniper.md#junos-flowspec-flaws-october-2026).
> The results below are unchanged. No crash was recorded, which is no sign of safety.

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-20, 15:26Z to 15:54Z, containerlab 0.74.3, one router at a time |
| Router | vJunos-router 25.4R1.12 (model `vmx`, FPC 0 online), packaged with vrnetlab |
| Second router | cJunosEvolved 25.2R1.8-EVO |
| Speaker | rustbgpd 0.88.0, `ghcr.io/lance0/rustbgpd:0.88.0@sha256:2b89d0e71678d4d951f3aeca89b5de1ade7b6eba7b631a6d257dcf8121376231`, AS 64501 at 198.51.100.10, one IPv4 session with IPv4/IPv6 FlowSpec and IPv4/IPv6 unicast, `local_ipv6_nexthop` set |
| Downstream | FRR 10.7.1, AS 64510, second eBGP peer. It announces 203.0.113.0/24 and 2001:db8:113::/48 and holds the target hosts |
| Source | A Linux host behind `ge-0/0/1`. Router AS 64500; speaker on `ge-0/0/0`, downstream on `ge-0/0/2` |
| License | None installed on vJunos |

Traffic is UDP from the source to target hosts: 50 packets per flow, or 400
packets of 1,000 bytes for the rate limit. `tcpdump` at the downstream host counts
arrivals. Before the recipe was loaded, every flow arrived complete.

## Final acceptance run

After the variants below, the router was rolled back to its boot configuration and
the exact published lines were pasted in. All 41 were accepted and the commit
succeeded. The same routes and traffic then gave:

| Announced | IPv4 | IPv6 | Packets received |
| --- | --- | --- | --- |
| Host, UDP, destination port 9001, discard | Installed | Installed | 0 of 50 |
| Host, UDP, source port 123, discard | Installed | Installed | 0 of 50 |
| Host, UDP, 12,500 bytes/s (100 kbit/s) | Installed | Installed | 19 of 400 |
| Customer block (/24, /48), discard | Refused | Refused | 50 of 50 |
| Host outside the customer block, discard | Refused | Refused | Not sent |
| Source prefix only, outside and inside the block | Refused | Refused | Not sent |
| Blackhole host with `65535:666` | Discard route | Discard route | 0 of 50 |
| Host route without the community | Refused | Refused | 50 of 50 |
| Blackhole /25 or /64 in the block | Refused | Refused | Not sent |
| Blackhole host outside the block | Refused | Refused | Not sent |
| Control: same host, port with no rule | None | None | 50 of 50 |

Junos gives `Hidden reason: Rejected by import policy` for the refused routes.
Received/accepted counts were 7/3 in each FlowSpec table and 5/2 in each unicast table.

```text
198.51.100.10         64501         31          6       0       0          15 Establ
  inet.0: 2/5/2/0
  inet6.0: 2/5/2/0
  inetflow.0: 3/7/3/0
  inet6flow.0: 3/7/3/0

Filter: __flowspec_default_inet__
Counters:
Name                                                Bytes              Packets
203.0.113.10,*,proto=17,dstport=9001                 6400                   50
203.0.113.10,*,proto=17,srcport=123                  6400                   50
203.0.113.11,*,proto=17                             19532                   19
Policers:
100K_203.0.113.11,*,proto=17                       391668                  381

203.0.113.12/32    *[BGP/170] 00:00:14, localpref 100, from 198.51.100.10
                      AS path: 64501 I, validation-state: unverified
                       Discard
Destination        Type RtRef Next hop           Type Index    NhRef Netif
203.0.113.12/32    user     0                    dscd       34     3
```

(Column spacing shortened.) The IPv6 filter, `__flowspec_default_inet6__`, showed the
same packet counts. After the port 9001 rules and the blackholes were withdrawn,
those flows arrived complete again.

## Blackhole next hop

| Import action | Result, IPv4 and IPv6 |
| --- | --- |
| `next-hop discard` | Active, `Discard`; forwarding table `dscd` |
| `next-hop <address>` plus a static discard route | Commits, but the route is hidden as `Unusable`. The forwarding table still uses the customer route |
| The same plus `accept-remote-nexthop` | Active; forwarding table `indr` then `dscd` |
| No next-hop action (negative control) | Active, and forwards to the speaker |

## NO_EXPORT

With `community add PREFIXD-NO-EXPORT`, Junos advertised neither blackhole to the
second eBGP peer, and FRR did not have them. With it removed, Junos advertised
them and FRR installed 203.0.113.20/32 and 2001:db8:113::20/128.

The first version of this check was invalid. FRR denies a host route that matches
one of its own addresses, so it could never have shown a leak of .12. The check was
repeated with .20, which FRR does not hold.

## Limits

With `maximum 3` (IPv4 and IPv6 FlowSpec), then `maximum 4`:

| Case | Result |
| --- | --- |
| `drop-excess`, more rules than the limit | Session stayed up, 0 flaps. Earlier rules stayed; later ones were dropped |
| A refused /24 announced first | It used one of the three places: only two hosts were installed |
| An installed rule is withdrawn | The dropped rule did not return. A newly announced rule took the place |
| `clear bgp neighbor … soft-inbound` with room free | The speaker resent its rules and a dropped one was installed. No session reset |
| Limit raised to 250 | No change until `soft-inbound`; then all were installed |
| `accepted-prefix-limit … drop-excess` | Accepted for `inet flow`; the refused /24 did not count |
| `hide-excess` | The excess rule was hidden. It stayed hidden for 30 s after the count fell to 2, below 75 percent of 4 |

```text
rpd[19051]: BGP_DROP_PREFIX_LIMIT_EXCEEDED: 198.51.100.10 (External AS 64501): Dropping route for prefix 203.0.113.107,*,proto=17/72 due to exceeding configured maximum prefix-limit (4) for inet-flow nlri: 5 (instance master)
```

The unicast limits were configured but not exceeded. The 75 percent warning message
was not observed.

## Validation and term order

- Without `no-validate`, all accepted rules became hidden with
  `Flow-route fails validation` and the FlowSpec filter was empty.
- For IPv4, `term-order standard` put `dstport=9004` (term 3) before the whole-host
  rule (term 4). `legacy`, and no statement at all, reversed them. IPv6 used the
  standard order in all three cases.

## Interface exclusion

| Configuration on the ingress interface | IPv4 rules | IPv6 rules |
| --- | --- | --- |
| None | Applied | Applied |
| `flow interface-group 1 exclude`, `family inet filter group 1` | Bypassed | Applied |
| Plus `family inet6 filter group 1` | Bypassed | Applied (4 tries) |
| Plus `rib inet6.0 flow interface-group 1 exclude` | Bypassed | Bypassed |
| All removed | Applied | Applied |

Changes took a few seconds to reach the PFE. In the final run the group was on
`ge-0/0/2`, and traffic entering `ge-0/0/1` was still filtered.

`fxp0` accepted the group for both families. A rule discarding TCP port 830 to the
`fxp0` address had no effect, in `mgmt_junos` or in the default instance, and its
counter stayed at 0. The same rule for the `ge-0/0/1` address blocked NETCONF and
counted 4 packets. So the benefit of the group on `fxp0` is not proven here.

## cJunosEvolved

The same lines, with `et-0/0/2` in place of `ge-0/0/2`, passed `commit check` and
`commit`, with the warning `requires 'BGP' license`. The session came up with all
four families. Import results, the `Discard` routes, the `dscd` forwarding entries
and NO_EXPORT matched vJunos. Forwarding differed:

| Check | vJunos-router | cJunosEvolved |
| --- | --- | --- |
| Discard rules and blackholes | 0 of 50 received | 0 of 50 received |
| Traffic after the port 9001 rules were withdrawn | 50 of 50 | 50 of 50 |
| Rate limit 12,500 bytes/s | 19 of 400 received | **400 of 400 received** |
| `show firewall` | FlowSpec filters and counters | **Empty** |

The rate limit was in `inetflow.0` with `Action(s): rate-limit 100kbps`, but no
packet was policed in any of seven runs, with or without the interface-group
statements. This container emulates a PTX10002 without a
license, so this does not show how PTX hardware behaves. The variants (limits, term
order, next-hop forms, interface exclusion) were not repeated here.

## Not tested

- Hardware routers, TCAM, line cards, FlowSpec scale, or policer accuracy. The
  19-of-400 result shows policing, not its precision.
- prefixd end to end, including TTL expiry and repair; GoBGP; iBGP; multihop eBGP.
- TCP flag, fragment and packet-length matches; redirect and marking actions;
  VPN FlowSpec.
- Re-advertisement of accepted FlowSpec rules to other peers that negotiate
  `family inet flow`.
- `no-advertise`, and NO_EXPORT towards an iBGP peer.
- `teardown` at the limit, and behavior when the speaker session drops.
- A completed `commit confirmed`. Junos parsed it, but the only attempt was on
  cJunosEvolved, whose lab configuration lacked `root-authentication`, so
  the commit with a `system` change failed there.
- Any other Junos release.

## Configuration

The tested lines are exactly those in the [guarded Junos import recipe](../vendors.md#juniper-junos--guarded-recipe). The router's base
configuration had only interface addresses, the router ID, AS 64500 and the
downstream eBGP group, which exports all BGP routes (`then accept`).
The speaker denied all imports and permitted all exports.
