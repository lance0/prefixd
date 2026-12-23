# prefixd to Junos, end to end — 2026-12-20 UTC

This receipt covers the full path on virtual routers: a detector event goes into
prefixd, prefixd drives its BGP speaker, and a Junos virtual router filters real
packets. The router used the [guarded Junos import recipe](../vendors.md#juniper-junos--guarded-recipe).
The [recipe receipt of the same day](junos-import-recipe-2026-12-20.md) drove the
speaker by hand; here prefixd made every change.

Every claim is scoped to the versions and topology below. Traffic was at most
10.5 Mbit/s through a virtual PFE. This says nothing about hardware, TCAM, scale,
throughput or other Junos releases.

> **Note added 2026-12-22:** vJunos-router 25.4R1.12 is affected by the
> Junos FlowSpec flaws that Juniper published on 2026-10-14
> ([JSA112187](https://supportportal.juniper.net/JSA112187)). See the
> [fixed releases](../../how-to/juniper.md#junos-flowspec-flaws-october-2026).
> The results below are unchanged. No crash was recorded, which is no sign of safety.

## Setup

| Item | Value |
| --- | --- |
| Run | 2026-12-20, finished 17:19Z, containerlab, one router at a time |
| Controller | prefixd 0.30.0, `ghcr.io/lance0/prefixd:0.30.0@sha256:6bd9cf41ba89910905b4c9284b006c497b821628ad6519585878a6c0d563343d`, POP `iad1`, mode `enforced` |
| Speaker | rustbgpd 0.88.0, `ghcr.io/lance0/rustbgpd:0.88.0@sha256:2b89d0e71678d4d951f3aeca89b5de1ade7b6eba7b631a6d257dcf8121376231`, AS 64501 at 198.51.100.10 |
| Second speaker | GoBGP 4.10.0, `jauderho/gobgp@sha256:42b8d0017237e388c55936efe1f23632365b24a31751f6e8815f93e12c4d18c2`, case 13 only |
| Database | PostgreSQL 16, `postgres:16.16-alpine@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6`, own container |
| Router | vJunos-router 25.4R1.12 (model `vmx`), packaged locally with vrnetlab in the variant for AMD hosts, image ID `sha256:5fc6a9afd97b4a7d06eb7aa1e55dde141e69da729a1b8be67bdf8173e190ab5a`, AS 64500, no license was added for this run |
| Downstream | FRR 10.7.1, `quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2`, AS 64510. It announces the customer blocks 203.0.113.0/24 and 2001:db8:113::/48 |
| Source | A Linux host behind `ge-0/0/1`. The speaker is on `ge-0/0/0`, the downstream on `ge-0/0/2` |

The released v0.30.0 Compose file and example configuration were used, with
`leased_flowspec: true` as shipped. These values were changed:

| File | Change |
| --- | --- |
| `rustbgpd.toml` | ASN, router ID, neighbor address and neighbor ASN. For blackholes: `ipv4_unicast` and `ipv6_unicast` added to `families`, and `local_ipv6_nexthop` set |
| `prefixd.yaml` | `local_asn` and `router_id`. For blackholes: a `blackhole` block with `enabled: true` and both next hops |
| `inventory.yaml` | The IPv6 customer block. For case 12 only: two blocks that the router does not list |
| Playbooks | The `udp_flood` step was set per case through `PUT /v1/config/playbooks` |
| Compose | Container names, no host ports, host-managed inventory, and the speaker in a lab network namespace |

On the router, all 41 published lines were accepted unchanged, followed by
`commit check`, `commit confirmed 5` and `commit`.

**Method.** The source sent numbered UDP packets at a fixed rate, normally 100 per
second and flow. A recorder at the downstream interface logged each arrival, so
every lost packet has a send time. One CLI session polled the Junos tables and
filters about every 0.3 s or faster. All clocks are the same host clock. Every
traffic case had a control flow without a rule.

The host was shared with other work. Database commits sometimes waited on its disk,
and that delay is part of the HTTP times below.

## Results

| # | Case | Result | Measured |
| --- | --- | --- | --- |
| 1 | Ban event, UDP, one port, discard | **Pass**, IPv4 and IPv6 | See [time to filter](#time-to-filter). Control flow: no loss |
| 2 | Rate limit | **Pass**, IPv4 and IPv6 | 5.00 Mbit/s received of 10.3 and 10.5 offered, limit 5 Mbit/s |
| 3 | Several destination ports | **Pass**, IPv4 and IPv6, with two [limits](#several-ports) | 0 packets received on listed ports, all on the ports next to them |
| 4 | Unban event; operator withdrawal | **Pass** | Traffic back after 1.0 s in both |
| 5 | TTL expiry, 30 s TTL | **Pass, but late** | Filtering ended 19.7 s (IPv4) and 15.4 s (IPv6) after `expires_at` |
| 6 | Controller killed, then started | **Pass** | Rule left Junos 59.4 s after the kill. [Details](#controller-killed) |
| 7 | Graceful controller restart | **Pass** | No packet of a filtered flow arrived during the 35 s restart |
| 8 | Speaker restarted | **Pass** | Unfiltered for 1.7 s after a normal restart and after a hard kill |
| 9 | `clear bgp neighbor` on the router | **Pass** | Unfiltered for 2.3 s, and for 10.1 s when repeated 90 s later |
| 10 | Manual blackhole | **Pass**, IPv4 and IPv6 | Discard route, not visible on FRR, removed on withdrawal |
| 11 | Router route limit | **prefixd does not see the drop** | 3 of 5 rules installed; prefixd showed 5 active, `committed`, `healthy` |
| 12 | Rule refused by the import policy | **prefixd does not see the refusal** | Same display; 201 of 201 and 200 of 200 packets arrived |
| 13 | Cases 1, 4 and 5 with GoBGP | **Pass** | Rules have no lease and stayed after the controller was killed |

In cases 11 and 12 the router did what the recipe says. The gap is in what an
operator can see in prefixd.

## Time to filter

From the start of the HTTP request, ten bans one after another (five IPv4, five IPv6):

| Step | Range |
| --- | --- |
| HTTP response | 0.3 to 2.0 s |
| Rule in `inetflow.0` or `inet6flow.0` | 0.5 to 1.7 s |
| First blocked packet | 1.5 to 5.9 s |

The table entry is not the moment of enforcement. Junos needed 0.9 to 1.0 s more for
the first two rules and 3.7 to 4.2 s for the other eight, which followed other
changes within a few seconds. The first two bans of the session, with a slower database, took 4.0 s
and 4.8 s to the first blocked packet.

## Units of a rate limit

| Where | Value |
| --- | --- |
| Playbook and prefixd API | `rate_bps: 5000000`, bits per second |
| rustbgpd | `rate=625000`, bytes per second |
| On the wire | Traffic-rate extended community `0x8006000049189680`: 625000.0 as a 32-bit float, bytes per second |
| Junos route | `rate-limit 5000kbps`, community `traffic-rate:0:625000` |
| Junos policer | `5M_203.0.113.31,*,proto=17,dstport=9001` |

Junos counted IP-layer bytes: with 1,000 bytes of UDP payload, 1,028 per IPv4 packet and
1,048 per IPv6 packet. The received rate, counted the same way over 20 s, was 5.001
Mbit/s (IPv4) and 5.000 Mbit/s (IPv6). Without a rule the same flows arrived complete.

A first run gave 4.4 and 3.4 Mbit/s. The sender had stalled on the shared disk and
sent bursts, which the policer cut. It was repeated with a sender that writes its log
at the end.

## Several ports

The detector reported ports 9003, 9001, 9002, 9001:

| View | Rule |
| --- | --- |
| prefixd | `dst_ports: [9003, 9001, 9002, 9001]` |
| rustbgpd | `dst-port==9001, ==9001, ==9002, ==9003` |
| Junos | `203.0.113.32,*,proto=17,dstport=9001,=9001,=9002,=9003` |

It filtered correctly, but the repeated port was kept in all three. The same ports in
another order, or without the repeat, extended the existing mitigation.

More than five entries are refused with `too many ports: 6 (max=5)` and **no
mitigation is created**. Repeats count: six entries with five different ports were
refused too. The limit is `guardrails.max_ports`.

## Controller killed

| Time after the kill | Event |
| --- | --- |
| −0.9 s | Last lease renewal |
| 59.4 s | The speaker's lease ended. All three rules left Junos; blocked flows passed again |
| 59.9 s | Controller started again, database unchanged |
| 75.5 s | First blocked packet |

While the controller was down, the database still listed the rules as `active`. Of the
15.6 s after the start command, about 12 s passed before the prefixd process began,
on a busy host. prefixd then re-announced the two rules with time left, 2.8 s
after it began. It did not announce the third, whose TTL had passed, and marked it
`expired`. After that, prefixd, the speaker and Junos agreed.

## Speaker and session resets

- **Speaker restart.** prefixd noticed the new speaker process and added the rules again
  without operator action, within 1.5 s.
- **Session reset.** rustbgpd kept the rules and sent them again. After a second reset it
  refused the router's connections for 10 s (`waits out its NOTIFICATION reconnect backoff`).
- **Repeated resets.** That wait grows with each NOTIFICATION from the router. In the setup
  walk-through it was about 70 s at the fifth and 5 minutes at the seventh, with no rules on the router meanwhile.
  `rbgp neighbor 198.51.100.9 reset` ended a wait early: the session was up within 0.6 s.
- **Health during a gap.** In case 9, health detail said `healthy` with the session `idle` and both
  rules `committed`, because export is read once per reconciliation pass. In a separate 31 s outage with one
  live rule, traffic passed after 3.2 s and health changed to `degraded` after 30.2 s
  (`no_established_peer`). With no active mitigation, health stayed `healthy` through a 70 s outage.

## Blackhole

| Check | IPv4 | IPv6 |
| --- | --- | --- |
| Junos route | `Discard` | `Discard` |
| Forwarding table | `dscd` | `dscd` |
| Communities | `65535:666 no-export` | `65535:666 no-export` |
| Traffic to the target | Blocked | Blocked |
| Another host in the block | No loss | No loss |
| Seen on FRR | No | No |

FRR held no address in the customer blocks, so it would have accepted the route. As a
negative control, the NO_EXPORT line was removed and another IPv4 blackhole was created:
FRR then installed 203.0.113.52/32. An operator token got `403`; creation needs an
Admin.

## What prefixd shows when the router does not filter

Five bans with `maximum 3` on the router, after two reconciliation passes:

| View | 203.0.113.61 to .63 | 203.0.113.64 and .65 |
| --- | --- | --- |
| Mitigation API | `active` | `active` |
| `export_evidence` | `committed` | `committed` |
| Health detail | `healthy`, 5 committed, 0 unexported | the same |
| Metrics | `prefixd_flowspec_export_peers{disposition="committed"} 5` | the same |
| Speaker | Present | Present |
| Junos table | Installed | **Absent** |
| Packets | 0 received | **250 of 250 received** |

Only the router shows the drop: `Prefix-limit dropped routes for NLRI inet-flow count: 2`
and a `BGP_DROP_PREFIX_LIMIT_EXCEEDED` log line. After one rule was withdrawn, the
dropped rules stayed out for two more reconciliation passes. One came back after
`clear bgp neighbor 198.51.100.10 soft-inbound`.

The refused rules of case 12 looked the same in prefixd. Junos had them as hidden, with
`Rejected by import policy`.

`committed` means the rule is in the speaker's outgoing table for that peer. It is not
router acceptance or enforcement, as the
[export evidence reference](../speaker-backends.md#export-evidence) says.

## GoBGP

| Check | IPv4 | IPv6 |
| --- | --- | --- |
| Request to first blocked packet | 1.2 s | 1.1 s |
| Traffic back after unban (IPv4) or withdrawal (IPv6) | 1.0 s | 1.0 s |
| End of filtering after `expires_at`, 30 s TTL | 18.1 s | 16.8 s |

**These rules have no lease.** With a 60 s TTL, the controller was killed. 130 s later
the rule was still in GoBGP and Junos and still blocked traffic (0 of 101 received).
It left 3.5 s after the controller was started.

With GoBGP, `export_evidence` is `unsupported`, and the released version cannot create
blackholes.

## Not tested

- Hardware routers, TCAM, scale, or high packet rates.
- Policer accuracy at other rates, packet sizes or traffic patterns, except one 1 Mbit/s
  whole-host limit in the first run.
- A real detector. Events were posted to `/v1/events` with `curl`.
- TCP, ICMP types, fragment, packet-length, source-port and source-prefix matches.
  ICMP was used once, with `ping`, in the setup walk-through.
- Detector-triggered blackholes, leased blackholes, VPN FlowSpec and redirect.
- iBGP, multihop eBGP, several routers, a standby controller, and a database outage.
- A controller restart that takes longer than the lease.
- Any other Junos release, and cJunosEvolved with prefixd.

## Docker networking check, without Junos

The lab speaker had its own address on the router link. A default Compose install does
not: the speaker sits behind Docker's published port 179. This was checked separately on
the same day, with rustbgpd 0.88.0 and FRR 10.7.1 as the router. No Junos was involved.

| Speaker attachment | Result |
| --- | --- |
| Behind a forwarding host with the address translation Docker uses for a published port (modeled in containers) | **No session.** The router's BGP packets had TTL 1 and expired at the host, which answered `ICMP time exceeded` |
| Docker `macvlan` network, own IPv4 and IPv6 address in the router's subnet | Established with all four families. Ban, unban and a manual blackhole reached FRR |
| `docker-compose.router.yml`, rustbgpd on the host's network, inside a Docker-in-Docker host | Established with all four families, no expired packets. One IPv4 and one IPv6 rule reached FRR and were withdrawn |

Juniper documents the same [default TTL of 1](https://juniper.net/documentation/en_US/junos12.3/topics/reference/configuration-statement/multihop-edit-protocols-bgp.html)
for eBGP sessions without `multihop`. The `macvlan` network had no physical parent
interface in this check, so a real network card is not covered. The guide uses
`docker-compose.router.yml`, which later ran [with virtual Junos](#second-run-the-guide-followed-literally).

In the same run, events and the blackhole request went through the stack's own nginx
proxy at `http://localhost`, called from inside its container.

## Second run: the guide followed literally

Added later on 2026-12-20. A first-time reader followed the
[guide](../../how-to/juniper.md) word for word with vJunos-router 25.4R1.12. prefixd ran
on a Docker host of its own with the shipped `docker-compose.router.yml`. Every step
worked for IPv4 and IPv6, in about 18 minutes.

| Session from Junos | Result |
| --- | --- |
| Without the overlay, IPv4 | None. 10 `ICMP time exceeded` in 75 s; speaker `OpenSent`, router `Active` |
| With the overlay, IPv4 | `Established` after 6 s, all four families |
| IPv6 session, an extra test | Refused without the overlay, `Established` with it |

| Timing | Result |
| --- | --- |
| Ban to blocked, 8 runs | 0.1 to 1.0 s |
| Unban to working, 8 runs | 0.6 to 1.4 s |
| Rules gone after prefixd had stopped, 2 runs | 48 s and 56 s; stopping took another 30 s |
| Expiry | About 4 s late |

The control address lost nothing. A physical network card and a hardware router are
still not tested.
